"""WS-04: durable simulated effects, fresh proof, fenced reconciliation.

TEST ONLY. The transport is a local simulator with a separate commit boundary,
not a real DUT adapter. Normal and Lifecycle locks never overlap. No private
material, signatures or arbitrary exception text are persisted in Lifecycle.
"""
import json
import secrets
from typing import Literal
from pydantic import Field
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from .models import Strict, Target, Hash, ObjectId, Id, Intent, TERMINAL
from .clock import evaluation
from .store import _dict, _key_hash
from .generation import GenerationManager
from .validity import snapshot_tx, snapshot_hash, require_selectable, reject_compromised
from ..v2 import pki
from ..v2.errors import LabError, require
from ..v2.service import row_cert
from ..v2.store import canonical, digest


class EffectRequest(Strict):
    expected_revision: int = Field(ge=0)
    expected_snapshot: Hash
    clock_id: Id | None = None


class RollbackRequest(EffectRequest):
    object_id: ObjectId


# Injection is selected by the trusted test caller, never by the Normal API.
Fault = Literal['NONE','BEFORE_SEND','AFTER_COMMIT','OBSERVE_UNAVAILABLE','BAD_PROOF','HEALTH_FAILURE']
FAULTS = frozenset(('NONE','BEFORE_SEND','AFTER_COMMIT','OBSERVE_UNAVAILABLE','BAD_PROOF','HEALTH_FAILURE'))


class SimulatedTransport:
    """Durable metadata-only simulation; independent transactions model send/ack.

    Observation consumes the current fence even if no effect occurred. A late
    delivery of the same command cannot overwrite an observed old state.
    """
    def __init__(self,store):self.store=store

    @staticmethod
    def _row(c,target):
        return _dict(c.execute('SELECT * FROM simulated_devices WHERE lab=? AND kind=? AND logical=?',target.key()).fetchone())

    def _authorize(self,c,target,step):
        op=self.store._op(c,target.lab,step['op_id']);d=self.store._target(c,target)
        actual=_dict(c.execute('SELECT * FROM effect_steps WHERE op_id=? ORDER BY step DESC LIMIT 1',(op['op_id'],)).fetchone())
        require(actual==step and op['kind']==target.kind and op['logical']==target.logical and op['state'] not in TERMINAL
                and d['fence']==step['fence'] and d['desired_id']==step['to_id'], 'LC_CONFLICT','Stale effect command',409)

    def deliver(self,target,step):
        with self.store._transaction(write=True) as c:
            self._authorize(c,target,step);r=self._row(c,target)
            if r['fence']==step['fence']:
                require(r['op_id']==step['op_id'] and r['object_id']==step['to_id'],'LC_CONFLICT','Fence already consumed',409)
                return r
            require(r['fence']<step['fence'] and r['object_id']==step['from_id'],'LC_CONFLICT','Device state changed before delivery',409)
            # Linearize the clock check with the simulated device mutation.
            # An invalidation committed before this transaction must prevent
            # the effect; a later invalidation cannot undo a committed effect.
            op=self.store._op(c,target.lab,step['op_id']);clock=evaluation(c,target.lab,op['clock_id'])
            require(bool(clock['trusted']) and (op['clock_id'] is None or clock==json.loads(step['clock'])),
                    'LC_TIME_UNTRUSTED','Clock changed before simulated effect',409)
            c.execute('UPDATE simulated_devices SET object_id=?,fence=?,op_id=? WHERE lab=? AND kind=? AND logical=?',
                      (step['to_id'],step['fence'],step['op_id'],*target.key()))
            return self._row(c,target)

    def observe(self,target,step):
        with self.store._transaction(write=True) as c:
            self._authorize(c,target,step);r=self._row(c,target)
            require(r['fence']<=step['fence'] and r['object_id'] in (step['from_id'],step['to_id']),
                    'LC_CONFLICT','Unexpected device state',409)
            if r['fence']<step['fence']:
                c.execute('UPDATE simulated_devices SET fence=?,op_id=? WHERE lab=? AND kind=? AND logical=?',
                          (step['fence'],step['op_id'],*target.key()))
            r=self._row(c,target)
            require(r['op_id']==step['op_id'],'LC_CONFLICT','Unexpected device operation',409)
            return r


class RecoveryEngine:
    def __init__(self,normal,store,actor,*,signer=None):
        self.normal=normal;self.store=store;self.actor=actor
        self.manager=GenerationManager(normal,store,actor);self.transport=SimulatedTransport(store)
        self.signer=signer

    def _current_step(self,c,op_id):
        r=c.execute('SELECT * FROM effect_steps WHERE op_id=? ORDER BY step DESC LIMIT 1',(op_id,)).fetchone()
        return dict(r) if r else None

    def _read(self,lab,op_id,expected_op_revision=None):
        with self.store._transaction() as c:
            op=self.store._op(c,lab,op_id);t=Target(lab=lab,kind=op['kind'],logical=op['logical'])
            require(expected_op_revision is None or op['revision']==expected_op_revision,'LC_CONFLICT','Operation revision conflict',409)
            return t,op,self.store._target(c,t),self._current_step(c,op_id)

    def _normal(self,t,ids,*,validate=(),clock=None):
        self.normal.store.check_integrity()
        with self.normal.store.transaction() as tx:
            snap=snapshot_tx(tx,t,ids)
            for i in validate:require_selectable(snap['objects'][i],clock)
            if validate:reject_compromised(tx,t.lab,[snap['objects'][i] for i in validate])
            return snap

    def _proof(self,t,object_id,op_id,fence,*,bad=False):
        """Fresh random challenge bound to target, effect and exact certificate.

        Lab-managed keys are used locally, not exported. External CSR keys
        require the trusted simulator's signer callback. The signature is
        verified against the actual certificate, not a supplied fingerprint.
        """
        with self.normal.store.transaction() as tx:
            snap=snapshot_tx(tx,t,[object_id]);component=snap['objects'][object_id]['components'][0]
            r=tx.record(object_id);prefix='leaf' if t.kind=='leaf' else 'intermediate'
            cert,files=row_cert(tx,r,prefix+'.cert.pem')
            message=canonical({'domain':'x509lab-lifecycle-sim-pop-v1','target':t.model_dump(),'object_id':object_id,
                               'fingerprint':component['fingerprint_sha256'],'op_id':op_id,'fence':fence,'nonce':secrets.token_hex(32)})
            key=None
            key_name='leaf.key.pem' if t.kind=='leaf' else 'ca.key.pem'
            if key_name in files or self.signer is None or t.kind=='issuer':
                require(key_name in files,'KEY_NOT_AVAILABLE','Simulated key not available',409)
                pw=self.normal.secrets.leaf if t.kind=='leaf' else self.normal.secrets.intermediate
                key=pki.decode_key(files[key_name],pw,'leaf' if t.kind=='leaf' else 'intermediate')
        # Do not hold a Normal transaction across an external signer callback.
        sig=key.sign(message,ec.ECDSA(hashes.SHA256())) if key is not None else self.signer(t,object_id,message)
        if bad:sig=b'invalid'
        require(type(sig) is bytes and 1<=len(sig)<=256,'LC_PROOF_INVALID','Invalid simulated proof',409)
        try:cert.public_key().verify(sig,message,ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature,ValueError,TypeError) as exc:raise LabError('LC_PROOF_INVALID','Simulated key proof did not verify',409) from exc
        return component['fingerprint_sha256'],digest(message+sig)

    def _event_state(self,c,t,op,state,reason,clock,evidence=None):
        require(op['revision']<self.store.limits.transitions_per_operation,'LC_QUOTA','Transition limit reached',409)
        c.execute('UPDATE operations SET state=?,reason=?,revision=revision+1,updated_at=? WHERE op_id=?',
                  (state,reason,pki.iso(pki.now()),op['op_id']))
        self.store._event(c,t,self.actor,state,reason,op_id=op['op_id'],from_state=op['state'],evaluation_at=clock['evaluation_at'],evidence=evidence)
        return self.store._op(c,t.lab,op['op_id'])

    def _view(self,op,step):
        return {**op,'effect':step['mode'] if step else None,'fence':step['fence'] if step else None,
                'effect_target_id':step['to_id'] if step else None,'effect_source_id':step['from_id'] if step else None,
                'test_only':True,'observation_mode':'ISSUER_SELECTION' if op['kind']=='issuer' else 'SIMULATED',
                'deployment_applied':op['kind']=='leaf' and op['state']=='SUCCEEDED',
                'proof_of_possession':'VERIFIED_SIMULATED' if op['kind']=='leaf' and op['state'] in ('SUCCEEDED','ROLLED_BACK') else 'NOT_CONFIRMED'}

    def _clock(self,c,t,req):
        clock=evaluation(c,t.lab,req.clock_id)
        require(bool(clock['trusted']),'LC_TIME_UNTRUSTED','Trusted evaluation clock required',409)
        return clock

    @staticmethod
    def _bind(req,op_id,mode):
        return digest(canonical({'request':req.model_dump(),'op_id':op_id,'mode':mode}))

    def _seed(self,c,t,d):
        row=c.execute('SELECT * FROM simulated_devices WHERE lab=? AND kind=? AND logical=?',t.key()).fetchone()
        if row is None:
            require(d['fence']==0 and d['health']=='CONFIRMED','LC_CONFLICT','Missing simulated device; cannot recreate after effect',409)
            c.execute('INSERT INTO simulated_devices VALUES(?,?,?,?,0,NULL)',(*t.key(),d['confirmed_id']))
        else:
            require(row['object_id']==d['confirmed_id'] and row['fence']==d['fence'],'LC_CONFLICT','Simulated device differs from confirmed state',409)

    def _start_step(self,c,t,op,d,old,new,mode,snap,clock,req_hash,step_no):
        require(op['revision']+3<=self.store.limits.transitions_per_operation,'LC_QUOTA','Insufficient transition budget',409)
        fence=d['fence']+1
        c.execute('INSERT INTO effect_steps VALUES(?,?,?,?,?,?,?,?,?,?)',
                  (op['op_id'],step_no,mode,old,new,fence,snapshot_hash(snap),canonical(clock).decode(),self.actor,req_hash))
        c.execute("UPDATE deployments SET desired_id=?,health='UNKNOWN',fence=?,revision=revision+1 WHERE lab=? AND kind=? AND logical=?",(new,fence,*t.key()))
        if mode=='APPLY':op=self._event_state(c,t,op,'VALIDATING','CANDIDATE_VALIDATED',clock,snapshot_hash(snap))
        op=self._event_state(c,t,op,'APPLYING' if mode=='APPLY' else 'ROLLING_BACK','EFFECT_INTENT',clock,snapshot_hash(snap))
        return self._current_step(c,op['op_id'])

    def apply(self,lab,op_id,req,*,fault='NONE',expected_op_revision=None):
        require(type(req) is EffectRequest and fault in FAULTS,'INVALID_REQUEST','Expected effect request and known fault',422)
        t,op,d,step=self._read(lab,op_id,expected_op_revision)
        require(t.kind=='leaf','INVALID_REQUEST','Only Leaf application supported',422)
        h=self._bind(req,op_id,'APPLY')
        if step:
            with self.store._transaction() as c:first=_dict(c.execute('SELECT * FROM effect_steps WHERE op_id=? AND step=1',(op_id,)).fetchone())
            require(first['request_hash']==h and first['actor']==self.actor,'LC_CONFLICT','Application request differs',409)
            return self._view(op,step) # never redispatch implicitly
        require(op['state']=='STAGED' and op['result_id']==d['candidate_id'] and d['revision']==req.expected_revision
                and d['health']=='CONFIRMED' and op['clock_id']==req.clock_id,'LC_CONFLICT','Current staged operation required',409)
        with self.store._transaction() as c:clock=self._clock(c,t,req)
        old,new=d['confirmed_id'],op['result_id'];snap=self._normal(t,[old,new],validate=[new],clock=clock)
        require(snapshot_hash(snap)==req.expected_snapshot,'LC_RECONCILE_REQUIRED','Snapshot changed before application',409)
        # Ensure the staged snapshot was acknowledged by the renewal engine.
        with self.store._transaction() as c:
            g=_dict(c.execute('SELECT * FROM generation_snapshots WHERE lab=? AND kind=? AND logical=?',t.key()).fetchone())
        require(g['snapshot_hash']==req.expected_snapshot,'LC_RECONCILE_REQUIRED','Staged snapshot changed',409)
        # Prove availability before intent, again on observed selected object.
        self._proof(t,new,op_id,d['fence']+1)
        require(self._normal(t,[old,new],validate=[new],clock=clock)==snap,'LC_RECONCILE_REQUIRED','Normal changed during preflight',409)
        with self.store._transaction(write=True) as c:
            require(self.store._op(c,lab,op_id)==op and self.store._target(c,t)==d,'LC_CONFLICT','Operation changed',409)
            current=self._clock(c,t,req);require(req.clock_id is None or current==clock,'LC_CONFLICT','Clock changed',409)
            self._seed(c,t,d)
            step=self._start_step(c,t,op,d,old,new,'APPLY',snap,clock,h,1)
        return self._dispatch(t,step,fault)

    def rollback(self,t,req,idem,*,fault='NONE'):
        require(isinstance(req,RollbackRequest) and fault in FAULTS,'INVALID_REQUEST','Expected rollback request',422)
        h=digest(canonical({'target':t.model_dump(),'request':req.model_dump()}));kh=_key_hash(idem)
        with self.store._transaction() as c:
            replay=c.execute("SELECT op_id FROM idempotency WHERE actor=? AND lab=? AND action='rollback' AND key_hash=?",(self.actor,t.lab,kh)).fetchone()
            if replay:
                op=self.store._op(c,t.lab,replay['op_id']);step=self._current_step(c,op['op_id'])
                require(step is not None and op['request_hash']==h,'LC_CONFLICT','Rollback request differs',409)
                return self._view(op,step)
            d=self.store._target(c,t);clock=self._clock(c,t,req)
            hist=c.execute('SELECT fingerprint FROM confirmed_history WHERE lab=? AND kind=? AND logical=? AND object_id=?',(*t.key(),req.object_id)).fetchone()
        require(hist is not None and d['confirmed_id']!=req.object_id and d['health']=='CONFIRMED' and d['revision']==req.expected_revision
                and d['candidate_id'] is None and not (t.kind=='issuer' and t.logical=='root'),'LC_CONFLICT','Previously confirmed distinct target and current revision required',409)
        old,new=d['confirmed_id'],req.object_id;snap=self._normal(t,[old,new],validate=[new],clock=clock)
        before={'latest_id':snap['latest_id'],'objects':{i:snap['objects'][i] for i in {old,snap['latest_id']}}}
        require(snapshot_hash(before)==req.expected_snapshot,'LC_RECONCILE_REQUIRED','Rollback snapshot changed',409)
        require(t.kind=='leaf' or fault=='NONE','INVALID_REQUEST','Issuer selection is a local atomic operation; transport fault unsupported',422)
        require(snap['objects'][new]['components'][0]['fingerprint_sha256']==hist['fingerprint'],'LC_CONFLICT','Historical fingerprint changed',409)
        self._proof(t,new,'rollback-preflight',d['fence']+1)
        require(self._normal(t,[old,new],validate=[new],clock=clock)==snap,'LC_RECONCILE_REQUIRED','Normal changed during preflight',409)
        with self.store._transaction(write=True) as c:
            require(self.store._target(c,t)==d,'LC_CONFLICT','Target changed',409)
            current=self._clock(c,t,req);require(req.clock_id is None or current==clock,'LC_CONFLICT','Clock changed',409)
            if t.kind=='leaf':self._seed(c,t,d)
            op=self.store._begin_intent(c,t,self.actor,Intent(action='rollback',expected_revision=d['revision'],request_hash=h,predecessor_id=old,clock_id=req.clock_id),idem)
            d=self.store._target(c,t)
            mode='ROLLBACK' if t.kind=='leaf' else 'ISSUER_ROLLBACK'
            step=self._start_step(c,t,op,d,old,new,mode,snap,clock,h,1)
        return self._dispatch(t,step,fault)

    def _pending(self,t,step,state,reason):
        with self.store._transaction(write=True) as c:
            op=self.store._op(c,t.lab,step['op_id'])
            if op['state'] in TERMINAL:return self._view(op,self._current_step(c,op['op_id']))
            require(self._current_step(c,op['op_id'])==step,'LC_CONFLICT','Effect changed',409)
            if op['state']!=state:
                c.execute('UPDATE deployments SET health=?,revision=revision+1 WHERE lab=? AND kind=? AND logical=?',
                          ('UNKNOWN' if state=='UNKNOWN' else 'BLOCKED',*t.key()))
                op=self._event_state(c,t,op,state,reason,evaluation(c,t.lab,op['clock_id']))
            return self._view(op,step)

    def _dispatch(self,t,step,fault):
        try:
            if fault!='BEFORE_SEND' and t.kind=='leaf':
                # Revalidate immediately before delivery. Normal and Lifecycle
                # repositories cannot share a distributed atomic transaction.
                with self.store._transaction() as c:
                    op=self.store._op(c,t.lab,step['op_id']);clock=evaluation(c,t.lab,op['clock_id'])
                require(op['clock_id'] is None or clock==json.loads(step['clock']),'LC_TIME_UNTRUSTED','Clock changed before delivery',409)
                snap=self._normal(t,[step['from_id'],step['to_id']],validate=[step['to_id']],clock=clock)
                require(snapshot_hash(snap)==step['snapshot_hash'],'LC_RECONCILE_REQUIRED','Normal changed before delivery',409)
                self.transport.deliver(t,step)
            if fault in ('AFTER_COMMIT','OBSERVE_UNAVAILABLE'):
                return self._pending(t,step,'UNKNOWN','OUTCOME_UNKNOWN')
            return self._reconcile(t,step,fault=fault)
        except Exception:
            # Never treat a failed dispatch/observation as evidence of no effect.
            return self._pending(t,step,'UNKNOWN','OUTCOME_UNKNOWN')

    def reconcile(self,lab,op_id,*,fault='NONE',expected_op_revision=None):
        require(fault in FAULTS,'INVALID_REQUEST','Unknown fault',422)
        t,op,_,step=self._read(lab,op_id,expected_op_revision)
        require(step is not None,'LC_CONFLICT','No effect intent to reconcile',409)
        require(t.kind=='leaf' or fault=='NONE','INVALID_REQUEST','Issuer selection is a local atomic operation',422)
        if op['state'] in TERMINAL:return self._view(op,step)
        return self._reconcile(t,step,fault=fault,expected_op_revision=expected_op_revision)

    def _reconcile(self,t,step,*,fault='NONE',expected_op_revision=None):
        _,op,d,current=self._read(t.lab,step['op_id'],expected_op_revision)
        if fault=='OBSERVE_UNAVAILABLE':return self._pending(t,step,'UNKNOWN','OUTCOME_UNKNOWN')
        if op['state'] in TERMINAL:return self._view(op,current)
        require(step==current,'LC_CONFLICT','Effect changed',409)
        with self.store._transaction() as c:clock=evaluation(c,t.lab,op['clock_id'])
        try:
            r=self.transport.observe(t,step) if t.kind=='leaf' else None
            # Issuer selection is itself the local atomic effect, not a device.
            observed=r['object_id'] if r else (step['from_id'] if fault=='BEFORE_SEND' else step['to_id'])
            fp,proof=self._proof(t,observed,op['op_id'],step['fence'],bad=fault=='BAD_PROOF')
        except Exception:return self._pending(t,step,'RECOVERY_REQUIRED','OBSERVATION_UNVERIFIED')
        try:
            snap=self._normal(t,[step['from_id'],step['to_id']],validate=[observed],clock=clock)
            require(snapshot_hash(snap)==step['snapshot_hash'],'LC_RECONCILE_REQUIRED','Effect snapshot changed',409)
            pinned=json.loads(step['clock']);require(op['clock_id'] is None or pinned==clock,'LC_CONFLICT','Evaluation clock changed',409)
            require(fault!='HEALTH_FAILURE','LC_RECONCILE_REQUIRED','Simulated post-application health check failed',409)
        except LabError:
            result=self._pending(t,step,'RECOVERY_REQUIRED','EFFECT_VALIDATION_FAILED')
            # Auto rollback is opt-in, after positive observation only, not on a timeout.
            with self.store._transaction() as c:policy=self.manager._policy(c,t)
            if step['mode']=='APPLY' and observed==step['to_id'] and policy['auto_rollback']:
                try:return self.rollback_pending(t.lab,op['op_id'])
                except LabError:pass
            return result
        final={'latest_id':snap['latest_id'],'objects':{i:snap['objects'][i] for i in {observed,snap['latest_id']}}}
        with self.store._transaction(write=True) as c:
            op=self.store._op(c,t.lab,op['op_id']);d2=self.store._target(c,t)
            if op['state'] in TERMINAL:return self._view(op,self._current_step(c,op['op_id']))
            require(self._current_step(c,op['op_id'])==step and d2['fence']==step['fence'] and d2['desired_id']==step['to_id'],'LC_CONFLICT','Effect changed during observation',409)
            ck=evaluation(c,t.lab,op['clock_id']);require(bool(ck['trusted']) and (op['clock_id'] is None or ck==clock),'LC_TIME_UNTRUSTED','Clock changed during observation',409)
            if r:require(self.transport._row(c,t)==r,'LC_CONFLICT','Observation changed',409)
            if observed!=step['to_id'] and step['mode']=='ROLLBACK' and step['step']==2:
                # Failed recovery to original generation; do not report the
                # previously rejected candidate as successfully applied.
                c.execute("UPDATE deployments SET health='BLOCKED',revision=revision+1 WHERE lab=? AND kind=? AND logical=?",t.key())
                return self._view(self._event_state(c,t,op,'RECOVERY_REQUIRED','ROLLBACK_NOT_APPLIED',clock,proof),step)
            state=('SUCCEEDED' if step['mode']=='APPLY' else 'ROLLED_BACK') if observed==step['to_id'] else 'FAILED'
            if step['mode']=='APPLY' and op['revision']+2<=self.store.limits.transitions_per_operation:op=self._event_state(c,t,op,'CONFIRMING','OBSERVED',clock,proof)
            self.manager._save(c,t,final,observed,None,'SIMULATED' if t.kind=='leaf' else 'ISSUER_SELECTION',clock,'EFFECT_CONFIRMED',proof='POP_VERIFIED' if t.kind=='leaf' else 'ISSUER_SELECTION')
            # History records initial registration as simulated, later proof in
            # immutable events (including reuse of an already-known generation).
            op=self._event_state(c,t,op,state,'EFFECT_CONFIRMED' if state!='FAILED' else 'OLD_CONFIRMED',clock,proof)
            return self._view(op,step)

    def rollback_pending(self,lab,op_id,*,fault='NONE',expected_op_revision=None):
        """Second fenced step only after positively observing the candidate.

        The old applied identity is the only allowed rollback target here.
        No rollback when observation is absent, and never use an invalid old set.
        """
        require(fault in FAULTS,'INVALID_REQUEST','Unknown fault',422)
        t,op,d,step=self._read(lab,op_id,expected_op_revision)
        require(t.kind=='leaf' and step and step['mode']=='APPLY' and op['state'] in ('UNKNOWN','RECOVERY_REQUIRED'),
                'LC_CONFLICT','Pending application required',409)
        r=self.transport.observe(t,step)
        require(r['object_id']==step['to_id'],'LC_CONFLICT','Candidate not positively observed; reconcile first',409)
        self._proof(t,r['object_id'],op_id,step['fence'])
        with self.store._transaction() as c:clock=evaluation(c,t.lab,op['clock_id'])
        old=step['from_id'];snap=self._normal(t,[old,r['object_id']],validate=[old],clock=clock)
        self._proof(t,old,op_id,d['fence']+1)
        require(self._normal(t,[old,r['object_id']],validate=[old],clock=clock)==snap,'LC_RECONCILE_REQUIRED','Normal changed',409)
        with self.store._transaction(write=True) as c:
            require(self.store._op(c,lab,op_id)==op and self.store._target(c,t)==d and self.transport._row(c,t)==r,
                    'LC_CONFLICT','Operation changed',409)
            ck=evaluation(c,lab,op['clock_id']);require(bool(ck['trusted']) and (op['clock_id'] is None or ck==clock),'LC_TIME_UNTRUSTED','Clock changed',409)
            step=self._start_step(c,t,op,d,r['object_id'],old,'ROLLBACK',snap,clock,digest(canonical({'op_id':op_id,'step':2})),2)
        return self._dispatch(t,step,fault)

    def abandon_issuance(self,lab,op_id,*,quiesced=False,expected_op_revision=None):
        """Resolve a no-receipt issuance only with externally ensured quiescence.

        The administrator must stop all other lab writers and signers first.
        Never delete orphan files or issue another certificate in this method.
        """
        require(quiesced is True,'LC_CONFLICT','Explicit offline quiescence required',409)
        t,op,d,step=self._read(lab,op_id,expected_op_revision)
        require(step is None and op['action']=='renew','LC_CONFLICT','Expected issuance without an apply intent',409)
        with self.store._transaction() as c:
            j=_dict(c.execute('SELECT * FROM renewal_jobs WHERE op_id=?',(op_id,)).fetchone())
            clock=evaluation(c,lab,op['clock_id'])
        if op['state']=='FAILED' and op['reason']=='ABANDONED_NO_RECEIPT':return self._view(op,None)
        require(j['phase'] in ('RUNNING','UNKNOWN') and op['state'] in ('REQUESTING','UNKNOWN') and d['candidate_id'] is None,
                'LC_CONFLICT','No ambiguous issuance to abandon',409)
        plan=json.loads(j['plan']);old=plan['active_id']
        require(d['confirmed_id']==d['desired_id']==old,'LC_CONFLICT','Confirmed target changed',409)
        self.normal.store.check_integrity()
        with self.normal.store.transaction() as tx:
            receipt=tx.c.execute('SELECT 1 FROM idempotency WHERE actor=? AND lab=? AND operation=? AND key=?',
                                 (op['normal_actor'],lab,op['normal_operation'],op['normal_idem'])).fetchone()
            require(receipt is None,'LC_RECONCILE_REQUIRED','Receipt exists; replay the original issuance request',409)
            snap=snapshot_tx(tx,t,plan['target_refs'])
            require(snapshot_hash(snap)==plan['target_snapshot'],'LC_RECONCILE_REQUIRED','Normal state changed; preserve for inspection',409)
            require_selectable(snap['objects'][old],clock);reject_compromised(tx,lab,[snap['objects'][old]])
        fp,proof=self._proof(t,old,op_id,d['fence']) if not (t.kind=='issuer' and t.logical=='root') else (d['observed_fp'],None)
        require(fp==d['observed_fp'],'LC_CONFLICT','Confirmed fingerprint changed',409)
        with self.store._transaction(write=True) as c:
            require(self.store._op(c,lab,op_id)==op and self.store._target(c,t)==d and
                    dict(c.execute('SELECT * FROM renewal_jobs WHERE op_id=?',(op_id,)).fetchone())==j,
                    'LC_CONFLICT','Issuance changed during recovery',409)
            ck=evaluation(c,lab,op['clock_id']);require(bool(ck['trusted']) and (op['clock_id'] is None or ck==clock),'LC_TIME_UNTRUSTED','Clock changed',409)
            if t.kind=='leaf':
                simulated=c.execute('SELECT * FROM simulated_devices WHERE lab=? AND kind=? AND logical=?',t.key()).fetchone()
                require(simulated is None and d['fence']==0 or simulated is not None and simulated['object_id']==old and simulated['fence']==d['fence'],
                        'LC_CONFLICT','Simulated device does not match confirmed target',409)
            if j['phase']=='RUNNING':c.execute('INSERT INTO attempts VALUES(?,?,?,?,?,?,?,?)',(op_id,j['dispatches'],'REQUESTING','FAILED','ABANDONED_NO_RECEIPT',pki.iso(pki.now()),clock['evaluation_at'],proof))
            c.execute("UPDATE renewal_jobs SET phase='DONE',retry_at=NULL,error_code='LC_ABANDONED_NO_RECEIPT' WHERE op_id=?",(op_id,))
            c.execute("UPDATE deployments SET health='CONFIRMED',revision=revision+1 WHERE lab=? AND kind=? AND logical=?",t.key())
            return self._view(self._event_state(c,t,op,'FAILED','ABANDONED_NO_RECEIPT',clock,proof),None)

    def discard_staged(self,lab,op_id,req,*,expected_op_revision=None):
        """Explicit no-effect cancellation, preserving the issued certificate.

        Validate the old confirmed identity, not the unusable candidate's time
        or revocation state. The candidate's immutable Normal record remains.
        An expired/compromised old set remains effectively BLOCKED, so only
        explicit administrator recovery with a fresh key can proceed.
        """
        require(type(req) is EffectRequest,'INVALID_REQUEST','Expected effect request',422)
        t,op,d,step=self._read(lab,op_id,expected_op_revision)
        if op['state']=='FAILED' and op['reason']=='CANDIDATE_DISCARDED':return self._view(op,None)
        require(step is None and op['state']=='STAGED' and op['result_id']==d['candidate_id'] and d['revision']==req.expected_revision
                and op['clock_id']==req.clock_id and d['health']=='CONFIRMED','LC_CONFLICT','Current staged operation without an effect required',409)
        with self.store._transaction() as c:clock=self._clock(c,t,req)
        old=d['confirmed_id'];snap=self._normal(t,[old,op['result_id']])
        require(snapshot_hash(snap)==req.expected_snapshot,'LC_RECONCILE_REQUIRED','Snapshot changed before discard',409)
        fp,proof=self._proof(t,old,op_id,d['fence'])
        require(fp==d['observed_fp'] and self._normal(t,[old,op['result_id']])==snap,'LC_RECONCILE_REQUIRED','Confirmed identity changed',409)
        final={'latest_id':snap['latest_id'],'objects':{i:snap['objects'][i] for i in {old,snap['latest_id']}}}
        with self.store._transaction(write=True) as c:
            require(self.store._op(c,lab,op_id)==op and self.store._target(c,t)==d and self._current_step(c,op_id) is None,
                    'LC_CONFLICT','Operation changed',409)
            ck=self._clock(c,t,req);require(req.clock_id is None or ck==clock,'LC_CONFLICT','Clock changed',409)
            if t.kind=='leaf':self._seed(c,t,d)
            self.manager._save(c,t,final,old,None,'SIMULATED' if t.kind=='leaf' else 'ISSUER_SELECTION',clock,'CANDIDATE_DISCARDED')
            return self._view(self._event_state(c,t,op,'FAILED','CANDIDATE_DISCARDED',clock,proof),None)
