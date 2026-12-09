"""WS-03 internal renewal orchestration. Issuance is not deployment.

Persist intent before signing, use a private Normal idempotency namespace, and
never hold Normal and Lifecycle transactions simultaneously. A RUNNING job
without a committed Normal receipt is deliberately not redispatched: WS-04
will add explicit recovery. A committed receipt can be staged on replay.
"""
import json
from datetime import timedelta
from typing import Literal
from pydantic import Field, model_validator
from .models import Strict, Target, Hash, Id, Intent
from .clock import evaluation, parse_utc
from .generation import GenerationManager
from .validity import snapshot, snapshot_tx, snapshot_hash, require_selectable, reject_compromised
from .store import _dict, _key_hash
from ..v2 import pki
from ..v2.models import Renew, IssuerRenew
from ..v2.errors import LabError, require
from ..v2.store import canonical, digest


class RenewalRequest(Strict):
    expected_revision: int = Field(ge=0)
    expected_snapshot: Hash
    clock_id: Id | None = None
    renewal: Renew

    @model_validator(mode='after')
    def pinned_generation(self):
        if self.renewal.issuer_generation_id is not None:
            raise ValueError('Lifecycle selects a pinned CA object; caller cannot override generation')
        return self


class RecoveryRenewalRequest(RenewalRequest):
    # Separate request shape preserves existing WS-03 idempotency hashes.
    recovery: Literal[True]

    @model_validator(mode='after')
    def fresh_key(self):
        if self.renewal.key_mode not in ('new','csr'):
            raise ValueError('Recovery requires a fresh key or a fresh external CSR')
        return self


# No free-form exception details are persisted; the normal operation itself
# reports an outcome. Only known pre-effect transaction failures are retried.
RETRYABLE = frozenset(('CA_LOCKED','LEAF_KEY_LOCKED','KEY_UNLOCK_FAILED'))
SAFE_FAILURE = RETRYABLE | frozenset((
    'LC_RECONCILE_REQUIRED','LC_TIME_UNTRUSTED','LC_CONFLICT','LC_KEY_COMPROMISED',
    'CERT_REVOKED_LAB','CERT_TIME_INVALID','INVALID_VALIDITY','INVALID_CSR',
    'CSR_REQUIRED','CSR_IDENTITY_MISMATCH','CSR_POLICY_MISMATCH','CSR_KEY_MISMATCH',
    'KEY_NOT_AVAILABLE','KEY_CERT_MISMATCH','INVALID_ISSUER','INVALID_HIERARCHY',
    'ARTIFACT_CORRUPT','CERT_POLICY_MISMATCH','NOT_FOUND','UNTRUSTED_ISSUER',
    'INVALID_SAN','INVALID_ROLE','INVALID_SUBJECT'))




class NormalRenewalAdapter:
    """Private adapter. Normal transaction pins all relevant Normal objects.

    Replay never calls the issuance callback when no receipt exists in
    read-only reconciliation mode. Normal API operation names cannot collide.
    """
    def __init__(self,normal):self.normal=normal

    def issue(self,op,plan,req,*,replay_only=False):
        target=Target(lab=op['lab'],kind=op['kind'],logical=op['logical']);lab=target.lab
        self.normal.store.check_integrity()
        with self.normal.store.transaction(write=not replay_only) as tx:
            key=(op['normal_actor'],lab,op['normal_operation'],op['normal_idem'])
            existing=tx.c.execute('SELECT 1 FROM idempotency WHERE actor=? AND lab=? AND operation=? AND key=?',key).fetchone()
            if replay_only and existing is None:return None
            def produce():
                # A normal API mutation between intent and issuance is caught
                # while the Normal write transaction holds its serialization lock.
                snap=snapshot_tx(tx,target,plan['target_refs'])
                require(snapshot_hash(snap)==plan['target_snapshot'] and snap['latest_id']==op['predecessor_id'],
                        'LC_RECONCILE_REQUIRED','Normal target changed since intent',409)
                active=snap['objects'][plan['active_id']];clock=plan['clock']
                if not plan.get('recovery'):require_selectable(active,clock)
                previous=tx.record(op['predecessor_id']);source=tx.record(plan['active_id'])
                issuer_target=Target(**plan['issuer_target']) if plan['issuer_target'] else None
                if target.kind=='leaf':
                    issuer_snap=snapshot_tx(tx,issuer_target,plan['issuer_refs'])
                    require(snapshot_hash(issuer_snap)==plan['issuer_snapshot'],'LC_RECONCILE_REQUIRED','Normal issuer changed since intent',409)
                    issuer=issuer_snap['objects'][op['issuer_object_id']]
                    require_selectable(issuer,clock)
                    reject_compromised(tx,lab,[issuer] if plan.get('recovery') else [active,issuer])
                    pinned=tx.record(op['issuer_object_id'])
                    renew=Renew(**{**req.renewal.model_dump(), 'issuer_id':issuer_target.logical,
                                    'issuer_generation_id':pinned['manifest'].get('issuer_generation_id')})
                    result=self.normal._renew_leaf(tx,lab,renew,identity=source,previous=previous,key_source=source)
                    require(result['issuer_object_id']==op['issuer_object_id'],'LC_RECONCILE_REQUIRED','Issued CA differs from pinned object',409)
                else:
                    require(active['hierarchy']=='intermediate' and target.logical!='root','INVALID_HIERARCHY','Root rotation is not supported',409)
                    require(active['components'][-1]['object_id']==op['issuer_object_id'],'LC_RECONCILE_REQUIRED','Root differs from pinned object',409)
                    if not plan.get('recovery'):reject_compromised(tx,lab,[active])
                    renew=IssuerRenew(**req.renewal.model_dump(include={'key_mode','validity_seconds','not_before','not_after','backdate_seconds'}))
                    result=self.normal._new_issuer(tx,lab,target.logical,renew,old=previous,reuse=renew.key_mode=='reuse',reuse_source=source)
                rid=result.get('certificate_set_id') or result['id'];candidate=snapshot_tx(tx,target,[rid])['objects'][rid]
                # Future notBefore is allowed for a candidate, but not expiry or
                # a recorded revocation. Never issue a known compromised CSR key.
                require_selectable(candidate,clock,future_candidate=True)
                reject_compromised(tx,lab,[candidate])
                if plan.get('recovery'):
                    require(candidate['components'][0]['spki_sha256']!=active['components'][0]['spki_sha256'],'LC_KEY_COMPROMISED','Recovery requires a distinct public key',409)
                require(candidate['generation']==previous['generation']+1,'LC_RECONCILE_REQUIRED','Unexpected issued generation',409)
                return result
            result=tx.idem(*key,{'request_hash':op['request_hash'],'plan':plan},produce,
                           validate_replay=self.normal._validate_issue_replay if target.kind=='leaf' else None)
            rid=result.get('certificate_set_id') or result['id']
            # Even historical replay is bound to the original request and
            # validates actual artifacts; staging performs a fresh check below.
            record=tx.record(rid)
            require(record['lab']==lab and record['logical']==target.logical and record['kind']==('set' if target.kind=='leaf' else 'issuer'),
                    'LC_RECONCILE_REQUIRED','Normal receipt target mismatch',409)
            return rid

    def stage_snapshot(self,op,plan,rid):
        target=Target(lab=op['lab'],kind=op['kind'],logical=op['logical'])
        self.normal.store.check_integrity()
        with self.normal.store.transaction() as tx:
            snap=snapshot_tx(tx,target,[plan['active_id'],rid])
            # Include predecessor and all original references to detect
            # concurrent external changes even when previous != applied.
            old_refs=snapshot_tx(tx,target,[*plan['target_refs'],op['predecessor_id'],rid])
            require(snap['latest_id']==rid,'LC_RECONCILE_REQUIRED','Newer external generation observed after issuance',409)
            before={'latest_id':op['predecessor_id'],'objects':{i:v for i,v in old_refs['objects'].items() if i!=rid}}
            require(snapshot_hash(before)==plan['target_snapshot'],'LC_RECONCILE_REQUIRED','Original Normal state changed after issuance',409)
            candidate=snap['objects'][rid];active=snap['objects'][plan['active_id']]
            record=tx.record(rid);prev=tx.record(op['predecessor_id'])
            require(record['generation']==prev['generation']+1 and record['manifest'].get('previous_set_id' if target.kind=='leaf' else 'previous_id')==prev['id'],
                    'LC_RECONCILE_REQUIRED','Issued predecessor mismatch',409)
            require_selectable(candidate,plan['clock'],future_candidate=True)
            if not plan.get('recovery'):require_selectable(active,plan['clock'])
            reject_compromised(tx,target.lab,[candidate] if plan.get('recovery') else [active,candidate])
            if target.kind=='leaf':
                require(record['manifest']['issuer_object_id']==op['issuer_object_id'],'LC_RECONCILE_REQUIRED','Issued CA mismatch',409)
                issuer_target=Target(**plan['issuer_target'])
                require(snapshot_hash(snapshot_tx(tx,issuer_target,plan['issuer_refs']))==plan['issuer_snapshot'],
                        'LC_RECONCILE_REQUIRED','Issuer changed after issuance',409)
            if op['key_source_id'] is not None:
                require(active['components'][0]['spki_sha256']==candidate['components'][0]['spki_sha256'],
                        'LC_RECONCILE_REQUIRED','Reused key differs from applied key',409)
            return snap


class RenewalEngine:
    def __init__(self,normal,store,actor):
        self.store=store;self.actor=actor;self.manager=GenerationManager(normal,store,actor);self.normal=normal
        self.adapter=NormalRenewalAdapter(normal)

    def _existing(self,c,target,idem,request_hash):
        row=c.execute("SELECT op_id FROM idempotency WHERE actor=? AND lab=? AND action='renew' AND key_hash=?",(self.actor,target.lab,_key_hash(idem))).fetchone()
        if row is None:return None
        op=self.store._op(c,target.lab,row['op_id'])
        require(op['kind']==target.kind and op['logical']==target.logical and op['request_hash']==request_hash,
                'LC_CONFLICT','Idempotency request differs',409)
        job=c.execute('SELECT * FROM renewal_jobs WHERE op_id=?',(op['op_id'],)).fetchone()
        require(job is not None,'LC_CONFLICT','Foundation intent cannot authorize issuance',409)
        return op,dict(job)

    @staticmethod
    def _view(op,job):
        return {**op,'dispatches':job['dispatches'],'retry_at':job['retry_at'],'failure_code':job['error_code'],
                'dispatch_phase':job['phase'],'test_only':True,'deployment_applied':op['kind']=='leaf' and op['state']=='SUCCEEDED',
                'issuer_selected':op['kind']=='issuer' and op['state']=='SUCCEEDED',
                'outcome_pending':job['phase'] in ('RUNNING','UNKNOWN')}

    def _prepare(self,target,req,idem,request_hash):
        local=self.manager._capture(target,req.clock_id);d,stored,policy,clock=local
        require(stored and d['health']=='CONFIRMED' and d['revision']==req.expected_revision and d['candidate_id'] is None,
                'LC_CONFLICT','Registered target without pending candidate and current revision required',409)
        target_snap=snapshot(self.normal,target,self.manager._refs(d));h=snapshot_hash(target_snap)
        recovery=isinstance(req,RecoveryRenewalRequest)
        require(h==req.expected_snapshot,'LC_RECONCILE_REQUIRED','Target Normal snapshot changed',409)
        active=target_snap['objects'][d['confirmed_id']]
        if not recovery:
            require(not any(c.get('key_compromised',False) for c in active['components']),
                    'LC_KEY_COMPROMISED','Known compromised public key in active chain',409)
        require(recovery or h==stored['snapshot_hash'],'LC_RECONCILE_REQUIRED','Target Normal snapshot changed',409)
        require(active['components'][0]['fingerprint_sha256']==d['observed_fp'],'LC_RECONCILE_REQUIRED','Registered identity changed',409)
        require(bool(clock['trusted']),'LC_TIME_UNTRUSTED','Trusted evaluation clock required',409)
        if not recovery:require_selectable(active,clock)
        issuer_target=None;issuer_local=None;issuer_snap=None
        if target.kind=='leaf':
            require(req.renewal.issuer_id is not None,'INVALID_ISSUER','Explicit selected issuer identity required',422)
            issuer_target=Target(lab=target.lab,kind='issuer',logical=req.renewal.issuer_id)
            issuer_local=self.manager._capture(issuer_target,req.clock_id);i,si,_,ic=issuer_local
            require(si and i['health']=='CONFIRMED','LC_RECONCILE_REQUIRED','Issuer is not registered and confirmed',409)
            issuer_snap=snapshot(self.normal,issuer_target,self.manager._refs(i))
            issuer_id=i['confirmed_id'];require_selectable(issuer_snap['objects'][issuer_id],ic)
            require(snapshot_hash(issuer_snap)==si['snapshot_hash'],'LC_RECONCILE_REQUIRED','Issuer Normal snapshot changed',409)
        else:
            require(target.logical!='root' and active['hierarchy']=='intermediate','INVALID_HIERARCHY','Root rotation is not supported',409)
            require(req.renewal.key_mode in ('new','reuse') and req.renewal.issuer_id is None,'INVALID_REQUEST','Intermediate renewal permits only new/reuse key',422)
            issuer_id=active['components'][-1]['object_id']
        plan={'target_refs':self.manager._refs(d),'target_snapshot':h,'active_id':d['confirmed_id'],
              'issuer_target':issuer_target.model_dump() if issuer_target else None,'issuer_refs':self.manager._refs(issuer_local[0]) if issuer_local else [],
              'issuer_snapshot':snapshot_hash(issuer_snap) if issuer_snap else None,'issuer_revision':issuer_local[0]['revision'] if issuer_local else None,
              'clock':clock,'retry_max':policy['retry_max'],'retry_delay_seconds':policy['retry_delay_seconds']}
        if recovery:plan['recovery']=True
        intent=Intent(action='renew',expected_revision=req.expected_revision,request_hash=request_hash,predecessor_id=target_snap['latest_id'],
                      key_source_id=d['confirmed_id'] if req.renewal.key_mode=='reuse' else None,issuer_object_id=issuer_id,clock_id=req.clock_id)
        with self.store._transaction(write=True) as c:
            old=self._existing(c,target,idem,request_hash)
            if old:return old
            self.manager._cas(c,target,local,req.clock_id)
            if issuer_target:self.manager._cas(c,issuer_target,issuer_local,req.clock_id,allow_staged_issuer=True)
            op=self.store._begin_intent(c,target,self.actor,intent,idem)
            c.execute("INSERT INTO renewal_jobs VALUES(?,?,'READY',0,NULL,NULL)",(op['op_id'],canonical(plan).decode()))
            return op,_dict(c.execute('SELECT * FROM renewal_jobs WHERE op_id=?',(op['op_id'],)).fetchone())

    def _check_pins(self,c,target,op,plan,*,allow_unknown=False):
        d=self.store._target(c,target)
        require(d['confirmed_id']==plan['active_id'] and d['desired_id']==plan['active_id'] and d['candidate_id'] is None and
                (d['health']=='CONFIRMED' or allow_unknown and d['health']=='UNKNOWN'),'LC_CONFLICT','Target changed during renewal',409)
        clock=evaluation(c,target.lab,op['clock_id'])
        require(bool(clock['trusted']),'LC_TIME_UNTRUSTED','Trusted evaluation clock required',409)
        if op['clock_id'] is not None:require(clock==plan['clock'],'LC_CONFLICT','Evaluation clock changed during renewal',409)
        if plan['issuer_target']:
            it=Target(**plan['issuer_target']);i=self.store._target(c,it)
            require(i['revision']==plan['issuer_revision'] and i['confirmed_id']==op['issuer_object_id'] and i['health']=='CONFIRMED',
                    'LC_CONFLICT','Issuer selection changed during renewal',409)
            self.manager._issuer_available(c,it)
        return d

    def _claim(self,target,op_id,plan,expected_op_revision=None):
        with self.store._transaction(write=True) as c:
            op=self.store._op(c,target.lab,op_id);job=_dict(c.execute('SELECT * FROM renewal_jobs WHERE op_id=?',(op_id,)).fetchone())
            require(expected_op_revision is None or op['revision']==expected_op_revision,'LC_CONFLICT','Operation revision conflict',409)
            if job['phase']!='READY':return False,op,job
            require(op['state'] in ('REQUESTING','RETRY_WAIT'),'LC_CONFLICT','Renewal is not dispatchable',409)
            if job['retry_at'] and pki.now()<parse_utc(job['retry_at']):return False,op,job
            # Check pins before creating an external effect. Changed pins leave
            # the durable intent intact for explicit WS-04 recovery.
            try:self._check_pins(c,target,op,plan)
            except LabError as exc:
                if exc.code not in ('LC_CONFLICT','LC_TIME_UNTRUSTED'):raise
                # READY can only follow a no-effect failure or the initial
                # commit, so rejecting changed pins cannot hide a publication.
                require(op['revision']<self.store.limits.transitions_per_operation,'LC_QUOTA','Transition limit reached',409)
                c.execute("UPDATE renewal_jobs SET phase='DONE',retry_at=NULL,error_code=? WHERE op_id=?",(exc.code,op_id))
                c.execute("UPDATE operations SET state='FAILED',reason='FAILED_BEFORE_EFFECT',revision=revision+1,updated_at=? WHERE op_id=?",(pki.iso(pki.now()),op_id))
                self.store._event(c,target,self.actor,'FAILED','FAILED_BEFORE_EFFECT',op_id=op_id,from_state=op['state'],evaluation_at=plan['clock']['evaluation_at'])
                return False,self.store._op(c,target.lab,op_id),_dict(c.execute('SELECT * FROM renewal_jobs WHERE op_id=?',(op_id,)).fetchone())
            require(job['dispatches']<min(1+plan['retry_max'],self.store.limits.attempts_per_operation) and op['revision']+2<=self.store.limits.transitions_per_operation,
                    'LC_QUOTA','Renewal attempt/transition limit reached',409)
            at=pki.iso(pki.now());c.execute("UPDATE renewal_jobs SET phase='RUNNING',dispatches=dispatches+1,retry_at=NULL,error_code=NULL WHERE op_id=?",(op_id,))
            c.execute("UPDATE operations SET state='REQUESTING',reason='DISPATCHED',revision=revision+1,updated_at=? WHERE op_id=?",(at,op_id))
            self.store._event(c,target,self.actor,'REQUESTING','DISPATCHED',op_id=op_id,from_state=op['state'],evaluation_at=plan['clock']['evaluation_at'])
            return True,self.store._op(c,target.lab,op_id),_dict(c.execute('SELECT * FROM renewal_jobs WHERE op_id=?',(op_id,)).fetchone())

    def _finish(self,target,op_id,plan,*,rid=None,snap=None,error=None,unknown=False):
        with self.store._transaction(write=True) as c:
            op=self.store._op(c,target.lab,op_id);job=_dict(c.execute('SELECT * FROM renewal_jobs WHERE op_id=?',(op_id,)).fetchone())
            if job['phase']=='DONE':return self._view(op,job)
            require(job['phase'] in ('RUNNING','UNKNOWN'),'LC_CONFLICT','No outstanding dispatch',409)
            at=pki.iso(pki.now());retry_at=None;evidence=None
            if rid is not None:
                self._check_pins(c,target,op,plan,allow_unknown=True)
                evidence=snapshot_hash(snap);state='STAGED';phase='DONE';reason='ISSUED_STAGED';result='OBSERVED';error=None
                c.execute("UPDATE deployments SET candidate_id=?,health='CONFIRMED',revision=revision+1 WHERE lab=? AND kind=? AND logical=?",(rid,*target.key()))
                c.execute('UPDATE generation_snapshots SET latest_id=?,snapshot_hash=? WHERE lab=? AND kind=? AND logical=?',(rid,evidence,*target.key()))
            elif unknown:
                if job['phase']=='UNKNOWN':return self._view(op,job)
                state='UNKNOWN';phase='UNKNOWN';reason='OUTCOME_UNKNOWN';result='UNKNOWN'
                c.execute("UPDATE deployments SET health='UNKNOWN',revision=revision+1 WHERE lab=? AND kind=? AND logical=?",target.key())
            elif error in RETRYABLE and job['dispatches']<min(1+plan['retry_max'],self.store.limits.attempts_per_operation) and op['revision']+3<=self.store.limits.transitions_per_operation:
                state='RETRY_WAIT';phase='READY';reason='TEMPORARY_FAILURE';result='TEMPORARY_FAILURE';retry_at=pki.iso(pki.now()+timedelta(seconds=plan['retry_delay_seconds']))
            else:state='FAILED';phase='DONE';reason='FAILED_BEFORE_EFFECT';result='FAILED'
            # A reconciliation can turn an UNKNOWN attempt into a STAGED
            # operation; retain the original immutable attempt and append event.
            if job['phase']!='UNKNOWN':
                c.execute('INSERT INTO attempts VALUES(?,?,?,?,?,?,?,?)',(op_id,job['dispatches'],'REQUESTING',result,reason,at,plan['clock']['evaluation_at'],evidence))
            c.execute('UPDATE operations SET state=?,result_id=?,reason=?,revision=revision+1,updated_at=? WHERE op_id=?',(state,rid,reason,at,op_id))
            c.execute('UPDATE renewal_jobs SET phase=?,retry_at=?,error_code=? WHERE op_id=?',(phase,retry_at,error,op_id))
            self.store._event(c,target,self.actor,state,reason,op_id=op_id,from_state=op['state'],evaluation_at=plan['clock']['evaluation_at'],evidence=evidence)
            return self._view(self.store._op(c,target.lab,op_id),_dict(c.execute('SELECT * FROM renewal_jobs WHERE op_id=?',(op_id,)).fetchone()))

    def renew(self,target,req,idem,*,expected_op_revision=None):
        require(isinstance(target,Target) and isinstance(req,RenewalRequest),'INVALID_REQUEST','Expected typed renewal request',422)
        # Freeze mutable nested Normal model; hash binds the exact CSR submission
        # but its text, passphrases, and tokens are never stored in Lifecycle.
        req=type(req).model_validate(req.model_dump())
        request_hash=digest(canonical({'target':target.model_dump(),'request':req.model_dump(mode='json')}))
        with self.store._transaction() as c:old=self._existing(c,target,idem,request_hash)
        require(expected_op_revision is None or old is not None,'LC_CONFLICT','Existing operation required for step',409)
        if old is None:
            try:old=self._prepare(target,req,idem,request_hash)
            except LabError:
                with self.store._transaction() as c:old=self._existing(c,target,idem,request_hash)
                if old is None:raise
        op,job=old
        require(expected_op_revision is None or op['revision']==expected_op_revision,'LC_CONFLICT','Operation revision conflict',409)
        plan=json.loads(job['plan']);op_id=op['op_id']
        if job['phase']=='DONE':
            if op['result_id'] is not None:
                require(self.adapter.issue(op,plan,req,replay_only=True)==op['result_id'], 'LC_RECONCILE_REQUIRED','Committed Normal receipt missing or mismatched',409)
            return self._view(op,job)
        claimed,op,job=self._claim(target,op_id,plan,expected_op_revision)
        if not claimed and job['phase'] in ('READY','DONE'):return self._view(op,job)
        try:
            rid=self.adapter.issue(op,plan,req,replay_only=not claimed)
        except LabError as exc:
            if claimed and exc.code in SAFE_FAILURE:return self._finish(target,op_id,plan,error=exc.code)
            if not claimed:raise
            return self._finish(target,op_id,plan,error='LC_OUTCOME_UNKNOWN',unknown=True)
        except Exception:
            if not claimed:raise
            return self._finish(target,op_id,plan,error='LC_OUTCOME_UNKNOWN',unknown=True)
        if rid is None:
            # Never automatically redispatch an ambiguous operation; a live
            # concurrent signer or process death may be indistinguishable here.
            with self.store._transaction() as c:
                op=self.store._op(c,target.lab,op_id);job=_dict(c.execute('SELECT * FROM renewal_jobs WHERE op_id=?',(op_id,)).fetchone())
                return self._view(op,job)
        try:
            snap=self.adapter.stage_snapshot(op,plan,rid)
            return self._finish(target,op_id,plan,rid=rid,snap=snap)
        except Exception:
            return self._finish(target,op_id,plan,error='LC_STAGE_UNCONFIRMED',unknown=True)
