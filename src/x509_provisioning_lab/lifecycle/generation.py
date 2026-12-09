"""Trusted in-process generation/clock operations; no device writes or signing.

Normal and Lifecycle transactions never overlap. A snapshot is an observed
point in time, not a distributed lock; WS-03 rechecks inside Normal mutation.
"""
import json
from .models import (Target, Policy, Registration, CandidateSelection, ReconcileSelection,
                     SimulatedObservation, CertificateRef)
from .clock import ClockCreate, ClockAdvance, read_clock, evaluation, advance_value
from .store import _key_hash, _dict
from .validity import snapshot, snapshot_hash, evaluate, require_selectable, root_snapshot, snapshot_tx, reject_compromised
from ..v2.errors import require
from ..v2.store import canonical, digest, safe_id
from ..v2.pki import iso, now


class GenerationManager:
    def __init__(self,normal,store,actor):
        self.normal=normal;self.store=store;self.actor=actor
        safe_id(actor)

    def _binding(self,lab,action,request,idem):
        return (self.actor,lab,action,_key_hash(idem)),digest(canonical(request))

    def _replay(self,c,binding):
        key,h=binding
        r=c.execute('SELECT request_hash,response FROM generation_receipts WHERE actor=? AND lab=? AND action=? AND key_hash=?',key).fetchone()
        if r:
            require(r['request_hash']==h,'LC_CONFLICT','Idempotency request differs',409)
            return json.loads(r['response'])
        return None

    def _lookup(self,binding):
        with self.store._transaction() as c:return self._replay(c,binding)

    def _mutate(self,binding,fn):
        with self.store._transaction(write=True) as c:
            r=self._replay(c,binding)
            if r is not None:return r
            key,h=binding
            require(c.execute('SELECT count(*) FROM generation_receipts WHERE lab=?',(key[1],)).fetchone()[0]<self.store.limits.operations_per_lab,
                    'LC_QUOTA','Generation receipt limit reached',409)
            result={**fn(c),'test_only':True}
            c.execute('INSERT INTO generation_receipts VALUES(?,?,?,?,?,?)',(*key,h,canonical(result).decode()))
            return result

    def _clock_event(self,c,lab,run_id):
        r=read_clock(c,lab,run_id)
        c.execute('INSERT INTO clock_events(lab,run_id,actor,revision,real_at,evaluation_at,trusted) VALUES(?,?,?,?,?,?,?)',
                  (lab,run_id,self.actor,r['revision'],iso(now()),r['evaluation_at'],r['trusted']))
        return r

    def create_clock(self,lab,req,idem):
        require(isinstance(req,ClockCreate),'INVALID_REQUEST','Expected clock creation',422)
        b=self._binding(lab,'clock-create',req.model_dump(),idem)
        def write(c):
            require(c.execute('SELECT count(*) FROM clocks WHERE lab=?',(lab,)).fetchone()[0]<self.store.limits.targets_per_lab,'LC_QUOTA','Clock limit reached',409)
            require(not c.execute('SELECT 1 FROM clocks WHERE lab=? AND run_id=?',(lab,req.run_id)).fetchone(),'LC_CONFLICT','Clock already exists; use a new run',409)
            c.execute('INSERT INTO clocks VALUES(?,?,?,0,?)',(lab,req.run_id,req.evaluation_at,int(req.trusted)))
            return self._clock_event(c,lab,req.run_id)
        return self._mutate(b,write)

    def advance_clock(self,lab,run_id,req,idem):
        safe_id(run_id);require(isinstance(req,ClockAdvance),'INVALID_REQUEST','Expected clock advance',422)
        b=self._binding(lab,'clock-advance',{'run_id':run_id,'request':req.model_dump()},idem)
        def write(c):
            r=read_clock(c,lab,run_id);at=advance_value(r,req)
            c.execute('UPDATE clocks SET evaluation_at=?,revision=revision+1,trusted=? WHERE lab=? AND run_id=?',
                      (at,int(bool(r['trusted']) and not req.invalidate),lab,run_id))
            return self._clock_event(c,lab,run_id)
        return self._mutate(b,write)

    def clock(self,lab,run_id):
        safe_id(run_id)
        with self.store._transaction() as c:return {**read_clock(c,lab,run_id),'test_only':True}

    def _policy(self,c,target):
        return _dict(c.execute('SELECT * FROM policies WHERE lab=? AND kind=? AND logical=?',target.key()).fetchone())

    def _no_open(self,c,target):
        require(not c.execute("SELECT 1 FROM operations WHERE lab=? AND kind=? AND logical=? AND state NOT IN ('FAILED','SUCCEEDED','ROLLED_BACK')",target.key()).fetchone(),
                'LC_CONFLICT','Target has open operation',409)

    def _issuer_available(self,c,target):
        """A fully staged CA candidate is not the selected issuer. Keep the
        confirmed CA available until explicit selection; other open intents
        (including ambiguous issuance) block use.
        """
        op=c.execute("""SELECT o.* FROM operations o WHERE lab=? AND kind=? AND logical=?
            AND state NOT IN ('FAILED','SUCCEEDED','ROLLED_BACK')""",target.key()).fetchone()
        if op is None:return None
        d=self.store._target(c,target)
        require(target.kind=='issuer' and op['state']=='STAGED' and op['result_id']==d['candidate_id'] and
                c.execute("SELECT 1 FROM renewal_jobs WHERE op_id=? AND phase='DONE'",(op['op_id'],)).fetchone(),
                'LC_CONFLICT','Issuer has an unresolved operation',409)
        return dict(op)

    def set_policy(self,target,req,idem):
        require(isinstance(req,Policy),'INVALID_REQUEST','Expected Policy',422)
        b=self._binding(target.lab,'policy-set',{'target':target.model_dump(),'request':req.model_dump()},idem)
        def write(c):
            d=self.store._target(c,target);self._no_open(c,target);p=self._policy(c,target)
            require(p['revision']==req.expected_revision,'LC_CONFLICT','Policy revision conflict',409)
            c.execute('UPDATE policies SET threshold_seconds=?,retry_max=?,retry_delay_seconds=?,auto_rollback=?,revision=revision+1 WHERE lab=? AND kind=? AND logical=?',
                      (req.threshold_seconds,req.retry_max,req.retry_delay_seconds,int(req.auto_rollback),*target.key()))
            # Policy changes invalidate an outstanding target CAS as well.
            c.execute('UPDATE deployments SET revision=revision+1 WHERE lab=? AND kind=? AND logical=?',target.key())
            self.store._event(c,target,self.actor,d['health'],'POLICY_SET',from_state=d['health'])
            return self._policy(c,target)
        return self._mutate(b,write)

    def _local(self,c,target,clock_id,*,optional=False):
        row=c.execute('SELECT * FROM deployments WHERE lab=? AND kind=? AND logical=?',target.key()).fetchone()
        require(row is not None or optional,'NOT_FOUND','Lifecycle target not found',404)
        d=dict(row) if row else None
        s=c.execute('SELECT * FROM generation_snapshots WHERE lab=? AND kind=? AND logical=?',target.key()).fetchone()
        return d,dict(s) if s else None,self._policy(c,target) if d else None,evaluation(c,target.lab,clock_id)

    @staticmethod
    def _refs(d):return [d['confirmed_id'],d['candidate_id']] if d else []

    def _capture(self,target,clock_id,*,optional=False):
        with self.store._transaction() as c:return self._local(c,target,clock_id,optional=optional)

    def _cas(self,c,target,local,clock_id,*,optional=False,allow_staged_issuer=False):
        current=self._local(c,target,clock_id,optional=optional)
        # Real clocks intentionally advance; only the run clock revision is CAS'd.
        require(current[:3]==local[:3] and (clock_id is None or current[3]==local[3]),'LC_CONFLICT','Target, policy or clock changed during observation',409)
        if allow_staged_issuer:self._issuer_available(c,target)
        else:self._no_open(c,target)
        return current[3]

    def _observe(self,target,obj,observer):
        if target.kind=='issuer':
            require(observer is None,'INVALID_REQUEST','Issuer selection is not a DUT observation',422)
            return 'ISSUER_SELECTION'
        require(callable(observer),'LC_OBSERVATION_REQUIRED','Explicit trusted simulated observation required',409)
        obs=observer(target)
        x=obj['components'][0]
        expected=CertificateRef(object_id=obj['object_id'],fingerprint_sha256=x['fingerprint_sha256'],spki_sha256=x['spki_sha256'])
        require(isinstance(obs,SimulatedObservation) and obs.target==target and obs.certificate==expected,
                'LC_OBSERVATION_MISMATCH','Simulated certificate observation does not match target',409)
        return 'SIMULATED'

    def _make_target(self,c,target):
        require(c.execute('SELECT count(*) FROM deployments WHERE lab=?',(target.lab,)).fetchone()[0]<self.store.limits.targets_per_lab,'LC_QUOTA','Target limit reached',409)
        c.execute("INSERT INTO deployments(lab,kind,logical,health,revision,fence) VALUES(?,?,?,'UNINITIALIZED',0,0)",target.key())
        c.execute('INSERT INTO policies VALUES(?,?,?,NULL,3,5,0,0)',target.key())
        self.store._event(c,target,self.actor,'UNINITIALIZED','CREATED')

    def _save(self,c,target,snap,active,candidate,mode,clock,reason,*,proof=None):
        h=snapshot_hash(snap);fp=snap['objects'][active]['components'][0]['fingerprint_sha256'];at=iso(now())
        old=self.store._target(c,target)
        c.execute("UPDATE deployments SET desired_id=?,confirmed_id=?,candidate_id=?,health='CONFIRMED',revision=revision+1,observed_fp=?,observed_at=? WHERE lab=? AND kind=? AND logical=?",
                  (active,active,candidate,fp,at,*target.key()))
        c.execute('INSERT INTO generation_snapshots VALUES(?,?,?,?,?,?) ON CONFLICT(lab,kind,logical) DO UPDATE SET latest_id=excluded.latest_id,snapshot_hash=excluded.snapshot_hash,observation_mode=excluded.observation_mode',
                  (*target.key(),snap['latest_id'],h,mode))
        c.execute('INSERT OR IGNORE INTO confirmed_history VALUES(?,?,?,?,?,?)',(*target.key(),active,fp,proof or mode))
        if target.kind=='leaf' and reason=='REGISTERED':
            c.execute('INSERT INTO simulated_devices VALUES(?,?,?,?,0,NULL)',(*target.key(),active))
        self.store._event(c,target,self.actor,'CONFIRMED',reason,from_state=old['health'],evaluation_at=clock['evaluation_at'],evidence=h)
        return {**self.store._target(c,target),'latest_issued_id':snap['latest_id'],'snapshot_sha256':h,'observation_mode':mode,
                'proof_of_possession':'NOT_PERFORMED','evaluation_at':clock['evaluation_at']}

    def register(self,target,req,idem,*,observer=None):
        require(isinstance(req,Registration) and type(req) is Registration,'INVALID_REQUEST','Expected Registration',422)
        b=self._binding(target.lab,'register',{'target':target.model_dump(),'request':req.model_dump()},idem)
        replay=self._lookup(b)
        if replay is not None:return replay
        local=self._capture(target,req.clock_id,optional=True);d,stored,_,clock=local
        require((d is None and req.expected_revision==0) or (d is not None and d['revision']==req.expected_revision and d['health']=='UNINITIALIZED' and d['confirmed_id'] is None and stored is None),
                'LC_CONFLICT','Registration requires uninitialized target and current revision',409)
        snap=snapshot(self.normal,target,[req.object_id]);obj=snap['objects'][req.object_id]
        require_selectable(obj,clock);mode=self._observe(target,obj,observer)
        require(snapshot(self.normal,target,[req.object_id])==snap,'LC_RECONCILE_REQUIRED','Normal objects changed during observation',409)
        def write(c):
            clock=self._cas(c,target,local,req.clock_id,optional=True);require_selectable(obj,clock)
            if d is None:self._make_target(c,target)
            return self._save(c,target,snap,req.object_id,None,mode,clock,'REGISTERED')
        return self._mutate(b,write)

    def status(self,target,clock_id=None):
        local=self._capture(target,clock_id);d,stored,p,clock=local
        snap=snapshot(self.normal,target,self._refs(d));h=snapshot_hash(snap)
        current=self._capture(target,clock_id)
        require(current[:3]==local[:3] and (clock_id is None or current[3]==clock),'LC_CONFLICT','Target or clock changed while reading',409)
        drift=stored is not None and stored['snapshot_hash']!=h
        views={i:evaluate(obj,clock,p['threshold_seconds']) for i,obj in snap['objects'].items()}
        active=views.get(d['confirmed_id'])
        if stored:
            require(active is not None and active['components'][0]['fingerprint_sha256']==d['observed_fp'],
                    'LC_NOT_READY','Registered fingerprint does not match pinned certificate',503)
        safe=bool(active and active['chain_valid'] and not active['revocation_recorded'])
        real_safe=bool(d['confirmed_id'] and evaluate(snap['objects'][d['confirmed_id']],{'trusted':1,'evaluation_at':iso(now())})['chain_valid'])
        health=d['health']
        if health=='CONFIRMED' and (drift or not safe or not real_safe):health='BLOCKED'
        return {**d,'effective_health':health,'latest_issued_id':snap['latest_id'],'observed_snapshot_sha256':h,
                'registered_snapshot_sha256':stored['snapshot_hash'] if stored else None,'reconciliation_required':drift,
                'observation_mode':stored['observation_mode'] if stored else None,'proof_of_possession':'NOT_PERFORMED',
                'policy':p,'clock':clock,'validity':views,'test_only':True}

    def acknowledge(self,target,req,idem,*,observer=None):
        require(isinstance(req,ReconcileSelection),'INVALID_REQUEST','Expected ReconcileSelection',422)
        b=self._binding(target.lab,'acknowledge',{'target':target.model_dump(),'request':req.model_dump()},idem)
        replay=self._lookup(b)
        if replay is not None:return replay
        local=self._capture(target,req.clock_id);d,stored,_,clock=local
        require(stored and d['health']=='CONFIRMED' and d['revision']==req.expected_revision,'LC_CONFLICT','Target is not an eligible confirmed registration',409)
        snap=snapshot(self.normal,target,self._refs(d));require(snapshot_hash(snap)==req.expected_snapshot,'LC_RECONCILE_REQUIRED','Observed snapshot changed',409)
        active=snap['objects'][d['confirmed_id']];require_selectable(active,clock);mode=self._observe(target,active,observer)
        require(snapshot(self.normal,target,self._refs(d))==snap,'LC_RECONCILE_REQUIRED','Normal objects changed during observation',409)
        def write(c):
            t=self._cas(c,target,local,req.clock_id);require_selectable(active,t)
            return self._save(c,target,snap,d['confirmed_id'],d['candidate_id'],mode,t,'RECONCILED')
        return self._mutate(b,write)

    def select_candidate(self,target,req,idem):
        require(target.kind=='issuer' and target.logical!='root','INVALID_REQUEST','Only intermediate issuer candidates supported',422)
        require(isinstance(req,CandidateSelection),'INVALID_REQUEST','Expected CandidateSelection',422)
        b=self._binding(target.lab,'select-candidate',{'target':target.model_dump(),'request':req.model_dump()},idem)
        replay=self._lookup(b)
        if replay is not None:return replay
        local=self._capture(target,req.clock_id);d,stored,_,clock=local
        require(stored and d['health']=='CONFIRMED' and d['revision']==req.expected_revision,'LC_CONFLICT','Target revision or state conflict',409)
        before=snapshot(self.normal,target,self._refs(d));require(snapshot_hash(before)==req.expected_snapshot,'LC_RECONCILE_REQUIRED','Observed snapshot changed',409)
        expanded=snapshot(self.normal,target,[*self._refs(d),req.object_id]);require(expanded['latest_id']==before['latest_id'] and all(expanded['objects'][i]==v for i,v in before['objects'].items()),'LC_RECONCILE_REQUIRED','Normal objects changed',409)
        obj=expanded['objects'][req.object_id];active=d['confirmed_id']
        require(obj['generation']>expanded['objects'][active]['generation'],'LC_CONFLICT','Candidate must be newer than selected issuer',409)
        require_selectable(obj,clock,future_candidate=True)
        # Store only references that remain selected, plus the latest generation.
        snap={'latest_id':expanded['latest_id'],'objects':{i:expanded['objects'][i] for i in {active,req.object_id,expanded['latest_id']}}}
        def write(c):
            t=self._cas(c,target,local,req.clock_id);require_selectable(obj,t,future_candidate=True)
            return self._save(c,target,snap,active,req.object_id,'ISSUER_SELECTION',t,'CANDIDATE_SELECTED')
        return self._mutate(b,write)

    def select_issuer(self,target,req,idem):
        require(target.kind=='issuer' and target.logical!='root','INVALID_REQUEST','Only intermediate issuer selection supported',422)
        require(isinstance(req,CandidateSelection),'INVALID_REQUEST','Expected CandidateSelection',422)
        b=self._binding(target.lab,'select-issuer',{'target':target.model_dump(),'request':req.model_dump()},idem)
        replay=self._lookup(b)
        if replay is not None:return replay
        local=self._capture(target,req.clock_id);d,stored,_,clock=local
        require(stored and d['health']=='CONFIRMED' and d['revision']==req.expected_revision and d['candidate_id']==req.object_id,'LC_CONFLICT','Explicit candidate selection required',409)
        before=snapshot(self.normal,target,self._refs(d));h=snapshot_hash(before)
        require(h==req.expected_snapshot,'LC_RECONCILE_REQUIRED','Observed snapshot changed',409)
        obj=before['objects'][req.object_id];require_selectable(obj,clock)
        require(h==stored['snapshot_hash'],'LC_RECONCILE_REQUIRED','Explicit reselection required after Normal change',409)
        with self.normal.store.transaction() as tx:
            require(snapshot_tx(tx,target,self._refs(d))==before,'LC_RECONCILE_REQUIRED','Normal issuer changed during selection',409)
            reject_compromised(tx,target.lab,[obj])
        snap={'latest_id':before['latest_id'],'objects':{i:before['objects'][i] for i in {req.object_id,before['latest_id']}}}
        def write(c):
            t=self._cas(c,target,local,req.clock_id,allow_staged_issuer=True);require_selectable(obj,t)
            op=self._issuer_available(c,target)
            if op:
                require(op['result_id']==req.object_id and op['revision']<self.store.limits.transitions_per_operation,
                        'LC_CONFLICT','Staged issuer operation does not match selection',409)
                c.execute("UPDATE operations SET state='SUCCEEDED',reason='ISSUER_SELECTED',revision=revision+1,updated_at=? WHERE op_id=?",(iso(now()),op['op_id']))
                self.store._event(c,target,self.actor,'SUCCEEDED','ISSUER_SELECTED',op_id=op['op_id'],from_state='STAGED',evaluation_at=t['evaluation_at'],evidence=snapshot_hash(snap))
            return self._save(c,target,snap,req.object_id,None,'ISSUER_SELECTION',t,'ISSUER_SELECTED')
        return self._mutate(b,write)

    def root_status(self,lab,clock_id=None):
        with self.store._transaction() as c:clock=evaluation(c,lab,clock_id)
        obj=root_snapshot(self.normal,lab)
        if clock_id is not None:
            with self.store._transaction() as c:
                require(evaluation(c,lab,clock_id)==clock,'LC_CONFLICT','Clock changed while reading',409)
        return {**evaluate(obj,clock),'test_only':True}

    def issuer_for_issuance(self,target,clock_id=None):
        require(target.kind=='issuer','INVALID_REQUEST','Expected issuer target',422)
        s=self.status(target,clock_id)
        require(s['effective_health']=='CONFIRMED','LC_RECONCILE_REQUIRED','Issuer not safely selected',409)
        with self.store._transaction() as c:
            self._issuer_available(c,target)
            require(self.store._target(c,target)['revision']==s['revision'] and
                    (clock_id is None or evaluation(c,target.lab,clock_id)==s['clock']),
                    'LC_CONFLICT','Issuer selection changed while reading',409)
        obj=s['validity'][s['confirmed_id']]
        with self.normal.store.transaction() as tx:
            observed=snapshot_tx(tx,target,[s['confirmed_id'],s['candidate_id']])
            require(snapshot_hash(observed)==s['observed_snapshot_sha256'],'LC_RECONCILE_REQUIRED','Normal issuer changed while reading',409)
            reject_compromised(tx,target.lab,[observed['objects'][s['confirmed_id']]])
        return {'issuer_object_id':obj['object_id'],'issuer_id':target.logical,
                'issuer_generation_id':None if obj['hierarchy']=='direct' else f'{target.logical}-g{obj["generation"]:03d}',
                'snapshot_sha256':s['observed_snapshot_sha256'],'revision':s['revision'],'test_only':True}
