"""Immutable, bounded scenario definitions and explicit one-step runs.

The runner drives the same public facade used by REST/CLI. No executable
recipes, arbitrary assertions, credentials, file paths or network addresses.
A crashed step is indeterminate and must not be repeated automatically.
"""
import json
import re
from typing import Literal, Annotated
from pydantic import Field, StringConstraints, model_validator
from .models import Strict, Id, Hash, Kind, State, ObjectId, CandidateSelection, TERMINAL
from .clock import ClockAdvance, MAX_ADVANCE, advance_value, evaluation
from .renewal import RenewalRequest
from .public import ActivateRequest, PublicRollback, OpRequest, DiscardRequest, StepRequest, call_id
from .recovery import Fault
from .store import _dict, _key_hash
from .validity import snapshot_tx, snapshot_hash
from ..v2.models import Renew
from ..v2.store import canonical, digest, uid, safe_id
from ..v2.pki import iso, now
from ..v2.errors import LabError, require

ScenarioId = Annotated[str,StringConstraints(pattern=r'^lcs-[a-f0-9]{32}$')]
RunId = Annotated[str,StringConstraints(pattern=r'^lcr-[a-f0-9]{32}$')]
ErrorCode = Annotated[str,StringConstraints(pattern=r'^[A-Z][A-Z0-9_]{0,63}$')]

class Expectation(Strict):
    state: State | None = None
    error_code: ErrorCode | None = None
    confirmed: Literal['INITIAL','LATEST','UNCHANGED'] | None = None
    health: Literal['CONFIRMED','UNKNOWN','BLOCKED'] | None = None
    renewal_required: bool | None = None
    @model_validator(mode='after')
    def nonempty(self):
        if all(v is None for v in self.model_dump().values()):raise ValueError('Expected at least one assertion')
        if self.error_code and self.state:raise ValueError('Expected error and operation state are mutually exclusive')
        return self

class ScenarioRenew(Strict):
    key_mode: Literal['new','reuse'] = 'new'
    issuer_id: Id | None = None
    validity_seconds: int | None = Field(default=None,ge=1,le=315360000)

class ScenarioStep(Strict):
    action: Literal['renew','retry','activate','reconcile','rollback','rollback-pending','discard','select-issuer','clock','status']
    expect: Expectation
    fault: Fault = 'NONE'
    renewal: ScenarioRenew | None = None
    seconds: int = Field(default=0,ge=0,le=MAX_ADVANCE)
    invalidate: bool = False
    @model_validator(mode='after')
    def validate_args(self):
        if (self.action=='renew')!=(self.renewal is not None):raise ValueError('Renewal parameters required only on renew')
        if self.fault!='NONE' and self.action not in ('activate','reconcile','rollback','rollback-pending'):raise ValueError('Fault not supported for this action')
        if self.action!='clock' and (self.seconds or self.invalidate):raise ValueError('Clock options only on clock step')
        return self

class ScenarioCreate(Strict):
    kind: Kind
    logical: Id
    steps: list[ScenarioStep] = Field(min_length=1,max_length=100)
    @model_validator(mode='after')
    def compatible(self):
        if self.kind=='issuer' and any(s.action in ('activate','rollback-pending') or s.fault!='NONE' for s in self.steps):raise ValueError('Issuer selection has no transport fault')
        if self.kind=='leaf' and any(s.action=='select-issuer' for s in self.steps):raise ValueError('Not an issuer scenario')
        if any(s.action=='renew' and ((s.renewal.issuer_id is None)==(self.kind=='leaf')) for s in self.steps):raise ValueError('Leaf renewal requires issuer identity; CA renewal must omit it')
        return self

class RunCreate(Strict):
    expected_revision: int = Field(ge=0)
    expected_snapshot: Hash
    clock_id: Id | None = None
    expected_clock_revision: int | None = Field(default=None,ge=0)
    @model_validator(mode='after')
    def clock_pair(self):
        if (self.clock_id is None)!=(self.expected_clock_revision is None):raise ValueError('Clock ID and revision must be paired')
        return self

class RunAdvance(Strict):
    expected_revision: int = Field(ge=0,le=100)
    seconds: int = Field(default=0,ge=0,le=MAX_ADVANCE)


def check_journal(c):
    """Validate additive journal invariants without requiring any old-version rows."""
    try:
        for r in c.execute('SELECT recipe,recipe_hash FROM lifecycle_scenarios'):
            parsed=ScenarioCreate.model_validate_json(r['recipe'])
            require(canonical(parsed.model_dump(mode='json')).decode()==r['recipe'] and digest(r['recipe'].encode())==r['recipe_hash'],'LC_NOT_READY','Invalid scenario definition',503)
        for r in c.execute('SELECT r.*,s.recipe FROM lifecycle_runs r JOIN lifecycle_scenarios s USING(lab,scenario_id)'):
            recipe=ScenarioCreate.model_validate_json(r['recipe']);pins=json.loads(r['pins'])
            require(r['kind']==recipe.kind and r['logical']==recipe.logical and canonical(pins).decode()==r['pins'] and set(pins)=={'initial_id','target','clock_id','clock_revision','issuers'},'LC_NOT_READY','Invalid scenario run pins',503)
            steps=list(c.execute('SELECT s.step,s.call_id,p.lab,p.actor,p.action,t.result FROM lifecycle_run_steps s JOIN public_calls p USING(call_id) LEFT JOIN lifecycle_step_results t USING(lab,run_id,step) WHERE s.lab=? AND s.run_id=? ORDER BY s.step',(r['lab'],r['run_id'])))
            require(len(steps)<=len(recipe.steps) and all(x['step']==i and x['lab']==r['lab'] and x['actor']==r['actor'] and x['action']=='run-advance' for i,x in enumerate(steps)),'LC_NOT_READY','Invalid scenario step journal',503)
            for i,x in enumerate(steps):
                if x['result'] is None:require(i==len(steps)-1,'LC_NOT_READY','Missing intermediate scenario result',503);continue
                v=json.loads(x['result']);require(canonical(v).decode()==x['result'] and v['verdict'] in ('PASS','FAIL','UNKNOWN') and (v['verdict']=='PASS' or i==len(steps)-1),'LC_NOT_READY','Invalid scenario verdict journal',503)
        for r in c.execute('SELECT * FROM public_calls'):
            safe_id(r['actor']);safe_id(r['lab'])
            require(all(re.fullmatch(r'[a-f0-9]{64}',r[k]) for k in ('key_hash','request_hash')) and r['call_id']=='lcapi-'+digest(canonical([r['actor'],r['lab'],r['key_hash']])),'LC_NOT_READY','Invalid public call binding',503)
        for r in c.execute('SELECT response FROM public_results'):
            value=json.loads(r[0]);require(type(value) is dict and type(value.get('ok')) is bool and canonical(value).decode()==r[0] and set(value)==({'ok','data'} if value['ok'] else {'ok','code','status'}),'LC_NOT_READY','Invalid public result',503)
    except (ValueError,TypeError,KeyError,LabError) as exc:raise LabError('LC_NOT_READY','Invalid scenario journal',503) from exc


def target_pin(s):
    return {k:s[k] for k in ('revision','observed_snapshot_sha256','confirmed_id','candidate_id','desired_id','health','fence')}


def _local_matches(c,store,target,status):
    """Compare the persisted parts of a status at a Lifecycle write boundary."""
    d=store._target(c,target)
    row=c.execute('SELECT snapshot_hash FROM generation_snapshots WHERE lab=? AND kind=? AND logical=?',target.key()).fetchone()
    p=c.execute('SELECT * FROM policies WHERE lab=? AND kind=? AND logical=?',target.key()).fetchone()
    return (all(status.get(k)==v for k,v in d.items()) and row is not None
            and row[0]==status['registered_snapshot_sha256'] and p is not None and dict(p)==status['policy'])


def _normal_transition(normal,target,before,after,step,result,issuers):
    """Validate both ends using one read transaction, not an adopted post pin.

    Only a staged issuance receipt can change the latest issued object. All
    prior references must remain unchanged even if an effect drops a reference.
    """
    ids=set(before['validity'])|set(after['validity'])
    normal.store.check_integrity()
    with normal.store.transaction() as tx:
        snap=snapshot_tx(tx,target,ids)
        old={'latest_id':before['latest_issued_id'],'objects':{i:snap['objects'][i] for i in before['validity']}}
        new={'latest_id':snap['latest_id'],'objects':{i:snap['objects'][i] for i in after['validity']}}
        expected_latest=before['latest_issued_id']
        if step.action in ('renew','retry') and result and result.get('state')=='STAGED':
            expected_latest=result['result_id']
        if not (snapshot_hash(old)==before['observed_snapshot_sha256'] and snap['latest_id']==expected_latest
                and expected_latest==after['latest_issued_id'] and snapshot_hash(new)==after['observed_snapshot_sha256']):return False
        for issuer,status in issuers:
            if snapshot_hash(snapshot_tx(tx,issuer,status['validity']))!=status['observed_snapshot_sha256']:return False
        return True


def _allowed_effect(before,after,action,op):
    """Bound pointer changes to the returned operation, not merely its state."""
    if after['policy']!=before['policy']:return False
    state=op['state'];confirmed=before['confirmed_id'];fence=before['fence']
    if action in ('renew','retry'):
        candidate=op['result_id'] if state=='STAGED' else before['candidate_id']
        return (after['confirmed_id']==confirmed and after['desired_id']==before['desired_id']
                and after['candidate_id']==candidate and after['fence']==fence)
    if action=='select-issuer':
        return (state=='SUCCEEDED' and after['confirmed_id']==after['desired_id']==op['result_id']
                and after['candidate_id'] is None and after['fence']==fence)
    if action=='discard':
        return (state=='FAILED' and after['confirmed_id']==after['desired_id']==confirmed
                and after['candidate_id'] is None and after['fence']==fence)
    effect=op.get('effect')
    if not effect:return False
    if after['fence']!=effect['fence']:return False
    if state in ('SUCCEEDED','ROLLED_BACK','FAILED'):
        expected=effect['from_id'] if state=='FAILED' else effect['to_id']
        return (after['confirmed_id']==after['desired_id']==expected and after['candidate_id'] is None)
    return (state in ('UNKNOWN','RECOVERY_REQUIRED') and after['confirmed_id']==confirmed
            and after['desired_id']==effect['to_id'] and after['candidate_id']==before['candidate_id'])


def _expected_clock(before,step,result,error):
    if before['run_id'] is None:return None
    if step.action!='clock' or error is not None:return before
    req=ClockAdvance(seconds=step.seconds,expected_revision=before['revision'],invalidate=step.invalidate)
    expected={**before,'evaluation_at':advance_value(before,req),'revision':before['revision']+1,
              'trusted':int(bool(before['trusted']) and not step.invalidate)}
    require(result is not None and all(result.get(k)==v for k,v in expected.items()),'LC_CONFLICT','Unexpected clock receipt',409)
    return expected


class ScenarioLab:
    def __init__(self,public):self.p=public;self.store=public.store;self.lab=public.lab;self.actor=public.scope.actor

    def _scenario(self,c,id):return _dict(c.execute('SELECT * FROM lifecycle_scenarios WHERE lab=? AND scenario_id=?',(self.lab,id)).fetchone())
    def _run(self,c,id):return _dict(c.execute('SELECT * FROM lifecycle_runs WHERE lab=? AND run_id=?',(self.lab,id)).fetchone())
    def _authorize(self,recipe,write=False):return self.p.target(recipe.kind,recipe.logical,write=write)
    def create(self,req,key):
        self._authorize(req,True)
        def perform(cid):
            raw=canonical(req.model_dump(mode='json'));id=uid('lcs')
            with self.store._transaction(write=True) as c:
                require(c.execute('SELECT count(*) FROM lifecycle_scenarios WHERE lab=?',(self.lab,)).fetchone()[0]<self.store.limits.targets_per_lab,'LC_QUOTA','Scenario limit reached',409)
                c.execute('INSERT INTO lifecycle_scenarios VALUES(?,?,?,?,?,?)',(self.lab,id,self.actor,raw.decode(),digest(raw),iso(now())))
            return self.scenario(id)
        return self.p._call('scenario-create',key,req.model_dump(mode='json'),perform)
    def scenario(self,id):
        with self.store._transaction() as c:r=self._scenario(c,id)
        return {**r,'recipe':json.loads(r['recipe']),'test_only':True}
    def scenarios(self,after=None,limit=50):
        require(type(limit) is int and 1<=limit<=100,'INVALID_REQUEST','Invalid page limit',422)
        with self.store._transaction() as c:rows=[dict(r) for r in c.execute('SELECT lab,scenario_id,actor,recipe_hash,created_at FROM lifecycle_scenarios WHERE lab=? AND scenario_id>? ORDER BY scenario_id LIMIT ?',(self.lab,after or '',limit+1))]
        return {'items':rows[:limit],'next_after':rows[limit-1]['scenario_id'] if len(rows)>limit else None,'test_only':True}
    def start(self,id,req,key):
        with self.store._transaction() as c:r=self._scenario(c,id)
        recipe=ScenarioCreate.model_validate_json(r['recipe']);t=self._authorize(recipe,True)
        def perform(cid):
            s=self.p.g.status(self.p.scope,t,req.clock_id)
            require(s['revision']==req.expected_revision and s['observed_snapshot_sha256']==req.expected_snapshot and s['effective_health']=='CONFIRMED' and s['candidate_id'] is None and s['confirmed_id'] is not None,'LC_CONFLICT','Scenario requires a current confirmed starting target',409)
            require(req.clock_id is None or s['clock']['revision']==req.expected_clock_revision,'LC_CONFLICT','Clock revision changed',409)
            require(req.clock_id is not None or not any(x.action=='clock' for x in recipe.steps),'INVALID_REQUEST','Clock step requires a pinned evaluation clock',422)
            issuers={}
            for step in recipe.steps:
                if step.renewal and step.renewal.issuer_id:
                    i=self.p.target('issuer',step.renewal.issuer_id)
                    v=self.p.g.status(self.p.scope,i,req.clock_id)
                    require(v['effective_health']=='CONFIRMED','LC_RECONCILE_REQUIRED','Issuer must be selected',409)
                    issuers[i.logical]=target_pin(v)
            pins={'initial_id':s['confirmed_id'],'target':target_pin(s),'clock_id':req.clock_id,'clock_revision':req.expected_clock_revision,'issuers':issuers}
            run=uid('lcr')
            with self.store._transaction(write=True) as c:
                d=self.store._target(c,t)
                require(d['revision']==s['revision'] and not c.execute("SELECT 1 FROM operations WHERE lab=? AND kind=? AND logical=? AND state NOT IN ('FAILED','SUCCEEDED','ROLLED_BACK')",t.key()).fetchone(),'LC_CONFLICT','Target has changed or has open operation',409)
                require(c.execute('SELECT count(*) FROM lifecycle_runs WHERE lab=?',(self.lab,)).fetchone()[0]<self.store.limits.operations_per_lab,'LC_QUOTA','Run limit reached',409)
                c.execute('INSERT INTO lifecycle_runs VALUES(?,?,?,?,?,?,?,?)',(self.lab,run,id,self.actor,t.kind,t.logical,canonical(pins).decode(),iso(now())))
            return self.report(run)
        return self.p._call('run-create',key,{'scenario_id':id,'request':req.model_dump()},perform)
    def runs(self,id,after=None,limit=50):
        require(type(limit) is int and 1<=limit<=100,'INVALID_REQUEST','Invalid page limit',422)
        with self.store._transaction() as c:
            self._scenario(c,id)
            rows=[dict(r) for r in c.execute('SELECT lab,run_id,scenario_id,actor,kind,logical,created_at FROM lifecycle_runs WHERE lab=? AND scenario_id=? AND run_id>? ORDER BY run_id LIMIT ?',(self.lab,id,after or '',limit+1))]
        return {'items':rows[:limit],'next_after':rows[limit-1]['run_id'] if len(rows)>limit else None,'test_only':True}
    def _read(self,id):
        with self.store._transaction() as c:
            run=self._run(c,id);sc=self._scenario(c,run['scenario_id'])
            rows=[dict(x) for x in c.execute('SELECT s.step,s.started_at,r.result,r.finished_at FROM lifecycle_run_steps s LEFT JOIN lifecycle_step_results r USING(lab,run_id,step) WHERE s.lab=? AND s.run_id=? ORDER BY step',(self.lab,id))]
        return run,ScenarioCreate.model_validate_json(sc['recipe']),rows
    def report(self,id):
        run,recipe,rows=self._read(id);items=[]
        for i,step in enumerate(recipe.steps):
            row=rows[i] if i<len(rows) else None
            value=json.loads(row['result']) if row and row['result'] else None
            items.append({'step':i,'action':step.action,'fault':step.fault,'expected':step.expect.model_dump(exclude_none=True),
                          'verdict':value['verdict'] if value else 'UNKNOWN' if row else 'NOT_RUN','actual':value['actual'] if value else None,
                          'started_at':row['started_at'] if row else None,'finished_at':row['finished_at'] if row else None,
                          'evidence_sha256':digest(row['result'].encode()) if value else None})
        done=sum(i['verdict']!='NOT_RUN' and i['finished_at'] is not None for i in items)
        verdict='UNKNOWN' if any(i['verdict']=='UNKNOWN' for i in items) else 'FAIL' if any(i['verdict']=='FAIL' for i in items) else 'PASS' if done==len(items) else 'NOT_COMPLETE'
        return {**run,'pins':json.loads(run['pins']),'revision':done,'verdict':verdict,'steps':items,'observation_mode':'SIMULATED' if recipe.kind=='leaf' else 'ISSUER_SELECTION','test_only':True}
    def advance(self,id,req,key):
        run,recipe,_=self._read(id);t=self._authorize(recipe,True)
        require(run['actor']==self.actor,'FORBIDDEN','Only run owner may advance',403)
        def perform(cid):
            run,recipe,rows=self._read(id);i=len(rows);pins=json.loads(run['pins'])
            require(i==req.expected_revision and i<len(recipe.steps) and all(x['result'] and json.loads(x['result'])['verdict']=='PASS' for x in rows),'LC_CONFLICT','Run is complete, stopped, in flight or stale',409)
            step=recipe.steps[i];require(req.seconds==(step.seconds if step.action=='clock' else 0),'INVALID_REQUEST','Advance seconds must match recipe',422)
            previous=json.loads(rows[-1]['result']) if rows else None
            expected_pin=previous['next_pin'] if previous else pins['target']
            expected_clock=previous['clock_revision'] if previous else pins['clock_revision']
            clock_id=pins['clock_id'];s=self.p.g.status(self.p.scope,t,clock_id)
            require(target_pin(s)==expected_pin and (clock_id is None or s['clock']['revision']==expected_clock),'LC_RECONCILE_REQUIRED','Run target or clock changed outside scenario',409)
            issuer_before={}
            for logical,pin in pins['issuers'].items():
                v=self.p.g.status(self.p.scope,self.p.target('issuer',logical),clock_id)
                require(target_pin(v)==pin,'LC_RECONCILE_REQUIRED','Run issuer changed outside scenario',409)
                issuer_before[logical]=v
            if previous and previous['op_id']:
                require(self.p.operation(previous['op_id'])['revision']==previous['actual']['operation_revision'],'LC_RECONCILE_REQUIRED','Run operation changed outside scenario',409)
            with self.store._transaction(write=True) as c:
                require(c.execute('SELECT count(*) FROM lifecycle_run_steps WHERE lab=? AND run_id=?',(self.lab,id)).fetchone()[0]==i,'LC_CONFLICT','Run advanced concurrently',409)
                require(_local_matches(c,self.store,t,s) and (clock_id is None or evaluation(c,self.lab,clock_id)==s['clock']),'LC_CONFLICT','Target or clock changed',409)
                event_cursor=c.execute('SELECT coalesce(max(seq),0) FROM events WHERE lab=? AND kind=? AND logical=?',t.key()).fetchone()[0]
                if previous and previous['op_id']:
                    require(self.store._op(c,self.lab,previous['op_id'])['revision']==previous['actual']['operation_revision'],'LC_CONFLICT','Run operation changed',409)
                for logical,v in issuer_before.items():
                    require(_local_matches(c,self.store,self.p.target('issuer',logical),v),'LC_CONFLICT','Run issuer changed',409)
                c.execute('INSERT INTO lifecycle_run_steps VALUES(?,?,?,?,?)',(self.lab,id,i,cid,iso(now())))
            old_op=previous['op_id'] if previous else None
            renewal_index=previous['renewal_index'] if previous else None
            result=None;error=None;op_id=old_op;q=None
            # Stable namespaced internal keys, never chosen by scenario recipe.
            action_key='scenario-'+digest(canonical([id,i]))
            with self.store.capture_step_events(t) as own_events:
                try:
                    p=self.p;g=p.g;scope=p.scope
                    common={'expected_revision':s['revision'],'expected_snapshot':s['observed_snapshot_sha256'],'clock_id':clock_id}
                    def op():
                        require(old_op is not None,'LC_CONFLICT','No prior operation in run',409)
                        return p.operation(old_op)
                    if step.action=='renew':
                        q=RenewalRequest(**common,renewal=Renew(**step.renewal.model_dump()));result=p.target_action('renew',t.kind,t.logical,q,action_key);renewal_index=i
                    elif step.action=='retry':
                        require(renewal_index is not None,'LC_CONFLICT','No earlier renewal in run',409)
                        r0=json.loads(rows[renewal_index]['result']);initial=r0['renewal_binding'];q=RenewalRequest.model_validate(initial)
                        original='scenario-'+digest(canonical([id,renewal_index]));result=p.op_action('step',old_op,StepRequest(expected_op_revision=op()['revision'],original_key=original,request=q),action_key)
                    elif step.action=='activate':result=p.target_action('activate',t.kind,t.logical,ActivateRequest(**common,candidate_id=op()['result_id'],expected_op_revision=op()['revision'],fault=step.fault),action_key)
                    elif step.action=='select-issuer':result=p.target_action('select-issuer',t.kind,t.logical,CandidateSelection(**common,object_id=op()['result_id']),action_key);result=p.operation(old_op)
                    elif step.action in ('reconcile','rollback-pending'):result=p.op_action(step.action,old_op,OpRequest(expected_op_revision=op()['revision'],fault=step.fault),action_key)
                    elif step.action=='discard':result=p.op_action('discard',old_op,DiscardRequest(**common,expected_op_revision=op()['revision']),action_key)
                    elif step.action=='rollback':result=p.target_action('rollback',t.kind,t.logical,PublicRollback(**common,object_id=pins['initial_id'],fault=step.fault),action_key)
                    elif step.action=='clock':result=p.clock_action('clock-advance',ClockAdvance(seconds=req.seconds,expected_revision=expected_clock,invalidate=step.invalidate),action_key,clock_id)
                    elif step.action=='status':result={}
                    if result and result.get('op_id'):op_id=result['op_id']
                except LabError as exc:error=exc.code
            # Snapshot and public-only evidence. Unknown transport call is not
            # the same as a deliberately observed engine UNKNOWN state.
            try:after=self.p.g.status(self.p.scope,t,clock_id)
            except LabError:after=None
            current_op=self.p.operation(op_id) if op_id else None
            actual={'error_code':error,'state':current_op['state'] if current_op else None,'op_id':op_id,
                    'confirmed_id':after['confirmed_id'] if after else None,'candidate_id':after['candidate_id'] if after else None,
                    'latest_issued_id':after['latest_issued_id'] if after else None,'health':after['effective_health'] if after else None,
                    'renewal_required':after['validity'].get(after['confirmed_id'],{}).get('renewal_required') if after else None,
                    'evaluation_at':after['clock']['evaluation_at'] if after else None,'observed_fp':after['observed_fp'] if after else None,
                    'operation_revision':current_op['revision'] if current_op else None,'reason':current_op['reason'] if current_op else None,
                    'proof_of_possession':current_op['proof_of_possession'] if current_op else 'NOT_CONFIRMED',
                    'confirmation_evidence':current_op['confirmation_evidence'] if current_op else None}
            e=step.expect;checks=[error==e.error_code]
            for field in ('state','health','renewal_required'):
                if getattr(e,field) is not None:checks.append(actual[field]==getattr(e,field))
            if e.confirmed:checks.append(after is not None and actual['confirmed_id']=={'INITIAL':pins['initial_id'],'LATEST':actual['latest_issued_id'],'UNCHANGED':s['confirmed_id']}[e.confirmed])
            # Guard against drift *inside* the step. A result receipt alone is
            # not authority to adopt arbitrary post-state. Unknown attribution
            # takes precedence over an otherwise matching expectation.
            integrity=True;issuer_after={}
            try:
                require(after is not None,'LC_CONFLICT','Post-state unavailable',409)
                expected_ck=_expected_clock(s['clock'],step,result,error)
                require(expected_ck is None or after['clock']==expected_ck,'LC_CONFLICT','Clock changed outside step',409)
                no_target_effect=step.action in ('status','clock') or error is not None
                if no_target_effect:
                    require(not own_events and target_pin(after)==target_pin(s) and after['registered_snapshot_sha256']==s['registered_snapshot_sha256'],
                            'LC_CONFLICT','Unexpected target change',409)
                    require(not old_op or current_op['revision']==previous['actual']['operation_revision'],'LC_CONFLICT','Unexpected operation change',409)
                else:
                    require(result and current_op and result['op_id']==current_op['op_id'] and result['revision']==current_op['revision'],
                            'LC_CONFLICT','Operation receipt changed',409)
                    require(after['observed_snapshot_sha256']==after['registered_snapshot_sha256'],'LC_CONFLICT','Unregistered post-state',409)
                    require(_allowed_effect(s,after,step.action,current_op),'LC_CONFLICT','Unexpected operation pointer changes',409)
                    if step.action not in ('renew','rollback'):
                        require(op_id==old_op,'LC_CONFLICT','Operation binding changed',409)
                for logical,pin in pins['issuers'].items():
                    v=self.p.g.status(self.p.scope,self.p.target('issuer',logical),clock_id)
                    require(target_pin(v)==pin and (expected_ck is None or v['clock']==expected_ck),'LC_CONFLICT','Issuer changed outside step',409)
                    issuer_after[logical]=v
                require(_normal_transition(self.p.g.normal,t,s,after,step,result,
                        [(self.p.target('issuer',logical),v) for logical,v in issuer_after.items()]),'LC_CONFLICT','Normal changed outside step',409)
            except LabError:integrity=False
            verdict='UNKNOWN' if error=='LC_UNKNOWN' or after is None or not integrity else 'PASS' if all(checks) else 'FAIL'
            with self.store._transaction(write=True) as c:
                if integrity:
                    try:
                        require(_local_matches(c,self.store,t,after) and (expected_ck is None or evaluation(c,self.lab,clock_id)==expected_ck),
                                'LC_CONFLICT','Post-state changed before report',409)
                        events=list(c.execute('SELECT seq,op_id,actor,reason FROM events WHERE lab=? AND kind=? AND logical=? AND seq>?',(*t.key(),event_cursor)))
                        require({r['seq'] for r in events}==own_events,'LC_CONFLICT','External lifecycle events during step',409)
                        allowed_unbound={'EFFECT_CONFIRMED','ISSUER_SELECTED','CANDIDATE_DISCARDED'}
                        require(all(r['actor']==self.actor and (r['op_id']==op_id or r['op_id'] is None and r['reason'] in allowed_unbound) for r in events),
                                'LC_CONFLICT','Unexpected event ownership',409)
                        if step.action in ('renew','rollback') and error is None:
                            binding=c.execute('SELECT op_id FROM idempotency WHERE actor=? AND lab=? AND action=? AND key_hash=?',
                                (self.actor,self.lab,step.action,_key_hash(call_id(self.p.scope,self.lab,action_key)))).fetchone()
                            require(binding is not None and binding[0]==op_id and current_op['expected_revision']==s['revision'],
                                    'LC_CONFLICT','Operation not attributable to step',409)
                        if current_op:
                            require(self.store._op(c,self.lab,op_id)['revision']==current_op['revision'],'LC_CONFLICT','Operation changed before report',409)
                        for logical,v in issuer_after.items():
                            require(_local_matches(c,self.store,self.p.target('issuer',logical),v),'LC_CONFLICT','Issuer changed before report',409)
                    except LabError:integrity=False;verdict='UNKNOWN'
                if not integrity:actual['integrity_error']='LC_SCENARIO_DRIFT'
                evidence={'verdict':verdict,'actual':actual,'next_pin':target_pin(after) if after and integrity else None,'clock_revision':after['clock']['revision'] if after and integrity else None,'op_id':op_id,'renewal_index':renewal_index}
                if step.action=='renew' and q is not None:evidence['renewal_binding']=q.model_dump(mode='json')
                c.execute('INSERT INTO lifecycle_step_results VALUES(?,?,?,?,?)',(self.lab,id,i,canonical(evidence).decode(),iso(now())))
            return self.report(id)
        return self.p._call('run-advance',key,{'run_id':id,'request':req.model_dump()},perform)
