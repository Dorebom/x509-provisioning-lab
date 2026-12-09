"""Shared REST/CLI boundary. Public calls are journaled before any effect.

A missing result is indeterminate, not a license to replay an effect. Explicit
step/reconciliation uses the engine's existing durable receipt and fences.
"""
import json
from typing import Literal, Annotated
from pydantic import Field, StringConstraints, field_validator
from .models import Strict, Id, Target, Registration, ReconcileSelection, CandidateSelection, Policy, CertificateRef, SimulatedObservation, ObjectId, OpId
from .clock import ClockCreate, ClockAdvance
from .renewal import RenewalRequest, RecoveryRenewalRequest
from .recovery import EffectRequest, RollbackRequest, Fault
from .store import _key_hash, _dict
from .validity import snapshot
from ..v2.store import canonical, digest, safe_id
from ..v2.pki import iso, now
from ..v2.errors import LabError, require

MAX_BODY = 256 * 1024
Key = Annotated[str,StringConstraints(min_length=1,max_length=128)]

class RegisterRequest(Registration):
    # Explicit declaration by test operator; no real-device claim.
    simulated: Literal[True] | None = None

    @field_validator('simulated',mode='before')
    @classmethod
    def explicit_true(cls,v):
        if v is not None and v is not True:raise ValueError('Explicit simulated declaration required')
        return v

class AcknowledgeRequest(ReconcileSelection):
    simulated: Literal[True] | None = None

    @field_validator('simulated',mode='before')
    @classmethod
    def explicit_true(cls,v):
        if v is not None and v is not True:raise ValueError('Explicit simulated declaration required')
        return v

class ActivateRequest(EffectRequest):
    candidate_id: ObjectId
    expected_op_revision: int = Field(ge=0)
    fault: Fault = 'NONE'

class PublicRollback(RollbackRequest):
    fault: Fault = 'NONE'

class OpRequest(Strict):
    expected_op_revision: int = Field(ge=0)
    fault: Fault = 'NONE'

class DiscardRequest(EffectRequest):
    expected_op_revision: int = Field(ge=0)

class StepRequest(Strict):
    expected_op_revision: int = Field(ge=0)
    # Resubmit original request (including CSR if any), never store its body.
    original_key: Key
    request: RecoveryRenewalRequest | RenewalRequest

class AbandonRequest(Strict):
    expected_op_revision: int = Field(ge=0)
    quiesced: Literal[True]

    @field_validator('quiesced',mode='before')
    @classmethod
    def explicit_true(cls,v):
        if v is not True:raise ValueError('Explicit quiescence declaration required')
        return v


def call_id(scope,lab,key):
    return 'lcapi-'+digest(canonical([scope.actor,lab,_key_hash(key)]))


def op_view(row):
    # Do not expose internal receipt keys or arbitrary payloads.
    return {**{k:v for k,v in row.items() if k not in ('normal_idem','normal_actor','normal_operation','request_hash')},'test_only':True}


def result_view(data):
    if isinstance(data,dict) and 'op_id' in data:return op_view(data)
    return {**data,'test_only':True}


class PublicLifecycle:
    def __init__(self,gateway,scope,lab,*,signer=None):
        self.g=gateway;self.scope=scope;self.lab=lab;self.signer=signer
        self.store=gateway._access(scope,lab)

    def _call(self,action,key,params,fn):
        cid=call_id(self.scope,self.lab,key);h=digest(canonical({'action':action,'params':params}))
        with self.store._transaction(write=True) as c:
            old=c.execute('SELECT * FROM public_calls WHERE call_id=?',(cid,)).fetchone()
            if old:
                require(old['request_hash']==h and old['action']==action,'LC_CONFLICT','Idempotency request differs',409)
                r=c.execute('SELECT response FROM public_results WHERE call_id=?',(cid,)).fetchone()
                require(r is not None,'LC_UNKNOWN','Previous public call has no result; inspect operation and reconcile explicitly',409)
                return self._unwrap(json.loads(r['response']))
            require(c.execute('SELECT count(*) FROM public_calls WHERE lab=?',(self.lab,)).fetchone()[0]<self.store.limits.operations_per_lab*10,
                    'LC_QUOTA','Public call limit reached',409)
            c.execute('INSERT INTO public_calls VALUES(?,?,?,?,?,?,?)',(cid,self.lab,self.scope.actor,_key_hash(key),action,h,iso(now())))
        try:
            result={'ok':True,'data':result_view(fn(cid))}
        except LabError as e:
            # Error codes are internal constants, never store exception text.
            result={'ok':False,'code':e.code,'status':e.status}
        except Exception:
            # Leave intent in place. Do not re-execute a possibly committed effect.
            raise LabError('LC_UNKNOWN','Public call outcome unknown; inspect operation',409) from None
        with self.store._transaction(write=True) as c:
            c.execute('INSERT INTO public_results VALUES(?,?,?)',(cid,canonical(result).decode(),iso(now())))
        return self._unwrap(result)

    @staticmethod
    def _unwrap(result):
        if not result['ok']:raise LabError(result['code'],'Lifecycle request rejected; inspect current state',result['status'])
        return result['data']

    def target(self,kind,logical,*,write=False):
        t=Target(lab=self.lab,kind=kind,logical=logical)
        self.scope.require_access(self.g.enabled,self.lab,ca=write and kind=='issuer')
        return t

    def _op(self,op_id,*,write=False):
        o=self.g.operation(self.scope,self.lab,op_id)
        self.scope.require_access(self.g.enabled,self.lab,ca=write and o['kind']=='issuer')
        return o

    def _operation_revision(self,op_id,expected):
        o=self._op(op_id,write=True)
        require(o['revision']==expected,'LC_CONFLICT','Operation revision conflict',409)
        return o

    def operation(self,op_id):
        self._op(op_id)
        with self.store._transaction() as c:
            o=self.store._op(c,self.lab,op_id)
            job=c.execute('SELECT phase,dispatches,retry_at,error_code FROM renewal_jobs WHERE op_id=?',(op_id,)).fetchone()
            step=c.execute('SELECT mode,fence,from_id,to_id FROM effect_steps WHERE op_id=? ORDER BY step DESC LIMIT 1',(op_id,)).fetchone()
            evidence=c.execute("SELECT seq,public_evidence_sha256 FROM events WHERE op_id=? AND reason IN ('EFFECT_CONFIRMED','OLD_CONFIRMED') AND public_evidence_sha256 IS NOT NULL ORDER BY seq DESC LIMIT 1",(op_id,)).fetchone()
        proof=bool(step and o['kind']=='leaf' and o['state'] in ('SUCCEEDED','ROLLED_BACK','FAILED') and evidence)
        return {**op_view(o),'renewal_job':dict(job) if job else None,'effect':dict(step) if step else None,
                'proof_of_possession':'VERIFIED_SIMULATED' if proof else 'NOT_CONFIRMED',
                'confirmation_evidence':dict(evidence) if evidence else None}

    def operations(self,kind,logical,*,after=None,limit=50):
        t=self.target(kind,logical)
        require(type(limit) is int and 1<=limit<=100,'INVALID_REQUEST','Invalid page limit',422)
        if after is not None:require(type(after) is str and len(after)==37 and after.startswith('lcop-'),'INVALID_REQUEST','Invalid cursor',422)
        with self.store._transaction() as c:
            self.store._target(c,t)
            rows=[op_view(dict(r)) for r in c.execute('SELECT * FROM operations WHERE lab=? AND kind=? AND logical=? AND op_id>? ORDER BY op_id LIMIT ?',(*t.key(),after or '',limit+1))]
        return {'items':rows[:limit],'next_after':rows[limit-1]['op_id'] if len(rows)>limit else None,'test_only':True}

    def device(self,kind,logical):
        t=self.target(kind,logical)
        require(t.kind=='leaf','INVALID_REQUEST','Only Leaf devices are simulated',422)
        with self.store._transaction() as c:
            d=self.store._target(c,t)
            r=c.execute('SELECT * FROM simulated_devices WHERE lab=? AND kind=? AND logical=?',t.key()).fetchone()
            return {'observation_mode':'SIMULATED','device':dict(r) if r else None,'last_confirmed_id':d['confirmed_id'],
                    'health':d['health'],'test_only':True}

    def _observer(self,t,obj,declared):
        if t.kind=='issuer':
            require(declared is None,'INVALID_REQUEST','Issuer selection is not a device declaration',422);return None
        require(declared is True,'LC_OBSERVATION_REQUIRED','Explicit simulated registration required',409)
        component=snapshot(self.g.normal,t,[obj])['objects'][obj]['components'][0]
        ref=CertificateRef(object_id=obj,fingerprint_sha256=component['fingerprint_sha256'],spki_sha256=component['spki_sha256'])
        return lambda target:SimulatedObservation(target=target,certificate=ref)

    def target_action(self,action,kind,logical,req,key):
        t=self.target(kind,logical,write=True)
        if isinstance(req,RecoveryRenewalRequest):self.scope.require_access(self.g.enabled,self.lab,ca=True)
        def invoke(cid):
            g=self.g;s=self.scope
            if action=='register':
                return g.register(s,t,Registration.model_validate(req.model_dump(exclude={'simulated'})),cid,observer=self._observer(t,req.object_id,req.simulated))
            if action=='acknowledge':
                d=g.get_target(s,t)
                return g.acknowledge(s,t,ReconcileSelection.model_validate(req.model_dump(exclude={'simulated'})),cid,observer=self._observer(t,d['confirmed_id'],req.simulated))
            if action=='renew':return g.renew(s,t,req,cid)
            if action=='rollback':return g.rollback(s,t,RollbackRequest.model_validate(req.model_dump(exclude={'fault'})),cid,fault=req.fault,signer=self.signer)
            if action=='policy-set':return g.set_policy(s,t,req,cid)
            if action=='select-candidate':return g.select_candidate(s,t,req,cid)
            if action=='select-issuer':return g.select_issuer(s,t,req,cid)
            if action=='activate':
                with self.store._transaction() as c:
                    o=_dict(c.execute("SELECT * FROM operations WHERE lab=? AND kind=? AND logical=? AND action='renew' AND state='STAGED' AND result_id=?",(*t.key(),req.candidate_id)).fetchone())
                self._operation_revision(o['op_id'],req.expected_op_revision)
                return g.apply(s,self.lab,o['op_id'],EffectRequest.model_validate(req.model_dump(exclude={'candidate_id','expected_op_revision','fault'})),fault=req.fault,signer=self.signer,expected_op_revision=req.expected_op_revision)
            raise LabError('INVALID_REQUEST','Unknown target action',422)
        return self._call(action,key,{'target':t.model_dump(),'request':req.model_dump(mode='json')},invoke)

    def op_action(self,action,op_id,req,key):
        o=self._op(op_id,write=True)
        if action=='abandon':self.scope.require_access(self.g.enabled,self.lab,ca=True)
        if action=='step' and isinstance(req.request,RecoveryRenewalRequest):self.scope.require_access(self.g.enabled,self.lab,ca=True)
        def invoke(cid):
            self._operation_revision(op_id,req.expected_op_revision)
            g=self.g;s=self.scope;lab=self.lab
            if action=='step':
                original=call_id(s,lab,req.original_key)
                # Prohibit new issuance via step even if the original intent
                # never reached the underlying renewal engine.
                with self.store._transaction() as c:
                    row=c.execute("SELECT 1 FROM idempotency i JOIN renewal_jobs j USING(op_id) WHERE i.actor=? AND i.lab=? AND i.action='renew' AND i.key_hash=? AND i.op_id=?",(s.actor,lab,_key_hash(original),op_id)).fetchone()
                require(row is not None,'LC_CONFLICT','Original renewal binding not found',409)
                t=self.target(o['kind'],o['logical'],write=True)
                return g.renew(s,t,req.request,original,expected_op_revision=req.expected_op_revision)
            if action=='reconcile':return g.reconcile_effect(s,lab,op_id,fault=req.fault,signer=self.signer,expected_op_revision=req.expected_op_revision)
            if action=='rollback-pending':return g.rollback_pending(s,lab,op_id,fault=req.fault,signer=self.signer,expected_op_revision=req.expected_op_revision)
            if action=='discard':return g.discard_staged(s,lab,op_id,EffectRequest.model_validate(req.model_dump(exclude={'expected_op_revision'})),signer=self.signer,expected_op_revision=req.expected_op_revision)
            if action=='abandon':return g.abandon_issuance(s,lab,op_id,quiesced=req.quiesced,signer=self.signer,expected_op_revision=req.expected_op_revision)
            raise LabError('INVALID_REQUEST','Unknown operation action',422)
        return self._call(action,key,{'op_id':op_id,'request':req.model_dump(mode='json')},invoke)

    def clock_action(self,action,req,key,run_id=None):
        def invoke(cid):
            if action=='clock-create':return self.g.create_clock(self.scope,self.lab,req,cid)
            return self.g.advance_clock(self.scope,self.lab,run_id,req,cid)
        return self._call(action,key,{'run_id':run_id,'request':req.model_dump(mode='json')},invoke)
