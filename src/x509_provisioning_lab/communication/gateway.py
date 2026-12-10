"""Trusted internal communication commands; public transport remains read-only."""
import ssl
from contextlib import ExitStack
from ..v2.errors import LabError,require
from ..v2 import pki
from ..v2.service import cert_from
from .scope import CommunicationScope
from .models import Plan,Start,Abandon
from .store import CommunicationStore,Limits
from .source import resolve
from .native import run_native
from .native_runtime import recover_idle, claim
from .store import LOCK_NAME
from ..lifecycle.store import _initialization_lock

class CommunicationGateway:
    def __init__(self,normal,*,enabled=False,limits=None,fault_mode=False,lifecycle_mode=False):
        require(all(type(v) is bool for v in (enabled,fault_mode,lifecycle_mode)),'INVALID_COMMUNICATION_CONFIG','Expected Boolean modes')
        self.normal=normal;self.enabled=enabled;self.fault_mode=fault_mode;self.lifecycle_mode=lifecycle_mode
        self.limits=Limits() if limits is None else limits
        require(isinstance(self.limits,Limits),'INVALID_COMMUNICATION_CONFIG','Expected communication limits')
        self._store=None
        if enabled:
            try:
                self._store=CommunicationStore(normal.store.base.parent,self.limits)
                with _initialization_lock(self._store.artifacts,lock_name=LOCK_NAME):
                    recover_idle(self._store.base,validate_owner=self._store.validate_native_owner)
            except (LabError,OSError):self._store=None
    def _access(self,scope,lab,*,lookup=False,private=False,admin=False):
        require(isinstance(scope,CommunicationScope),'FORBIDDEN','Trusted communication scope required',403)
        scope.require_access(self.enabled,lab,lookup=lookup,private=private,admin=admin)
        require(self._store is not None,'CM_NOT_READY','Communication repository unavailable; preserve for inspection',503)
        with self.normal.store.transaction() as tx:tx.lab(lab)
        return self._store
    def readiness(self,scope,lab):return self._access(scope,lab).check_integrity()
    def capabilities(self,scope,lab):
        self._access(scope,lab).check_integrity()
        return {'version':1,'stage':'WS01','test_only':True,'network_enabled':False,'implemented':['readiness','capabilities','internal_normal_pinning','internal_intent','internal_abandon'],
                'planned_tls_versions':['1.2','1.3'],'native_tls_available':False,'internal_native_tls_available':ssl.HAS_TLSv1_2 and ssl.HAS_TLSv1_3,'fault_adapter_available':False,'lifecycle_adapter_available':False,'mqtt_available':False,'lan_available':False}
    def _resolve(self,scope,lab,plan,*,material=False):return resolve(self.normal,scope,lab,plan,fault_enabled=self.fault_mode,lifecycle_enabled=self.lifecycle_mode,material=material)
    def create_run(self,scope,lab,plan,key):
        s=self._access(scope,lab,private=True);require(isinstance(plan,Plan),'INVALID_REQUEST','Expected Plan',422);plan=Plan.model_validate(plan)
        old=s.replay(scope.actor,lab,'create',plan.model_dump(mode='json'),key)
        if old is not None:return old
        pins,h,_=self._resolve(scope,lab,plan);return s.create(scope.actor,lab,plan,pins,h,key)
    def status(self,scope,lab,run_id):return self._access(scope,lab,lookup=True).status(lab,run_id)
    def begin_intent(self,scope,lab,run_id,req,key):
        s=self._access(scope,lab,lookup=True,private=True);require(isinstance(req,Start),'INVALID_REQUEST','Expected Start',422);req=Start.model_validate(req)
        s.replay(scope.actor,lab,'begin',[run_id,req.model_dump(mode='json')],key)
        plan,h=s.plan(lab,run_id);_,fresh,_=self._resolve(scope,lab,plan)
        require(fresh==h,'CM_SOURCE_DRIFT','Pinned source changed',409)
        return s.begin(scope.actor,lab,run_id,req,key,h)
    def acquire_material(self,scope,lab,run_id,attempt_id,fence):
        """Trusted in-process only; encrypted Leaf material, never API/CLI output.
        Commit an audit event before handing bytes to a future worker. No network
        effect, key export, CA key read, plaintext disk file or session key log.
        """
        s=self._access(scope,lab,lookup=True,private=True);require(type(fence) is int and fence>0,'INVALID_REQUEST','Expected positive fence',422)
        s.authorize_material(scope.actor,lab,run_id,attempt_id,fence)
        plan,h=s.plan(lab,run_id)
        # Persist authorization before reading encrypted key bytes or using a key.
        s.record_material(scope.actor,lab,run_id,attempt_id,fence,h)
        _,fresh,m=self._resolve(scope,lab,plan,material=True)
        require(h==fresh,'CM_SOURCE_DRIFT','Pinned source changed',409)
        # Validate actual encrypted key and its matching leaf before authorizing use.
        for side in ('client','server'):
            if side in m:
                try:
                    key=pki.decode_key(m[side]['leaf.key.pem'],self.normal.secrets.leaf,'leaf');pki.match_key(key,cert_from(m[side]['certificate-chain.pem']))
                except (LabError,ValueError,TypeError) as exc:raise LabError('CM_KEY_UNAVAILABLE','Leaf key cannot be loaded',409) from exc
        s.confirm_material(scope.actor,lab,run_id,attempt_id,fence,h)
        return m
    def abandon(self,scope,lab,run_id,req,key):
        s=self._access(scope,lab,lookup=True,admin=True);require(isinstance(req,Abandon),'INVALID_REQUEST','Expected Abandon',422);req=Abandon.model_validate(req)
        with _initialization_lock(s.artifacts,lock_name=LOCK_NAME):
            old=s.replay(scope.actor,lab,'abandon',[run_id,req.model_dump(mode='json')],key)
            if old is not None:return old
            status=s.status(lab,run_id)
            if status['state']=='UNKNOWN' and status['attempt']:
                recover_idle(s.base,target=(lab,run_id,status['attempt']['attempt_id']),validate_owner=s.validate_native_owner)
            return s.abandon(scope.actor,lab,run_id,req,key)

    def execute_native(self,scope,lab,run_id,req,key):
        """Internal only. Coordinate assignment briefly; execute under slot
        owner lease, allowing different Labs to proceed concurrently. A stale
        or live worker cannot be abandoned/reused without quiescence proof.
        """
        s=self._access(scope,lab,lookup=True,private=True)
        require(isinstance(req,Start),'INVALID_REQUEST','Expected Start',422);req=Start.model_validate(req)
        with ExitStack() as lifetime:
            with _initialization_lock(s.artifacts,lock_name=LOCK_NAME):
                old=s.replay(scope.actor,lab,'begin',[run_id,req.model_dump(mode='json')],key)
                if old is not None:return old
                pins=s.status(lab,run_id)['source_refs']
                for pin in pins.values():
                    require(not pin.get('revoked_at') and not pin.get('issuer_revoked_at') and not pin.get('root',{}).get('revoked_at'),'CM_NOT_APPLICABLE','Revoked normal source',409)
                plan,_=s.plan(lab,run_id)
                intent=self.begin_intent(scope,lab,run_id,req,key)
                slot=claim(s.base,lab,run_id,intent,lifetime,validate_owner=s.validate_native_owner)
            material=self.acquire_material(scope,lab,run_id,intent['attempt_id'],intent['fence'])
            result=run_native(plan,material,self.normal.secrets.leaf,slot=slot)
            require(result.verdict!='ERROR','CM_UNKNOWN',f'Test execution inconclusive: client={result.client.phase}/{result.client.outcome}, server={result.server.phase}/{result.server.outcome}; explicit recovery required',409)
            return s.complete_native(scope.actor,lab,run_id,intent['attempt_id'],intent['fence'],result)
