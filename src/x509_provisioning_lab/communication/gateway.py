"""Trusted internal communication commands; public transport remains read-only."""
import ssl
import threading
from contextlib import ExitStack
from ..v2.errors import LabError,require
from ..v2 import pki
from ..v2.service import cert_from
from .scope import CommunicationScope
from .models import Plan,Start,Abandon,PeerStop
from .peer import PeerControl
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
        self._peer_lock=threading.Lock();self._peers={}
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
                'planned_tls_versions':['1.2','1.3'],'native_tls_available':False,'internal_native_tls_available':ssl.HAS_TLSv1_2 and ssl.HAS_TLSv1_3,'internal_single_peer_available':ssl.HAS_TLSv1_2 and ssl.HAS_TLSv1_3,'fault_adapter_available':False,'lifecycle_adapter_available':False,'mqtt_available':False,'lan_available':False}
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
            if side in m and 'leaf.key.pem' in m[side]:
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
        return self._execute_native(scope,lab,run_id,req,key)

    def _execute_native(self,scope,lab,run_id,req,key,control=None):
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
                require(bool(plan.single_peer)==bool(control),'INVALID_REQUEST','Use peer_start for single-peer plan',422)
                intent=self.begin_intent(scope,lab,run_id,req,key)
                slot=claim(s.base,lab,run_id,intent,lifetime,validate_owner=s.validate_native_owner)
            if control is not None:control.intent=intent
            material=self.acquire_material(scope,lab,run_id,intent['attempt_id'],intent['fence'])
            opts={} if control is None else {'control':control}
            result=run_native(plan,material,self.normal.secrets.leaf,slot=slot,**opts)
            if result.verdict=='ERROR':
                detail='; '.join(f'{side}={ep.phase}/{ep.outcome}' for side in ('client','server') if (ep:=getattr(result,side)) is not None)
                raise LabError('CM_UNKNOWN','Test execution inconclusive: '+detail+'; explicit recovery required',409)
            if control is None:
                return s.complete_native(scope.actor,lab,run_id,intent['attempt_id'],intent['fence'],result)
            with control.lock:
                require(result.verdict!='STOPPED' or control.stop_call is not None,'CM_UNKNOWN','Unconfirmed stop request',409)
                receipt=s.complete_native(scope.actor,lab,run_id,intent['attempt_id'],intent['fence'],result,stop_call=control.stop_call)
                control.result=receipt
                return receipt

    def peer_start(self,scope,lab,run_id,req,key):
        """Trusted internal explicit start; returns local readiness, not a verdict.

        Caller supplies a previously pinned single-peer Plan. Live status/stop
        are routed to this owning gateway; public API wiring remains WS-06.
        """
        s=self._access(scope,lab,lookup=True,private=True)
        require(isinstance(req,Start),'INVALID_REQUEST','Expected Start',422);req=Start.model_validate(req)
        plan,_=s.plan(lab,run_id)
        require(plan.single_peer is not None,'INVALID_REQUEST','Expected single-peer plan',422)
        old=s.replay(scope.actor,lab,'begin',[run_id,req.model_dump(mode='json')],key)
        if old is not None:return old
        control=PeerControl(scope.actor,lab,run_id,plan.single_peer)
        with self._peer_lock:
            require(run_id not in self._peers,'CM_UNKNOWN','Peer start already pending',409)
            require(len(self._peers)<4,'CM_LIMIT','Peer supervisor quota',429)
            self._peers[run_id]=control
        def supervise():
            try:control.result=self._execute_native(scope,lab,run_id,req,key,control)
            except LabError as exc:control.error=exc
            except Exception:control.error=LabError('CM_UNKNOWN','Peer supervisor failed; inspect locally',409)
            finally:
                with self._peer_lock:self._peers.pop(run_id,None)
                control.done.set();control.ready.set()
        try:threading.Thread(target=supervise,daemon=True).start()
        except BaseException:
            with self._peer_lock:self._peers.pop(run_id,None)
            raise
        require(control.ready.wait(65),'CM_UNKNOWN','Peer readiness not confirmed',409)
        with control.lock:
            if control.error:raise control.error
            if control.result is not None:return control.result
            require(control.frame is not None and control.intent is not None,'CM_UNKNOWN','Peer readiness not confirmed',409)
            return control.view()

    def peer_status(self,scope,lab,run_id):
        s=self._access(scope,lab,lookup=True)
        plan,_=s.plan(lab,run_id)
        require(plan.single_peer is not None,'INVALID_REQUEST','Expected single-peer plan',422)
        with self._peer_lock:control=self._peers.get(run_id)
        if control is not None:
            with control.lock:
                if control.result is None and control.error is None:return control.view()
        return s.status(lab,run_id)

    def peer_stop(self,scope,lab,run_id,req,key):
        s=self._access(scope,lab,lookup=True,private=True)
        require(isinstance(req,PeerStop),'INVALID_REQUEST','Expected PeerStop',422);req=PeerStop.model_validate(req)
        body=[run_id,req.model_dump(mode='json')]
        old=s.replay(scope.actor,lab,'peer-stop',body,key)
        if old is not None:return old
        with self._peer_lock:control=self._peers.get(run_id)
        require(control is not None,'CM_CONFLICT','No live local peer owner; inspect status',409)
        require(control.actor==scope.actor and control.lab==lab,'FORBIDDEN','Peer owner required',403)
        with control.lock:
            require(control.intent is not None and control.intent['attempt_id']==req.attempt_id
                    and control.intent['revision']==req.expected_revision,'CM_CONFLICT','Stale peer revision or attempt',409)
            require(control.result is None and control.error is None and not control.done.is_set(),'CM_CONFLICT','Peer already completed; inspect status',409)
            call=(scope.actor,req,key)
            require(control.stop_call is None or control.stop_call==call,'CM_CONFLICT','Different peer stop already pending',409)
            # The read above is only a fast replay path, not a claim. The
            # transaction must win the durable key before notifying Worker.
            old=s.reserve_peer_stop(scope.actor,lab,run_id,req,key,control.intent['fence'])
            if old is not None:return old
            control.stop_call=call;control.stop_requested.set()
        require(control.done.wait(65),'CM_UNKNOWN','Peer stop not confirmed',409)
        if control.error:raise control.error
        require(control.result is not None,'CM_UNKNOWN','Peer stop not confirmed',409)
        return control.result
