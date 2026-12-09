"""Transport-independent opt-in boundary. Only readiness is exposed over transport in WS-03."""
from ..v2.errors import LabError, require
from .scope import LifecycleScope
from .models import Target
from .store import LifecycleStore, LifecycleLimits

class LifecycleGateway:
    def __init__(self,normal,*,enabled=False,limits=None):
        require(type(enabled) is bool,'INVALID_LIFECYCLE_CONFIG','Lifecycle mode must be Boolean')
        self.enabled=enabled
        self.normal=normal
        self.limits=limits if limits is not None else LifecycleLimits()
        require(isinstance(self.limits,LifecycleLimits),'INVALID_LIFECYCLE_CONFIG','Invalid lifecycle limits')
        self._store=None
        if enabled:
            try:
                self._store=LifecycleStore(normal.store.base.parent,self.limits)
            except (LabError,OSError,ValueError):
                # Preserve corruption; do not stop normal or Fault APIs.
                pass

    def _access(self,scope,lab,*,object_lookup=False,ca=False):
        require(isinstance(scope,LifecycleScope),'FORBIDDEN','Trusted lifecycle scope required',403)
        scope.require_access(self.enabled,lab,object_lookup=object_lookup,ca=ca)
        require(self._store is not None,'LC_NOT_READY','Lifecycle repository unavailable; preserve for inspection',503)
        with self.normal.store.transaction() as tx: tx.lab(lab)
        return self._store

    def readiness(self,scope,lab):
        return self._access(scope,lab).check_integrity()

    # These methods are trusted in-process contracts, not network endpoints.
    def create_target(self,scope,target):
        require(isinstance(target,Target),'INVALID_REQUEST','Expected Target',422)
        return self._access(scope,target.lab,ca=target.kind=='issuer').create_target(target,scope.actor)

    def get_target(self,scope,target):
        require(isinstance(target,Target),'INVALID_REQUEST','Expected Target',422)
        return self._access(scope,target.lab,object_lookup=True).get_target(target)

    def begin_intent(self,scope,target,intent,idem):
        require(isinstance(target,Target),'INVALID_REQUEST','Expected Target',422)
        store=self._access(scope,target.lab,ca=target.kind=='issuer')
        from .models import Intent
        require(isinstance(intent,Intent),'INVALID_REQUEST','Expected Intent',422)
        # Do not revalidate historical idempotent receipts here; they are not
        # new execution authority. For a new registered intent check the observed
        # state and pinned clock before recording. WS-03 revalidates at issuance.
        from .store import _key_hash
        with store._transaction() as c:
            old=c.execute('SELECT 1 FROM idempotency WHERE actor=? AND lab=? AND action=? AND key_hash=?',(scope.actor,target.lab,intent.action,_key_hash(idem))).fetchone()
            d=store._target(c,target)
        if not old:
            manager=self._generation_target(scope,target,write=True)
            if intent.clock_id is not None:
                require(manager.clock(target.lab,intent.clock_id)['trusted']==1,'LC_TIME_UNTRUSTED','Trusted evaluation clock required',409)
            if d['confirmed_id'] is not None:
                state=manager.status(target,intent.clock_id)
                require(state['effective_health']=='CONFIRMED','LC_RECONCILE_REQUIRED','Target requires reconciliation',409)
        return store.begin_intent(target,scope.actor,intent,idem)

    def operation(self,scope,lab,op_id):
        return self._access(scope,lab,object_lookup=True).operation(lab,op_id)

    def transition(self,scope,lab,op_id,change):
        store=self._access(scope,lab,object_lookup=True)
        op=store.operation(lab,op_id)
        scope.require_access(self.enabled,lab,ca=op['kind']=='issuer')
        return store.transition(lab,op_id,scope.actor,change)

    def append_attempt(self,scope,lab,op_id,attempt):
        store=self._access(scope,lab,object_lookup=True)
        op=store.operation(lab,op_id)
        scope.require_access(self.enabled,lab,ca=op['kind']=='issuer')
        return store.append_attempt(lab,op_id,scope.actor,attempt)

    def events(self,scope,lab,op_id,**page):
        return self._access(scope,lab,object_lookup=True).events(lab,op_id,**page)

    def _generation(self,scope,lab,*,ca=False,object_lookup=False):
        from .generation import GenerationManager
        return GenerationManager(self.normal,self._access(scope,lab,ca=ca,object_lookup=object_lookup),scope.actor)

    def _generation_target(self,scope,target,*,write=False):
        require(isinstance(target,Target),'INVALID_REQUEST','Expected Target',422)
        return self._generation(scope,target.lab,ca=write and target.kind=='issuer',object_lookup=not write)

    def create_clock(self,scope,lab,req,idem):
        return self._generation(scope,lab).create_clock(lab,req,idem)

    def advance_clock(self,scope,lab,run_id,req,idem):
        return self._generation(scope,lab).advance_clock(lab,run_id,req,idem)

    def clock(self,scope,lab,run_id):
        return self._generation(scope,lab,object_lookup=True).clock(lab,run_id)

    def set_policy(self,scope,target,req,idem):
        return self._generation_target(scope,target,write=True).set_policy(target,req,idem)

    def register(self,scope,target,req,idem,*,observer=None):
        return self._generation_target(scope,target,write=True).register(target,req,idem,observer=observer)

    def status(self,scope,target,clock_id=None):
        return self._generation_target(scope,target).status(target,clock_id)

    def acknowledge(self,scope,target,req,idem,*,observer=None):
        return self._generation_target(scope,target,write=True).acknowledge(target,req,idem,observer=observer)

    def select_candidate(self,scope,target,req,idem):
        return self._generation_target(scope,target,write=True).select_candidate(target,req,idem)

    def select_issuer(self,scope,target,req,idem):
        return self._generation_target(scope,target,write=True).select_issuer(target,req,idem)

    def issuer_for_issuance(self,scope,target,clock_id=None):
        return self._generation_target(scope,target,write=True).issuer_for_issuance(target,clock_id)

    def root_status(self,scope,lab,clock_id=None):
        return self._generation(scope,lab,object_lookup=True).root_status(lab,clock_id)

    def renew(self,scope,target,req,idem,*,expected_op_revision=None):
        """Trusted internal WS-03 interface; no new public mutation endpoint."""
        require(isinstance(target,Target),'INVALID_REQUEST','Expected Target',422)
        from .renewal import RenewalEngine, RecoveryRenewalRequest
        store=self._access(scope,target.lab,ca=target.kind=='issuer' or isinstance(req,RecoveryRenewalRequest))
        return RenewalEngine(self.normal,store,scope.actor).renew(target,req,idem,expected_op_revision=expected_op_revision)

    def _recovery(self,scope,lab,op_id=None,*,ca=False,signer=None):
        store=self._access(scope,lab,object_lookup=op_id is not None,ca=ca)
        if op_id is not None:
            op=store.operation(lab,op_id)
            scope.require_access(self.enabled,lab,ca=op['kind']=='issuer')
        from .recovery import RecoveryEngine
        return RecoveryEngine(self.normal,store,scope.actor,signer=signer)

    def apply(self,scope,lab,op_id,req,*,fault='NONE',signer=None,expected_op_revision=None):
        return self._recovery(scope,lab,op_id,signer=signer).apply(lab,op_id,req,fault=fault,expected_op_revision=expected_op_revision)

    def reconcile_effect(self,scope,lab,op_id,*,fault='NONE',signer=None,expected_op_revision=None):
        return self._recovery(scope,lab,op_id,signer=signer).reconcile(lab,op_id,fault=fault,expected_op_revision=expected_op_revision)

    def rollback(self,scope,target,req,idem,*,fault='NONE',signer=None):
        require(isinstance(target,Target),'INVALID_REQUEST','Expected Target',422)
        return self._recovery(scope,target.lab,ca=target.kind=='issuer',signer=signer).rollback(target,req,idem,fault=fault)

    def rollback_pending(self,scope,lab,op_id,*,fault='NONE',signer=None,expected_op_revision=None):
        return self._recovery(scope,lab,op_id,signer=signer).rollback_pending(lab,op_id,fault=fault,expected_op_revision=expected_op_revision)

    def abandon_issuance(self,scope,lab,op_id,*,quiesced=False,signer=None,expected_op_revision=None):
        # Operational recovery is administrator-only, with offline quiescence.
        return self._recovery(scope,lab,op_id,ca=True,signer=signer).abandon_issuance(lab,op_id,quiesced=quiesced,expected_op_revision=expected_op_revision)

    def discard_staged(self,scope,lab,op_id,req,*,signer=None,expected_op_revision=None):
        return self._recovery(scope,lab,op_id,signer=signer).discard_staged(lab,op_id,req,expected_op_revision=expected_op_revision)
