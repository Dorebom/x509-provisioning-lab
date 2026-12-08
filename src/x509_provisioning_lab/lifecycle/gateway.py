"""Transport-independent opt-in boundary. Only readiness is exposed in WS-01."""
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
        return self._access(scope,target.lab,ca=target.kind=='issuer').begin_intent(target,scope.actor,intent,idem)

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
