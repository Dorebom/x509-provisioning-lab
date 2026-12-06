"""Transport-independent opt-in boundary; fault startup failures stay isolated."""
from ..v2.errors import LabError, require
from .scope import FaultScope
from .service import FaultService
from .store import FaultLimits

class FaultGateway:
    def __init__(self, normal, *, enabled=False, limits=None):
        require(type(enabled) is bool,'INVALID_FAULT_CONFIG','Fault mode must be Boolean')
        self.enabled=enabled
        self.limits=limits or FaultLimits()
        self.service=None
        if enabled:
            try:
                self.service=FaultService.open(normal.store,normal.store.base.parent,enabled=True,limits=self.limits,secrets=normal.secrets)
            except (LabError,OSError,ValueError):
                # Preserve the broken repository. The existing normal service
                # continues; fault requests report a sanitized 503.
                pass

    def access(self,scope):
        scope.require_fault(self.enabled)
        require(self.service is not None,'FAULT_NOT_READY','Fault repository unavailable; preserve it for inspection',503)
        return self.service


def scope_for(principal):
    return FaultScope(principal.actor,principal.admin,principal.labs,principal.fault_access,principal.private_export)
