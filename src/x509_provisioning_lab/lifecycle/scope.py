"""Trusted scope derived from authenticated principal, never request JSON."""
from dataclasses import dataclass
from ..v2.errors import require
from ..v2.store import safe_id

@dataclass(frozen=True)
class LifecycleScope:
    actor: str
    admin: bool = False
    labs: frozenset[str] = frozenset()
    lifecycle_access: bool = False
    fault_access: bool = False
    private_export: bool = False

    def __post_init__(self):
        safe_id(self.actor)
        require(type(self.labs) is frozenset and all(type(v) is bool for v in (self.admin,self.lifecycle_access,self.fault_access,self.private_export)),
                'INVALID_AUTH_CONFIG','Invalid trusted lifecycle scope')
        for lab in self.labs: safe_id(lab)

    def require_access(self, enabled, lab, *, object_lookup=False, ca=False):
        require(enabled is True,'LC_DISABLED','Lifecycle mode is disabled',403)
        require(self.admin or self.lifecycle_access,'FORBIDDEN','Lifecycle permission required',403)
        safe_id(lab)
        require(self.admin or lab in self.labs,'NOT_FOUND' if object_lookup else 'FORBIDDEN',
                'Lifecycle object not found' if object_lookup else 'Lab access denied',404 if object_lookup else 403)
        require(not ca or self.admin,'FORBIDDEN','Admin permission required for CA operations',403)


def lifecycle_enabled(value=None):
    require(value is None or type(value) is str and value in ('0','1'),
            'INVALID_LIFECYCLE_CONFIG','Lifecycle mode must be 0 or 1')
    return value == '1'


def scope_for(principal):
    return LifecycleScope(principal.actor,principal.admin,principal.labs,principal.lifecycle_access,principal.fault_access,principal.private_export)
