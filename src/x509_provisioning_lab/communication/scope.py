"""Trusted scope; never deserialized from request JSON."""
from dataclasses import dataclass
from ..v2.errors import require
from ..v2.store import safe_id

@dataclass(frozen=True)
class CommunicationScope:
    actor: str
    admin: bool = False
    labs: frozenset[str] = frozenset()
    communication_access: bool = False
    private_export: bool = False
    fault_access: bool = False
    lifecycle_access: bool = False
    def __post_init__(self):
        safe_id(self.actor)
        require(type(self.labs) is frozenset and all(type(getattr(self,k)) is bool for k in ('admin','communication_access','private_export','fault_access','lifecycle_access')), 'INVALID_AUTH_CONFIG','Invalid communication scope')
        for lab in self.labs:safe_id(lab)
    def require_access(self, enabled, lab, *, lookup=False, private=False, admin=False):
        require(enabled is True,'CM_DISABLED','Communication mode is disabled',403)
        require(self.admin or self.communication_access,'FORBIDDEN','Communication permission required',403)
        safe_id(lab)
        require(self.admin or lab in self.labs,'NOT_FOUND' if lookup else 'FORBIDDEN','Communication object not found' if lookup else 'Lab access denied',404 if lookup else 403)
        require(not private or self.private_export,'FORBIDDEN','Private key permission required',403)
        require(not admin or self.admin,'FORBIDDEN','Administrator required',403)

def communication_enabled(value=None):
    require(value is None or type(value) is str and value in ('0','1'),'INVALID_COMMUNICATION_CONFIG','Communication mode must be 0 or 1')
    return value=='1'

def scope_for(principal):
    return CommunicationScope(principal.actor,principal.admin,principal.labs,principal.communication_access,principal.private_export,principal.fault_access,principal.lifecycle_access)
