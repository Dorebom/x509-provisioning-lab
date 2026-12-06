"""Authorization boundary for a trusted caller. HTTP authentication is WS-04.

Only authenticated principals (or the trusted local CLI) may construct scopes.
Never accept these fields from a request body.
"""
from dataclasses import dataclass
from ..v2.errors import require
from ..v2.store import safe_id

@dataclass(frozen=True)
class FaultScope:
    actor: str
    admin: bool = False
    labs: frozenset[str] = frozenset()
    fault_access: bool = False
    private_export: bool = False

    def __post_init__(self):
        safe_id(self.actor)
        require(type(self.labs) is frozenset and all(type(x) is bool for x in (self.admin,self.fault_access,self.private_export)),
                'INVALID_AUTH_CONFIG','Invalid trusted fault scope')
        for lab in self.labs: safe_id(lab)

    def require_fault(self, enabled):
        require(enabled is True,'FAULT_MODE_DISABLED','Fault mode is disabled',403)
        require(self.admin or self.fault_access,'FORBIDDEN','Fault permission required',403)

    def require_lab(self, lab, *, object_lookup=False):
        safe_id(lab)
        require(self.admin or lab in self.labs,
                'NOT_FOUND' if object_lookup else 'FORBIDDEN',
                'Fault object not found' if object_lookup else 'Lab access denied',404 if object_lookup else 403)

    def require_admin(self):
        require(self.admin,'FORBIDDEN','Admin permission required',403)

    def require_private(self):
        require(self.private_export,'FORBIDDEN','Private key export permission required',403)


def fault_enabled(value=None):
    require(value is None or type(value) is str and value in ('0','1'),
            'INVALID_FAULT_CONFIG','Fault mode must be 0 or 1')
    return value=='1'
