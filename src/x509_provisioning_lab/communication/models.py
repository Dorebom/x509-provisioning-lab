"""Strict internal foundation contracts. No arbitrary host/path/secret fields."""
from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, StrictBool, model_validator
from ..fault.models import CsetId, CaId, RunId as FaultRunId, Id, Hash, ReferenceIdentity

class Model(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True, frozen=True, revalidate_instances='always', str_max_length=1024)

class NormalRef(Model):
    kind: Literal['normal_set'] = 'normal_set'
    id: CsetId

class FaultRef(Model):
    kind: Literal['fault_run'] = 'fault_run'
    id: FaultRunId
    side: Literal['dut','peer']

class LifecycleRef(Model):
    kind: Literal['lifecycle_confirmed'] = 'lifecycle_confirmed'
    logical: Id
    expected_revision: Annotated[int, Field(ge=0)]

SourceRef = Annotated[NormalRef | FaultRef | LifecycleRef, Field(discriminator='kind')]

class Endpoint(Model):
    role: Literal['dut','peer']
    source: SourceRef | None = None

class SinglePeer(Model):
    """The Lab acts as Peer; external DUT is on literal IPv4 loopback only.

    Server bind defaults to ephemeral port; client must pin a nonzero port.
    No host, URL, path or externally supplied worker parameters.
    """
    side: Literal['client','server']
    port: Annotated[int, Field(ge=0, le=65535)] = 0
    @model_validator(mode='after')
    def port_required(self):
        if self.side == 'client' and not self.port:
            raise ValueError('Single-peer client requires a nonzero port')
        return self

class Plan(Model):
    mode: Literal['tls','mtls']
    protocol: Literal['tls_echo','https']
    tls_version: Literal['1.2','1.3']
    client: Endpoint
    server: Endpoint
    client_root_id: CaId
    server_root_id: CaId | None = None
    server_identity: ReferenceIdentity
    client_identity: ReferenceIdentity | None = None
    # Omit only this optional extension: historical canonical plan/request
    # hashes must remain identical after an offline upgrade.
    single_peer: SinglePeer | None = Field(default=None, exclude_if=lambda x: x is None)
    @model_validator(mode='after')
    def validate_plan(self):
        if self.single_peer and getattr(self, self.single_peer.side).role != 'peer':
            raise ValueError('Single-peer local endpoint must be the Peer role')
        if self.client.role == self.server.role or self.server.source is None or self.server_identity.type not in ('DNS','IP'):
            raise ValueError('Distinct roles and server source/DNS or IP identity required')
        if self.mode == 'mtls':
            if self.client.source is None or self.server_root_id is None or self.client_identity is None or self.client_identity.type != 'URI':
                raise ValueError('Mutual TLS requires both credentials and trust identities')
        elif any(v is not None for v in (self.client.source,self.server_root_id,self.client_identity)):
            raise ValueError('One-way TLS has no client certificate')
        return self

class Start(Model):
    expected_revision: Annotated[int, Field(ge=0, le=2**31-1)]
    previous_attempt: Annotated[str, StringConstraints(pattern=r'^catt-[a-f0-9]{32}$')] | None = None

class Abandon(Model):
    expected_revision: Annotated[int, Field(ge=0, le=2**31-1)]
    quiesced: StrictBool
    reason: Literal['OFFLINE_INSPECTION','INTERRUPTED','NO_WORKER_STARTED']
    @model_validator(mode='after')
    def require_quiescence(self):
        if self.quiesced is not True:raise ValueError('Explicit quiescence required')
        return self

class PeerStop(Model):
    expected_revision: Annotated[int, Field(ge=0, le=2**31-1)]
    attempt_id: Annotated[str, StringConstraints(pattern=r'^catt-[a-f0-9]{32}$')]
