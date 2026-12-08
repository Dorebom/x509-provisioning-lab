"""Strict internal metadata contracts. No credential or opaque payload fields."""
from datetime import datetime, timezone
from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

Id = Annotated[str, StringConstraints(pattern=r'^[a-z0-9][a-z0-9_-]{0,47}$', max_length=48)]
Hash = Annotated[str, StringConstraints(pattern=r'^[a-f0-9]{64}$', min_length=64, max_length=64)]
ObjectId = Annotated[str, StringConstraints(pattern=r'^(ca|cset)-[a-f0-9]{32}$', min_length=35, max_length=37)]
OpId = Annotated[str, StringConstraints(pattern=r'^lcop-[a-f0-9]{32}$', min_length=37, max_length=37)]
Kind = Literal['leaf', 'issuer']
Health = Literal['UNINITIALIZED', 'CONFIRMED', 'UNKNOWN', 'BLOCKED']
State = Literal['REQUESTING','RETRY_WAIT','STAGED','VALIDATING','APPLYING','CONFIRMING','UNKNOWN','ROLLING_BACK','RECOVERY_REQUIRED','FAILED','SUCCEEDED','ROLLED_BACK']
Action = Literal['renew','activate','rollback']
Reason = Literal['CREATED','REQUESTED','TEMPORARY_FAILURE','RETRY','OUTCOME_UNKNOWN','RECONCILE_REQUIRED','FAILED_BEFORE_EFFECT']
TERMINAL = frozenset(('FAILED','SUCCEEDED','ROLLED_BACK'))
# Whole planned graph is documented, but only these safe pre-effect edges are
# executable in WS-01. No generic transition to a successful apply/rollback.
FOUNDATION_EDGES = {
    ('REQUESTING','RETRY_WAIT'): 'TEMPORARY_FAILURE',
    ('RETRY_WAIT','REQUESTING'): 'RETRY',
    ('REQUESTING','FAILED'): 'FAILED_BEFORE_EFFECT',
    ('RETRY_WAIT','FAILED'): 'FAILED_BEFORE_EFFECT',
    ('REQUESTING','UNKNOWN'): 'OUTCOME_UNKNOWN',
    ('UNKNOWN','RECOVERY_REQUIRED'): 'RECONCILE_REQUIRED',
}

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True, frozen=True)

class Target(Strict):
    lab: Id
    kind: Kind
    logical: Id

    def key(self):
        return self.lab, self.kind, self.logical

class Policy(Strict):
    threshold_seconds: int | None = Field(default=None, ge=0, le=315360000)
    retry_max: int = Field(default=3, ge=0, le=10)
    retry_delay_seconds: int = Field(default=5, ge=1, le=3600)
    auto_rollback: bool = False
    expected_revision: int = Field(default=0, ge=0)

class CertificateRef(Strict):
    """Shape only: actual Normal object/chain/PoP validation belongs to WS-02+."""
    object_id: ObjectId
    fingerprint_sha256: Hash
    spki_sha256: Hash

class Intent(Strict):
    action: Action
    expected_revision: int = Field(ge=0)
    request_hash: Hash
    predecessor_id: ObjectId | None = None
    key_source_id: ObjectId | None = None
    issuer_object_id: ObjectId | None = None
    clock_id: Id | None = None

    @model_validator(mode='after')
    def issuer_ref(self):
        if self.issuer_object_id is not None and not self.issuer_object_id.startswith('ca-'):
            raise ValueError('Issuer must be a CA object')
        return self

class Transition(Strict):
    expected_op_revision: int = Field(ge=0)
    state: State
    reason: Reason

class Attempt(Strict):
    stage: Literal['REQUESTING','VALIDATING','APPLYING','CONFIRMING','ROLLING_BACK','RECONCILING']
    result: Literal['TEMPORARY_FAILURE','FAILED','UNKNOWN','OBSERVED']
    reason: Reason
    evaluation_at: str | None = None
    public_evidence_sha256: Hash | None = None

    @field_validator('evaluation_at')
    @classmethod
    def utc_seconds(cls, v):
        if v is not None:
            parsed = datetime.strptime(v, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
            if parsed.isoformat().replace('+00:00','Z') != v:
                raise ValueError('Expected canonical UTC seconds')
        return v

class Registration(Strict):
    object_id: ObjectId
    expected_revision: int = Field(ge=0)
    clock_id: Id | None = None

class SimulatedObservation(Strict):
    """Trusted adapter metadata only; not a device-originated proof of possession."""
    target: Target
    certificate: CertificateRef
    mode: Literal['SIMULATED'] = 'SIMULATED'

class CandidateSelection(Registration):
    expected_snapshot: Hash

class ReconcileSelection(Strict):
    expected_revision: int = Field(ge=0)
    expected_snapshot: Hash
    clock_id: Id | None = None
