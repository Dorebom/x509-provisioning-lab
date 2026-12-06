"""Strict recipe and internal publication contracts, not arbitrary artifact APIs."""
from datetime import datetime, timezone
from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator
from ..v2.models import parse_timestamp
from ..v2 import san_profile
from ..v2.errors import LabError
from .catalog import FAULT_TYPES, TIME_FAULTS, expected_for
from . import CATALOG_VERSION

class Model(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True, str_max_length=65536, frozen=True, revalidate_instances='always')

Id = Annotated[str, StringConstraints(pattern=r'^[a-z0-9][a-z0-9_-]{0,47}$',max_length=48)]
CsetId = Annotated[str, StringConstraints(pattern=r'^cset-[a-f0-9]{32}$',min_length=37,max_length=37)]
CaId = Annotated[str, StringConstraints(pattern=r'^ca-[a-f0-9]{32}$',min_length=35,max_length=35)]
ScenarioId = Annotated[str, StringConstraints(pattern=r'^scn-[a-f0-9]{32}$',min_length=36,max_length=36)]
RunId = Annotated[str, StringConstraints(pattern=r'^frun-[a-f0-9]{32}$',min_length=37,max_length=37)]
Hash = Annotated[str, StringConstraints(pattern=r'^[a-f0-9]{64}$',min_length=64,max_length=64)]
Text = Annotated[str, StringConstraints(min_length=1,max_length=128)]
Side = Literal['dut','peer']
Role = Literal['client','server','dual']
Format = Literal['pem','der']


def timestamp(value):
    """Canonical UTC seconds. Reject rather than silently truncate subseconds."""
    t = parse_timestamp(value)
    if t is None or t.microsecond:
        raise ValueError('UTC-offset timestamp with whole seconds required')
    return t.astimezone(timezone.utc)


def printable(value):
    if not value.strip() or not all(c.isprintable() for c in value):
        raise ValueError('Nonempty printable text required')
    return value

class ReferenceTime(Model):
    mode: Literal['run_time','fixed'] = 'run_time'
    at: datetime | None = None
    @field_validator('at',mode='before')
    @classmethod
    def parse(cls,v):
        return None if v is None else timestamp(v)
    @model_validator(mode='after')
    def mode_matches(self):
        if (self.mode=='fixed') != (self.at is not None) or (self.mode=='run_time' and 'at' in self.model_fields_set and self.at is None):
            # Canonical dump excludes unset/None; explicit null with run_time is rejected.
            raise ValueError('fixed requires at; run_time forbids at')
        return self

class ReferenceIdentity(Model):
    type: Literal['DNS','IP','URI']
    value: Annotated[str,StringConstraints(min_length=1,max_length=1024)]
    @model_validator(mode='after')
    def validate_identity(self):
        try:
            normalized={'DNS':san_profile.dns_name,'IP':san_profile.ip_address,'URI':san_profile.uri_name}[self.type](self.value)
        except LabError as exc:
            raise ValueError('Invalid reference identity') from exc
        object.__setattr__(self,'value',str(normalized))
        return self

class EmptyParams(Model): pass
class TimeParams(Model):
    offset_seconds: Annotated[int,Field(ge=1,le=86400)] = 60
class WrongIntermediateParams(Model):
    replacement_issuer_object_id: CaId
class InvalidSANParams(Model):
    variant: Literal['malformed_uri','empty_extension'] = 'malformed_uri'
class MixedGenerationParams(Model):
    replacement_set_id: CsetId
    component: Literal['key','intermediate']
class WrongEKUParams(Model):
    verify_purpose: Literal['client','server']

PARAM_TYPES = {**dict.fromkeys(TIME_FAULTS,TimeParams), 'wrong_intermediate':WrongIntermediateParams,
               'invalid_san':InvalidSANParams,'mixed_generation':MixedGenerationParams,'wrong_eku':WrongEKUParams}

class ScenarioCreate(Model):
    name: Text
    dut_set_id: CsetId
    peer_set_id: CsetId
    target: Side
    fault_type: Literal[FAULT_TYPES]
    parameters: TimeParams | WrongIntermediateParams | InvalidSANParams | MixedGenerationParams | WrongEKUParams | EmptyParams = Field(default_factory=EmptyParams)
    reference_time: ReferenceTime = Field(default_factory=ReferenceTime)
    artifact_format: Format = 'pem'
    reference_identity: ReferenceIdentity | None = None
    revision_of: ScenarioId | None = None

    @field_validator('name')
    @classmethod
    def name_text(cls,v): return printable(v)

    @model_validator(mode='before')
    @classmethod
    def discriminate_parameters(cls, data):
        if isinstance(data,dict) and isinstance(data.get('fault_type'),str) and data['fault_type'] in FAULT_TYPES:
            data=dict(data)
            t=PARAM_TYPES.get(data['fault_type'],EmptyParams)
            raw=data.get('parameters',{})
            if isinstance(raw,BaseModel): raw=raw.model_dump()
            data['parameters']=t.model_validate(raw)
        return data

    @model_validator(mode='after')
    def validate_recipe(self):
        if self.dut_set_id==self.peer_set_id:
            raise ValueError('DUT and Peer must be distinct sets')
        if type(self.parameters) is not PARAM_TYPES.get(self.fault_type,EmptyParams):
            raise ValueError('Invalid parameters for fault type')
        if self.fault_type=='san_mismatch' and self.reference_identity is None:
            raise ValueError('reference_identity required')
        if self.fault_type in ('corrupt_leaf_pem','corrupt_leaf_der') and self.artifact_format!=self.fault_type[-3:]:
            raise ValueError('Fault requires matching artifact format')
        return self

class RunCreate(Model): pass

class Expected(Model):
    stage: Text
    outcome: Literal['reject','policy_dependent']
    conditions: list[Text] = Field(min_length=1,max_length=16)

class SourceRef(Model):
    set_id: CsetId
    subject_id: Id
    generation: Annotated[int,Field(ge=1)]
    role: Role
    key_source: Literal['generate','csr']
    key_exportable: bool
    chain_depth: Literal[2,3]
    issuer_id: Id
    issuer_object_id: CaId
    issuer_generation_id: str | None = None
    root_id: CaId
    fingerprint_sha256: Hash
    issuer_fingerprint_sha256: Hash
    root_fingerprint_sha256: Hash
    source_hashes: dict[str,Hash]

class ReplacementIssuer(Model):
    object_id: CaId
    issuer_id: Id
    generation: Annotated[int,Field(ge=1)]
    root_id: CaId
    fingerprint_sha256: Hash
    source_hashes: dict[str,Hash]

class Sources(Model):
    dut: SourceRef
    peer: SourceRef
    replacement_set: SourceRef | None = None
    replacement_issuer: ReplacementIssuer | None = None

class Scenario(Model):
    scenario_id: ScenarioId
    lab_id: Id
    recipe: ScenarioCreate
    recipe_sha256: Hash
    sources: Sources
    catalog_version: Literal[1] = CATALOG_VERSION
    test_only: Literal[True] = True
    expected: Expected
    created_at: datetime
    @field_validator('created_at',mode='before')
    @classmethod
    def parse(cls,v): return timestamp(v)

class KeyPlan(Model):
    kind: Literal['normal','external','fault','replacement','corrupt']
    source_set_id: CsetId | None = None
    @model_validator(mode='after')
    def check_source(self):
        if (self.kind in ('normal','external','replacement')) != (self.source_set_id is not None):
            raise ValueError('Key plan source mismatch')
        return self

class Inspection(Model):
    # Internal receipt from the future independent Inspector; never accepted by a public endpoint.
    status: Literal['INTENDED_FAULT_CONFIRMED']
    dut_test_performed: Literal[False] = False
    checks: list[Text] = Field(min_length=1,max_length=32)

class RunDraft(Model):
    """Only a trusted generator/Inspector may provide this internal candidate."""
    generator_version: Text
    reference_at: datetime
    snapshot_at: datetime
    intended_changes: list[Text] = Field(min_length=1,max_length=32)
    expected_absent: list[Text] = Field(default_factory=list,max_length=32)
    expected_malformed: list[Text] = Field(default_factory=list,max_length=32)
    presented_chain: dict[Side,list[Text]]
    trust_overrides: dict[Side,Text] = Field(default_factory=dict)
    key_plan: dict[Side,KeyPlan]
    inspection: Inspection
    @field_validator('reference_at','snapshot_at',mode='before')
    @classmethod
    def parse(cls,v): return timestamp(v)

class RunManifest(RunDraft):
    fault_run_id: RunId
    scenario_id: ScenarioId
    lab_id: Id
    status: Literal['FIXTURE_READY'] = 'FIXTURE_READY'
    test_only: Literal[True] = True
    target: Side
    fault_type: Literal[FAULT_TYPES]
    catalog_version: Literal[1] = CATALOG_VERSION
    recipe_sha256: Hash
    artifact_format: Format
    sources: Sources
    expected: Expected
    created_at: datetime
    artifact_sha256: dict[str,Hash]
    @field_validator('created_at',mode='before')
    @classmethod
    def parse_created(cls,v): return timestamp(v)


def json_data(model):
    """Same canonical field representation for persistence and replay."""
    return model.model_dump(mode='json',exclude_none=True)

class FaultExport(Model):
    """Explicit, side-specific fixture export; format is fixed by the Run."""
    side: Side
    include_private_key: bool = False
    key_encryption: Literal['encrypted','unencrypted'] = 'encrypted'

    @model_validator(mode='after')
    def explicit_key_request(self):
        if not self.include_private_key and self.key_encryption=='unencrypted':
            raise ValueError('Unencrypted output requires explicit private key export')
        return self


def strict_json(raw):
    """Reject ambiguous duplicate keys and nonstandard JSON constants."""
    import json
    def pairs(items):
        obj={}
        for key,value in items:
            if key in obj:raise ValueError('Duplicate JSON key')
            obj[key]=value
        return obj
    def invalid_constant(_):raise ValueError('Invalid JSON constant')
    return json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,parse_constant=invalid_constant)
