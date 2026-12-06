"""Strict API/CLI contract. No private keys or passwords accepted in JSON."""
from typing import Annotated, Literal
from datetime import datetime, timezone
import re
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator, field_validator, StrictBool

Id = Annotated[str, StringConstraints(pattern=r'^[a-z0-9][a-z0-9_-]{0,47}$', min_length=1, max_length=48)]
Text = Annotated[str, StringConstraints(min_length=1, max_length=128, strip_whitespace=True)]
Seconds = Annotated[int, Field(strict=True, ge=1, le=315360000)]
SubjectText = Annotated[str, StringConstraints(min_length=1, max_length=128)]
ISO_TIME = re.compile(r'\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)', re.ASCII)

def parse_timestamp(value):
    if value is None:
        return None
    try:
        if isinstance(value, str):
            if not ISO_TIME.fullmatch(value):
                raise ValueError('ISO 8601 date-time with UTC offset required')
            value = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
            raise ValueError('Timezone offset required')
        value.astimezone(timezone.utc)  # Check range without changing the serialized request offset.
        return value
    except (OverflowError, ValueError, TypeError) as exc:
        raise ValueError('Invalid ISO 8601 date-time or UTC range') from exc

class Model(BaseModel):
    model_config = ConfigDict(extra='forbid', str_max_length=65536)

class LabCreate(Model):
    lab_id: Id
    hierarchy: Literal['direct', 'intermediate'] = 'intermediate'

class Validity(Model):
    validity_seconds: Seconds | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    backdate_seconds: Annotated[int, Field(strict=True, ge=0, le=86400)] | None = None

    @field_validator('not_before', 'not_after', mode='before')
    @classmethod
    def iso_only(cls, v):
        return parse_timestamp(v)

    @model_validator(mode='after')
    def validate_times(self):
        if any(v is not None and (v.tzinfo is None or v.utcoffset() is None) for v in (self.not_before, self.not_after)):
            raise ValueError('timezone offset required')
        if self.not_after is not None and self.validity_seconds is not None:
            raise ValueError('not_after and validity_seconds are mutually exclusive')
        if self.not_before is not None and self.backdate_seconds is not None:
            raise ValueError('not_before and backdate_seconds are mutually exclusive')
        return self

class RootCreate(Validity):
    name: Text = 'Local X509 Lab Root CA'

class IssuerCreate(Validity):
    issuer_id: Id
    name: Text | None = None
    @field_validator('issuer_id')
    @classmethod
    def reserved(cls, v):
        if v == 'root':
            raise ValueError('root is reserved')
        return v

class IssuerRenew(Validity):
    key_mode: Literal['new', 'reuse'] = 'new'

class SAN(Model):
    type: Literal['URI','DNS','IP']
    value: Annotated[str, StringConstraints(min_length=1,max_length=1024)]

class ExactSubject(Model):
    """Persisted, signed CSR attributes; never normalize on renewal."""
    common_name: SubjectText | None = None
    organization: SubjectText | None = None
    organizational_unit: SubjectText | None = None

class Subject(ExactSubject):
    """Public request fields retain v0.2.0 whitespace normalization."""
    common_name: Text | None = None
    organization: Text | None = None
    organizational_unit: Text | None = None

class Issue(Validity):
    subject_id: Id
    issuer_id: Id
    issuer_generation_id: Annotated[str, StringConstraints(pattern=r'^[a-z0-9][a-z0-9_-]{0,47}-g[0-9]{3,10}$',max_length=61)] | None = None
    role: Literal['client','server','dual'] = 'client'
    kind: Literal['dut','peer','other'] = 'other'
    key_source: Literal['generate','csr'] = 'generate'
    key_algorithm: Literal['EC-P256'] = 'EC-P256'
    subject: Subject | None = None
    san: Annotated[list[SAN], Field(max_length=32)] | None = None
    csr_pem: Annotated[str, StringConstraints(max_length=65536)] | None = None
    csr_der_b64: Annotated[str, StringConstraints(max_length=65536)] | None = None

    @model_validator(mode='after')
    def source_matches(self):
        n = sum(x is not None for x in (self.csr_pem,self.csr_der_b64))
        if (self.key_source=='csr' and n!=1) or (self.key_source=='generate' and n!=0):
            raise ValueError('provide exactly one CSR for csr key_source only')
        return self

class Renew(Validity):
    key_mode: Literal['new','reuse','csr'] = 'new'
    issuer_id: Id | None = None
    issuer_generation_id: Annotated[str, StringConstraints(pattern=r'^[a-z0-9][a-z0-9_-]{0,47}-g[0-9]{3,10}$',max_length=61)] | None = None
    csr_pem: Annotated[str, StringConstraints(max_length=65536)] | None = None
    csr_der_b64: Annotated[str, StringConstraints(max_length=65536)] | None = None
    @model_validator(mode='after')
    def csr_matches(self):
        n=sum(x is not None for x in (self.csr_pem,self.csr_der_b64))
        if (self.key_mode=='csr' and n!=1) or (self.key_mode!='csr' and n!=0):
            raise ValueError('provide exactly one CSR for csr key_mode only')
        return self

class Export(Model):
    format: Literal['pem','der'] = 'pem'  # both packaged as ZIP
    include_private_key: StrictBool = False
    key_encryption: Literal['encrypted','unencrypted'] = 'encrypted'
    @model_validator(mode='after')
    def explicit(self):
        if self.key_encryption=='unencrypted' and not self.include_private_key:
            raise ValueError('explicit private key export required')
        return self

class Verify(Model):
    at: datetime | None = None
    time_untrusted: StrictBool = False
    check_key: StrictBool = True
    @field_validator('at', mode='before')
    @classmethod
    def iso_only(cls,v):
        return parse_timestamp(v)
    @model_validator(mode='after')
    def offset(self):
        if self.at is not None and (self.at.tzinfo is None or self.at.utcoffset() is None):
            raise ValueError('timezone offset required')
        return self

class Revoke(Model):
    reason: Literal['lab-simulated-revocation','key-compromise','superseded','ca-compromise'] = 'lab-simulated-revocation'

class IssuerRevoke(Revoke):
    issuer_generation_id: Annotated[str, StringConstraints(pattern=r'^[a-z0-9][a-z0-9_-]{0,47}-g[0-9]{3,10}$',max_length=61)]
