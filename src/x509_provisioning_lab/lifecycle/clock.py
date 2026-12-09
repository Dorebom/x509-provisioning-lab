"""Bounded, explicitly advanced UTC evaluation clocks; no OS clock mutation."""
from datetime import datetime, timedelta, timezone
from typing import Literal
from pydantic import Field, field_validator
from .models import Strict, Id
from ..v2.errors import LabError, require
from ..v2.pki import iso, now

MAX_ADVANCE=315360000

def parse_utc(value):
    if type(value) is not str: raise ValueError('Expected canonical UTC seconds')
    parsed=datetime.strptime(value,'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    if iso(parsed)!=value: raise ValueError('Expected canonical UTC seconds')
    return parsed

class ClockCreate(Strict):
    run_id: Id
    evaluation_at: str
    dedicated_lab: Literal[True]  # trusted caller explicitly declares an isolated test lab
    trusted: bool = True

    @field_validator('dedicated_lab',mode='before')
    @classmethod
    def require_declaration(cls,v):
        if v is not True:raise ValueError('Explicit dedicated test lab declaration required')
        return v

    @field_validator('evaluation_at')
    @classmethod
    def validate_time(cls,v):
        parse_utc(v);return v

class ClockAdvance(Strict):
    seconds: int = Field(ge=0,le=MAX_ADVANCE)
    expected_revision: int = Field(ge=0)
    invalidate: bool = False


def read_clock(c,lab,run_id):
    row=c.execute('SELECT * FROM clocks WHERE lab=? AND run_id=?',(lab,run_id)).fetchone()
    require(row is not None,'NOT_FOUND','Evaluation clock not found',404)
    return dict(row)


def evaluation(c,lab,run_id):
    if run_id is None:return {'run_id':None,'evaluation_at':iso(now()),'trusted':1,'revision':None}
    return read_clock(c,lab,run_id)


def advance_value(row,req):
    require(row['revision']==req.expected_revision,'LC_CONFLICT','Clock revision conflict',409)
    try: return iso(parse_utc(row['evaluation_at'])+timedelta(seconds=req.seconds))
    except (ValueError,OverflowError) as exc:raise LabError('LC_TIME_RANGE','Evaluation clock overflow',409) from exc
