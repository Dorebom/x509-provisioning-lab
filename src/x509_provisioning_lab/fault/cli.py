"""Local trusted CLI adapter; no API token required, but explicit opt-in."""
from pathlib import Path
from ..v2.errors import LabError, require
from ..v2.store import check_path, write_file
from .gateway import FaultGateway
from .scope import FaultScope, fault_enabled
from .models import FaultExport
import os

COMMANDS={
    'fault-catalog':(), 'fault-ready':(), 'fault-create':('lab',),
    'fault-scenarios':('lab',), 'fault-info':('id',), 'fault-run':('id',),
    'fault-runs':('id',), 'fault-run-info':('id',), 'fault-inspect':('id',),
    'fault-export':('id',), 'fault-audit':('lab',),
}


def add_commands(sub):
    for name,args in COMMANDS.items():
        s=sub.add_parser(name)
        for arg in args:s.add_argument('--'+arg,required=True)
        if name in ('fault-create','fault-export'):s.add_argument('--json-file',type=Path,required=True)
        if name=='fault-run':s.add_argument('--json-file',type=Path,help='Optional empty JSON request {}')
        if name in ('fault-create','fault-run'):s.add_argument('--idempotency-key')
        if name in ('fault-scenarios','fault-runs','fault-audit'):
            s.add_argument('--limit',type=int,default=50);s.add_argument('--after',type=int if name=='fault-audit' else str,default=0 if name=='fault-audit' else None)
        if name=='fault-export':s.add_argument('--out',type=Path,required=True,help='New ZIP directly under artifacts/exports/')


def read_bounded(path,limit):
    if path is None:return b'{}'
    with path.open('rb') as f:raw=f.read(limit+1)
    require(len(raw)<=limit,'FAULT_REQUEST_TOO_LARGE','Fault request exceeds byte limit',413)
    return raw


def parse_request(model,path,limit):
    from .models import strict_json
    from pydantic import ValidationError
    try:return model.model_validate(strict_json(read_bounded(path,limit)))
    except (ValidationError,ValueError,TypeError,RecursionError) as exc:raise LabError('INVALID_REQUEST','Fault request does not match the schema',422) from exc


def output_path(artifacts,path):
    # Only a single safe basename or an absolute path exactly under exports.
    # Reject Win32 reserved names, alternate data streams, trailing dots,
    # case/space aliases and traversal independent of host OS.
    import re
    base=check_path(artifacts/'exports')
    require(path.is_absolute() or len(path.parts)==1,'UNSAFE_PATH','Output must be a new ZIP directly under artifacts/exports/')
    out=check_path(path if path.is_absolute() else base/path)
    require(out.parent==base and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\.zip',out.name) is not None and out.name.split('.')[0].upper() not in {'CON','PRN','AUX','NUL',*(f'COM{i}' for i in range(1,10)),*(f'LPT{i}' for i in range(1,10))},'UNSAFE_PATH','Output must be a safe new ZIP directly under artifacts/exports/')
    require(not out.exists(),'ALREADY_EXISTS','Refusing to overwrite an export',409)
    return base,out


def execute(a,normal,artifacts):
    from .models import RunCreate
    scope=FaultScope('local',admin=True,private_export=True)
    gateway=FaultGateway(normal,enabled=fault_enabled(os.environ.get('X509LAB_ENABLE_FAULTS')))
    s=gateway.access(scope);cmd=a.command
    if cmd=='fault-catalog':return s.get_catalog(scope)
    if cmd=='fault-ready':return s.readiness(scope)
    if cmd=='fault-create':return s.create_scenario(scope,a.lab,s.parse_scenario_json(read_bounded(a.json_file,gateway.limits.request_bytes)),idem=a.idempotency_key)
    if cmd=='fault-scenarios':return s.scenarios(scope,a.lab,after=a.after,limit=a.limit)
    if cmd=='fault-audit':return s.audit(scope,a.lab,after=a.after,limit=a.limit)
    lab=s.object_lab(scope,a.id,scenario=cmd in ('fault-info','fault-run','fault-runs'))
    if cmd=='fault-info':return s.get_scenario(scope,lab,a.id)
    if cmd=='fault-run':return s.run_scenario(scope,lab,a.id,parse_request(RunCreate,a.json_file,gateway.limits.request_bytes),idem=a.idempotency_key)
    if cmd=='fault-runs':return s.runs(scope,lab,a.id,after=a.after,limit=a.limit)
    if cmd=='fault-run-info':return s.get_run(scope,lab,a.id)
    if cmd=='fault-inspect':return s.inspect_run(scope,lab,a.id)
    if cmd=='fault-export':
        req=parse_request(FaultExport,a.json_file,gateway.limits.request_bytes)
        base,out=output_path(artifacts,a.out)
        data=s.export(scope,lab,a.id,req)
        base.mkdir(exist_ok=True,mode=0o700)
        write_file(out,data)
        return {'archive':str(out),'bytes':len(data)}
    raise LabError('INTERNAL_ERROR','Unknown fault command',500)
