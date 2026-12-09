"""Local trusted CLI, sharing the same bounded contracts and receipts as REST."""
from pathlib import Path
from pydantic import ValidationError, TypeAdapter
from ..fault.models import strict_json
from ..v2.errors import LabError, require
from .models import Policy, CandidateSelection
from .scope import LifecycleScope
from .clock import ClockCreate, ClockAdvance
from .renewal import RenewalRequest, RecoveryRenewalRequest
from .public import (PublicLifecycle, MAX_BODY, RegisterRequest, AcknowledgeRequest, ActivateRequest,
                     PublicRollback, OpRequest, StepRequest, DiscardRequest, AbandonRequest)
from .scenario import ScenarioLab, ScenarioCreate, RunCreate, RunAdvance

TARGET_MUTATIONS={'policy-set':Policy,'register':RegisterRequest,'acknowledge':AcknowledgeRequest,'select-candidate':CandidateSelection,
                  'select-issuer':CandidateSelection,'renew':RecoveryRenewalRequest|RenewalRequest,'activate':ActivateRequest,'rollback':PublicRollback}
OP_MUTATIONS={'step':StepRequest,'reconcile':OpRequest,'rollback-pending':OpRequest,'discard':DiscardRequest,'abandon':AbandonRequest}
OTHER_MUTATIONS={'clock-create':ClockCreate,'clock-advance':ClockAdvance,'scenario-create':ScenarioCreate,'run':RunCreate,'advance':RunAdvance}


def add_commands(sub):
    lc=sub.add_parser('lifecycle',help='Opt-in Certificate Lifecycle Lab (TEST ONLY)')
    commands=lc.add_subparsers(dest='lifecycle_command',required=True)
    names=['ready','root','status','device','operations','operation','events','clock','scenarios','scenario','runs','run-status',*TARGET_MUTATIONS,*OP_MUTATIONS,*OTHER_MUTATIONS]
    for name in names:
        p=commands.add_parser(name);p.add_argument('--lab',required=True)
        if name in TARGET_MUTATIONS or name in ('status','device','operations'):
            p.add_argument('--kind',choices=['leaf','issuer'],required=True);p.add_argument('--logical',required=True)
        if name in OP_MUTATIONS or name in ('operation','events','clock','clock-advance','scenario','runs','run','run-status','advance'):
            p.add_argument('--id',required=True)
        if name in TARGET_MUTATIONS or name in OP_MUTATIONS or name in OTHER_MUTATIONS:
            p.add_argument('--idempotency-key',required=True);p.add_argument('--json-file',type=Path,required=True)
        if name in ('status','root'):p.add_argument('--clock-id')
        if name in ('events','operations','scenarios','runs'):
            p.add_argument('--limit',type=int,default=50);p.add_argument('--after',type=int if name=='events' else str,default=0 if name=='events' else None)


def read(model,path):
    try:
        with path.open('rb') as f:raw=f.read(MAX_BODY+1)
        require(len(raw)<=MAX_BODY,'LC_REQUEST_TOO_LARGE','Lifecycle request exceeds byte limit',413)
        value=strict_json(raw);require(type(value) is dict,'INVALID_REQUEST','Expected JSON object',422)
        return TypeAdapter(model).validate_python(value)
    except (ValidationError,ValueError,TypeError,RecursionError):raise LabError('INVALID_REQUEST','Lifecycle request does not match schema',422) from None


def execute(a,gateway,*,signer=None):
    scope=LifecycleScope('local',admin=True);lab=a.lab;name=a.lifecycle_command
    if name=='ready':return gateway.readiness(scope,lab)
    p=PublicLifecycle(gateway,scope,lab,signer=signer);s=ScenarioLab(p)
    if name in TARGET_MUTATIONS:return p.target_action(name,a.kind,a.logical,read(TARGET_MUTATIONS[name],a.json_file),a.idempotency_key)
    if name in OP_MUTATIONS:return p.op_action(name,a.id,read(OP_MUTATIONS[name],a.json_file),a.idempotency_key)
    if name in OTHER_MUTATIONS:
        req=read(OTHER_MUTATIONS[name],a.json_file);key=a.idempotency_key
        if name=='clock-create':return p.clock_action(name,req,key)
        if name=='clock-advance':return p.clock_action(name,req,key,a.id)
        if name=='scenario-create':return s.create(req,key)
        if name=='run':return s.start(a.id,req,key)
        if name=='advance':return s.advance(a.id,req,key)
    if name=='root':return gateway.root_status(scope,lab,a.clock_id)
    if name=='status':return gateway.status(scope,p.target(a.kind,a.logical),a.clock_id)
    if name=='device':return p.device(a.kind,a.logical)
    if name=='operations':return p.operations(a.kind,a.logical,after=a.after,limit=a.limit)
    if name=='operation':return p.operation(a.id)
    if name=='events':return gateway.events(scope,lab,a.id,after=a.after,limit=a.limit)
    if name=='clock':return {**gateway.clock(scope,lab,a.id),'test_only':True}
    if name=='scenarios':return s.scenarios(a.after,a.limit)
    if name=='scenario':return s.scenario(a.id)
    if name=='runs':return s.runs(a.id,a.after,a.limit)
    if name=='run-status':return s.report(a.id)
    raise LabError('INVALID_REQUEST','Unknown lifecycle command',422)
