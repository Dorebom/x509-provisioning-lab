"""Authenticated bounded REST interface. Uses exactly the shared CLI facade."""
from typing import Annotated
from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.routing import APIRoute
from fastapi.security.utils import get_authorization_scheme_param
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException
from ..v2.api import Principal
from ..v2.errors import LabError, require
from ..fault.models import strict_json
from .scope import scope_for
from .models import Id, Kind, OpId, Policy, CandidateSelection
from .clock import ClockCreate, ClockAdvance
from .renewal import RenewalRequest, RecoveryRenewalRequest
from .public import (PublicLifecycle, MAX_BODY, RegisterRequest, AcknowledgeRequest, ActivateRequest,
                     PublicRollback, OpRequest, StepRequest, DiscardRequest, AbandonRequest)
from .scenario import ScenarioLab, ScenarioCreate, ScenarioId, RunCreate, RunId, RunAdvance


def router(gateway,access,auth,*,signer=None):
    class GuardedRoute(APIRoute):
        def get_route_handler(self):
            handler=super().get_route_handler()
            async def guarded(request:Request):
                try:
                    require(len(request.headers.getlist('authorization'))==1,'UNAUTHORIZED','Valid bearer token required',401)
                    scheme,token=get_authorization_scheme_param(request.headers.get('authorization'))
                    scope=scope_for(access.authenticate(token if scheme.lower()=='bearer' else None))
                    lab=request.path_params['lab']
                    lookup=request.method=='GET' and not self.path.endswith('/ready') or '/operations/' in self.path or '/runs/' in self.path or '/scenarios/{' in self.path
                    scope.require_access(gateway.enabled,lab,object_lookup=lookup,ca=request.method!='GET' and request.path_params.get('kind')=='issuer')
                    allowed={'limit','after'} if request.method=='GET' and self.path.endswith(('/events','/operations','/scenarios','/runs')) else {'clock_id'} if request.method=='GET' and self.path.endswith(('/targets/{kind}/{logical}','/root')) else set()
                    q=request.query_params
                    require(set(q)<=allowed and all(len(q.getlist(k))==1 for k in q),'INVALID_REQUEST','Unexpected or repeated query parameter',422)
                    if request.method in ('POST','PUT'):
                        from .store import _key_hash
                        require(len(request.headers.getlist('idempotency-key'))==1,'INVALID_IDEMPOTENCY_KEY','Exactly one Idempotency-Key required',422)
                        _key_hash(request.headers.get('idempotency-key'))
                        lengths=request.headers.getlist('content-length')
                        require(len(lengths)<=1,'INVALID_REQUEST','Repeated content length',422)
                        if lengths:
                            length=lengths[0];require(length.isascii() and length.isdigit() and len(length)<=20,'INVALID_REQUEST','Invalid content length',422)
                            require(int(length)<=MAX_BODY,'LC_REQUEST_TOO_LARGE','Lifecycle request exceeds byte limit',413)
                        body=bytearray()
                        async for chunk in request.stream():
                            require(len(body)+len(chunk)<=MAX_BODY,'LC_REQUEST_TOO_LARGE','Lifecycle request exceeds byte limit',413);body.extend(chunk)
                        raw=bytes(body)
                        try:require(type(strict_json(raw)) is dict,'INVALID_REQUEST','Expected JSON object',422)
                        except (ValueError,UnicodeError,RecursionError):raise LabError('INVALID_REQUEST','Invalid or ambiguous JSON',422) from None
                        async def receive():return {'type':'http.request','body':raw,'more_body':False}
                        request=Request(request.scope,receive=receive)
                    return await handler(request)
                except (LabError,RequestValidationError,HTTPException):raise
                except Exception:raise LabError('INTERNAL_ERROR','Lifecycle request failed internally',500) from None
            return guarded
    r=APIRouter(prefix='/api/v1/lifecycle/labs/{lab}',tags=['Lifecycle — TEST ONLY / SIMULATED'],route_class=GuardedRoute)
    Actor=Annotated[Principal,Depends(auth)]
    Key=Annotated[str,Header(alias='Idempotency-Key',min_length=1,max_length=128)]
    Limit=Annotated[int,Query(ge=1,le=100)]
    Cursor=Annotated[int,Query(ge=0,le=9223372036854775807)]
    def svc(p,lab):return PublicLifecycle(gateway,scope_for(p),lab,signer=signer)
    def scenarios(p,lab):return ScenarioLab(svc(p,lab))
    @r.get('/ready')
    def ready(lab:Id,p:Actor):return gateway.readiness(scope_for(p),lab)
    @r.get('/root')
    def root(lab:Id,p:Actor,clock_id:Id|None=None):return gateway.root_status(scope_for(p),lab,clock_id)
    @r.get('/targets/{kind}/{logical}')
    def status(lab:Id,kind:Kind,logical:Id,p:Actor,clock_id:Id|None=None):
        s=svc(p,lab);return gateway.status(s.scope,s.target(kind,logical),clock_id)
    @r.get('/targets/{kind}/{logical}/device')
    def device(lab:Id,kind:Kind,logical:Id,p:Actor):return svc(p,lab).device(kind,logical)
    @r.get('/targets/{kind}/{logical}/operations')
    def operations(lab:Id,kind:Kind,logical:Id,p:Actor,after:OpId|None=None,limit:Limit=50):return svc(p,lab).operations(kind,logical,after=after,limit=limit)
    @r.put('/targets/{kind}/{logical}/policy')
    def policy(lab:Id,kind:Kind,logical:Id,body:Policy,p:Actor,key:Key):return svc(p,lab).target_action('policy-set',kind,logical,body,key)
    @r.post('/targets/{kind}/{logical}/register')
    def register(lab:Id,kind:Kind,logical:Id,body:RegisterRequest,p:Actor,key:Key):return svc(p,lab).target_action('register',kind,logical,body,key)
    @r.post('/targets/{kind}/{logical}/acknowledge')
    def acknowledge(lab:Id,kind:Kind,logical:Id,body:AcknowledgeRequest,p:Actor,key:Key):return svc(p,lab).target_action('acknowledge',kind,logical,body,key)
    @r.post('/targets/{kind}/{logical}/candidate')
    def candidate(lab:Id,kind:Kind,logical:Id,body:CandidateSelection,p:Actor,key:Key):return svc(p,lab).target_action('select-candidate',kind,logical,body,key)
    @r.post('/targets/{kind}/{logical}/select-issuer')
    def issuer(lab:Id,kind:Kind,logical:Id,body:CandidateSelection,p:Actor,key:Key):return svc(p,lab).target_action('select-issuer',kind,logical,body,key)
    @r.post('/targets/{kind}/{logical}/renewals',status_code=202)
    def renew(lab:Id,kind:Kind,logical:Id,body:RecoveryRenewalRequest|RenewalRequest,p:Actor,key:Key):return svc(p,lab).target_action('renew',kind,logical,body,key)
    @r.post('/targets/{kind}/{logical}/activate',status_code=202)
    def activate(lab:Id,kind:Kind,logical:Id,body:ActivateRequest,p:Actor,key:Key):return svc(p,lab).target_action('activate',kind,logical,body,key)
    @r.post('/targets/{kind}/{logical}/rollbacks',status_code=202)
    def rollback(lab:Id,kind:Kind,logical:Id,body:PublicRollback,p:Actor,key:Key):return svc(p,lab).target_action('rollback',kind,logical,body,key)
    @r.get('/operations/{id}')
    def operation(lab:Id,id:OpId,p:Actor):return svc(p,lab).operation(id)
    @r.get('/operations/{id}/events')
    def events(lab:Id,id:OpId,p:Actor,after:Cursor=0,limit:Limit=50):
        s=svc(p,lab);return gateway.events(s.scope,lab,id,after=after,limit=limit)
    @r.post('/operations/{id}/step')
    def step(lab:Id,id:OpId,body:StepRequest,p:Actor,key:Key):return svc(p,lab).op_action('step',id,body,key)
    @r.post('/operations/{id}/reconcile')
    def reconcile(lab:Id,id:OpId,body:OpRequest,p:Actor,key:Key):return svc(p,lab).op_action('reconcile',id,body,key)
    @r.post('/operations/{id}/rollback-pending')
    def rollback_pending(lab:Id,id:OpId,body:OpRequest,p:Actor,key:Key):return svc(p,lab).op_action('rollback-pending',id,body,key)
    @r.post('/operations/{id}/discard')
    def discard(lab:Id,id:OpId,body:DiscardRequest,p:Actor,key:Key):return svc(p,lab).op_action('discard',id,body,key)
    @r.post('/clocks',status_code=201)
    def clock_create(lab:Id,body:ClockCreate,p:Actor,key:Key):return svc(p,lab).clock_action('clock-create',body,key)
    @r.get('/clocks/{id}')
    def clock(lab:Id,id:Id,p:Actor):return {**gateway.clock(scope_for(p),lab,id),'test_only':True}
    @r.post('/clocks/{id}/advance')
    def clock_advance(lab:Id,id:Id,body:ClockAdvance,p:Actor,key:Key):return svc(p,lab).clock_action('clock-advance',body,key,id)
    @r.post('/scenarios',status_code=201)
    def scenario_create(lab:Id,body:ScenarioCreate,p:Actor,key:Key):return scenarios(p,lab).create(body,key)
    @r.get('/scenarios')
    def scenario_list(lab:Id,p:Actor,after:ScenarioId|None=None,limit:Limit=50):return scenarios(p,lab).scenarios(after,limit)
    @r.get('/scenarios/{id}')
    def scenario(lab:Id,id:ScenarioId,p:Actor):return scenarios(p,lab).scenario(id)
    @r.post('/scenarios/{id}/runs',status_code=202)
    def start_run(lab:Id,id:ScenarioId,body:RunCreate,p:Actor,key:Key):return scenarios(p,lab).start(id,body,key)
    @r.get('/scenarios/{id}/runs')
    def run_list(lab:Id,id:ScenarioId,p:Actor,after:RunId|None=None,limit:Limit=50):return scenarios(p,lab).runs(id,after,limit)
    @r.get('/runs/{id}')
    def report(lab:Id,id:RunId,p:Actor):return scenarios(p,lab).report(id)
    @r.post('/runs/{id}/advance')
    def advance(lab:Id,id:RunId,body:RunAdvance,p:Actor,key:Key):return scenarios(p,lab).advance(id,body,key)
    return r
