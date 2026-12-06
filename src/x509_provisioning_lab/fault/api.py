"""WS-04 REST adapter. Authenticate and cap bodies before JSON parsing."""
from typing import Annotated
from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import Response
from fastapi.routing import APIRoute
from fastapi.security.utils import get_authorization_scheme_param
from starlette.exceptions import HTTPException
from ..v2.errors import LabError, require
from ..v2.api import Principal
from .gateway import FaultGateway, scope_for
from .models import ScenarioCreate, RunCreate, FaultExport, Side, strict_json


def router(normal,access,auth,*,enabled=False,limits=None):
    gateway=FaultGateway(normal,enabled=enabled,limits=limits)

    class GuardedRoute(APIRoute):
        def get_route_handler(self):
            handler=super().get_route_handler()
            async def guarded(request:Request):
                try:
                    require(len(request.headers.getlist('authorization'))<=1,'UNAUTHORIZED','Valid bearer token required',401)
                    scheme,token=get_authorization_scheme_param(request.headers.get('Authorization'))
                    scope=scope_for(access.authenticate(token if scheme.lower()=='bearer' else None))
                    scope.require_fault(gateway.enabled)
                    if self.path.endswith('/fault-ready') or self.path.endswith('/fault-audit'):
                        scope.require_admin()
                    if 'lab' in request.path_params:scope.require_lab(request.path_params['lab'])
                    gateway.access(scope)
                    allowed_query={'side'} if self.path.endswith('/bundle') else {'limit','after'} if request.method=='GET' and self.path.endswith(('/fault-scenarios','/runs','/fault-audit')) else set()
                    query=request.query_params
                    require(set(query)<=allowed_query and all(len(query.getlist(k))==1 for k in query),'INVALID_REQUEST','Unexpected or repeated query parameter',422)
                    require(len(request.headers.getlist('idempotency-key'))<=1,'INVALID_REQUEST','Repeated Idempotency-Key',422)
                    if request.method=='POST':
                        # Limit actual bytes (not just Content-Length), even for
                        # chunked uploads. Replay only the bounded body to FastAPI.
                        cap=gateway.limits.request_bytes
                        length=request.headers.get('content-length')
                        if length is not None:
                            require(length.isascii() and length.isdigit() and len(length)<=20,'INVALID_REQUEST','Invalid request length',422)
                            require(int(length)<=cap,'FAULT_REQUEST_TOO_LARGE','Fault request exceeds byte limit',413)
                        body=bytearray()
                        async for chunk in request.stream():
                            require(len(body)+len(chunk)<=cap,'FAULT_REQUEST_TOO_LARGE','Fault request exceeds byte limit',413)
                            body.extend(chunk)
                        raw=bytes(body)
                        if raw:
                            try:strict_json(raw)
                            except (ValueError,UnicodeError,RecursionError):raise LabError('INVALID_REQUEST','Invalid or ambiguous JSON request',422) from None
                        async def receive():return {'type':'http.request','body':raw,'more_body':False}
                        request=Request(request.scope,receive=receive)
                    return await handler(request)
                except LabError as exc:
                    # A generator/Inspector disagreement is an internal defect,
                    # not a successful fixture or a malformed client request.
                    if self.path.endswith('/runs') and request.method=='POST' and exc.code=='FAULT_INSPECTION_FAILED':
                        raise LabError('INTERNAL_ERROR','Generated fixture failed independent inspection',500) from None
                    raise
                except (RequestValidationError,HTTPException):raise
                except Exception:
                    # No traceback containing caller input or secret values.
                    raise LabError('INTERNAL_ERROR','Fault operation failed internally',500) from None
            return guarded

    r=APIRouter(prefix='/api/v1',tags=['Fault injection — TEST ONLY'],route_class=GuardedRoute)
    Actor=Annotated[Principal,Depends(auth)]
    Idem=Annotated[str|None,Header(alias='Idempotency-Key')]
    Limit=Annotated[int,Query(ge=1,le=100)]
    def svc(p):
        scope=scope_for(p);return gateway.access(scope),scope
    def target(p,id,scenario=False):
        s,scope=svc(p);return s,scope,s.object_lab(scope,id,scenario=scenario)
    def run_view(m):
        id=m['fault_run_id'];return {**m,'bundle_urls':{side:f'/api/v1/fault-runs/{id}/bundle?side={side}' for side in ('dut','peer')}}
    def zip_response(data,id,side):
        return Response(data,media_type='application/zip',headers={'Content-Disposition':f'attachment; filename="{id}-{side}.zip"'})
    @r.get('/fault-catalog')
    def catalog(p:Actor):
        s,scope=svc(p);return s.get_catalog(scope)
    @r.get('/fault-ready')
    def ready(p:Actor):
        s,scope=svc(p);return s.readiness(scope)
    @r.post('/labs/{lab}/fault-scenarios',status_code=201)
    def create(lab:str,body:ScenarioCreate,p:Actor,key:Idem=None):
        s,scope=svc(p);return s.create_scenario(scope,lab,body,idem=key)
    @r.get('/labs/{lab}/fault-scenarios')
    def scenarios(lab:str,p:Actor,limit:Limit=50,after:str|None=None):
        s,scope=svc(p);return s.scenarios(scope,lab,limit=limit,after=after)
    @r.get('/fault-scenarios/{id}')
    def scenario(id:str,p:Actor):
        s,scope,lab=target(p,id,True);return s.get_scenario(scope,lab,id)
    @r.post('/fault-scenarios/{id}/runs',status_code=201)
    def run(id:str,body:RunCreate,p:Actor,key:Idem=None):
        s,scope,lab=target(p,id,True);return run_view(s.run_scenario(scope,lab,id,body,idem=key))
    @r.get('/fault-scenarios/{id}/runs')
    def runs(id:str,p:Actor,limit:Limit=50,after:str|None=None):
        s,scope,lab=target(p,id,True);page=s.runs(scope,lab,id,limit=limit,after=after)
        return {**page,'items':[run_view(m) for m in page['items']]}
    @r.get('/fault-runs/{id}')
    def info(id:str,p:Actor):
        s,scope,lab=target(p,id);return run_view(s.get_run(scope,lab,id))
    @r.post('/fault-runs/{id}/inspect')
    def inspect(id:str,p:Actor,body:RunCreate|None=None):
        s,scope,lab=target(p,id);return s.inspect_run(scope,lab,id)
    @r.get('/fault-runs/{id}/bundle',response_class=Response,responses={200:{'content':{'application/zip':{}},'description':'Public fixture ZIP'}})
    def bundle(id:str,side:Side,p:Actor):
        s,scope,lab=target(p,id);return zip_response(s.export(scope,lab,id,FaultExport(side=side)),id,side)
    @r.post('/fault-runs/{id}/export',response_class=Response,responses={200:{'content':{'application/zip':{}},'description':'Fixture ZIP; optional explicitly authorized Leaf key'}})
    def export(id:str,body:FaultExport,p:Actor):
        s,scope,lab=target(p,id);return zip_response(s.export(scope,lab,id,body),id,body.side)
    @r.get('/labs/{lab}/fault-audit')
    def audit(lab:str,p:Actor,limit:Limit=50,after:Annotated[int,Query(ge=0,le=9223372036854775807)]=0):
        s,scope=svc(p);return s.audit(scope,lab,limit=limit,after=after)
    return r
