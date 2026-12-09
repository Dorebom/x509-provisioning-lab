"""Read-only transport facade; mutation endpoints deliberately deferred."""
from fastapi import APIRouter, Depends, Request
from fastapi.security.utils import get_authorization_scheme_param
from ..v2.errors import require
from .scope import scope_for

def router(gateway,access,auth):
    r=APIRouter(prefix='/api/v1/communication/labs/{lab}',tags=['Communication (WS01)'])
    def scope(request:Request,principal=Depends(auth)):
        require(len(request.headers.getlist('authorization'))==1,'UNAUTHORIZED','Valid bearer token required',401)
        require(not request.query_params,'INVALID_REQUEST','Unexpected query parameter',422)
        return scope_for(principal)
    @r.get('/ready')
    def ready(lab:str,p=Depends(scope)):return gateway.readiness(p,lab)
    @r.get('/capabilities')
    def capabilities(lab:str,p=Depends(scope)):return gateway.capabilities(p,lab)
    return r
