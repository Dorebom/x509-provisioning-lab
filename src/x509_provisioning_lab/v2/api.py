"""Authenticated, local-first API for disposable lab credentials."""
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from typing import Annotated
from fastapi import FastAPI, Depends, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from . import VERSION
from .errors import LabError, require
from .models import (LabCreate, RootCreate, IssuerCreate, IssuerRenew, Issue,
                     Renew, Export, Verify, Revoke, IssuerRevoke)
from .service import Service
from .store import safe_id

@dataclass(frozen=True, repr=False)
class Principal:
    actor: str
    admin: bool = False
    labs: frozenset[str] = frozenset()
    private_export: bool = False
    fault_access: bool = False
    lifecycle_access: bool = False
    communication_access: bool = False

def valid_token(token):
    return isinstance(token,str) and 32<=len(token)<=4096 and token.isascii() and all(33<=ord(c)<=126 for c in token)

class Access:
    """One admin token and optionally scoped tokens. Never log token values."""
    def __init__(self, admin_token, lab_tokens=None):
        self.entries=[]
        self._add(admin_token, Principal('admin',True,private_export=True,fault_access=True,lifecycle_access=True,communication_access=True))
        for item in lab_tokens or []:
            require(isinstance(item,dict) and {'token','actor','labs','private_export'}<=set(item)<= {'token','actor','labs','private_export','fault_access','lifecycle_access','communication_access'},'INVALID_AUTH_CONFIG','Invalid scoped token entry')
            require(isinstance(item['labs'],list) and bool(item['labs']) and type(item['private_export']) is bool and type(item.get('fault_access',False)) is bool and type(item.get('lifecycle_access',False)) is bool and type(item.get('communication_access',False)) is bool,'INVALID_AUTH_CONFIG','Invalid scoped token entry')
            actor=safe_id(item['actor']);require(actor!='admin','INVALID_AUTH_CONFIG','Reserved actor')
            self._add(item['token'],Principal(actor,False,frozenset(safe_id(x) for x in item['labs']),item['private_export'],item.get('fault_access',False),item.get('lifecycle_access',False),item.get('communication_access',False)))
    def _add(self,token,principal):
        require(valid_token(token),'INVALID_AUTH_CONFIG','API tokens must have 32..4096 printable ASCII characters')
        hashed=hashlib.sha256(token.encode('ascii')).digest()
        require(not any(hmac.compare_digest(hashed,h) or principal.actor==p.actor for h,p in self.entries),'INVALID_AUTH_CONFIG','Duplicate actor or token')
        self.entries.append((hashed,principal))
    @classmethod
    def from_env(cls):
        try: scoped=json.loads(os.environ.get('X509LAB_LAB_TOKENS_JSON','[]'))
        except ValueError as e: raise LabError('INVALID_AUTH_CONFIG','Invalid scoped token configuration') from e
        require(isinstance(scoped,list),'INVALID_AUTH_CONFIG','Scoped tokens must be a JSON array')
        return cls(os.environ.get('X509LAB_API_TOKEN'),scoped)
    def authenticate(self,token):
        if valid_token(token):
            digest=hashlib.sha256(token.encode()).digest()
            for expected,principal in self.entries:
                if hmac.compare_digest(expected,digest):return principal
        raise LabError('UNAUTHORIZED','Valid bearer token required',401)

def create_app(service:Service,access:Access,*,fault_mode=False,fault_limits=None,lifecycle_mode=False,lifecycle_limits=None,lifecycle_signer=None,communication_mode=False,communication_limits=None):
    app=FastAPI(title='X.509 Provisioning Lab — TEST ONLY',version=VERSION,description='Disposable local PKI laboratory; not a production CA.')
    bearer=HTTPBearer(auto_error=False)
    def auth(credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
        return access.authenticate(credentials.credentials if credentials and credentials.scheme.lower()=='bearer' else None)
    def admin(p):require(p.admin,'FORBIDDEN','Admin permission required',403)
    def allowed(p,lab):
        safe_id(lab);require(p.admin or lab in p.labs,'FORBIDDEN','Lab access denied',403)
    def set_scope(p,id):
        meta=service.get_set(id);allowed(p,meta['lab_id']);return meta
    def private(p):require(p.private_export,'FORBIDDEN','Private key export permission required',403)
    Actor=Annotated[Principal,Depends(auth)]
    Idem=Annotated[str | None,Header(alias='Idempotency-Key')]
    @app.middleware('http')
    async def no_cache(request,call_next):
        response=await call_next(request)
        response.headers['Cache-Control']='no-store'
        response.headers['X-Content-Type-Options']='nosniff'
        return response
    @app.exception_handler(LabError)
    async def lab_error(request,exc):
        return JSONResponse(status_code=exc.status,content={'status':'FAIL','test_only':True,'reason_code':exc.code,'detail':exc.detail},headers={'WWW-Authenticate':'Bearer'} if exc.status==401 else None)
    @app.exception_handler(RequestValidationError)
    async def invalid(request,exc):
        # Input values/CSR/credentials are deliberately not echoed.
        return JSONResponse(status_code=422,content={'status':'FAIL','test_only':True,'reason_code':'INVALID_REQUEST','detail':'Request does not match the API schema'})
    @app.exception_handler(Exception)
    async def internal(request,exc):
        return JSONResponse(status_code=500,content={'status':'FAIL','test_only':True,'reason_code':'INTERNAL_ERROR','detail':'Internal failure; inspect the local repository'})
    from fastapi import APIRouter
    r=APIRouter(prefix='/api/v1')
    @r.get('/health')
    def health():return {'status':'OK','test_only':True,'version':VERSION}
    @r.get('/ready')
    def ready():
        try:
            service.store.check_integrity()
        except (LabError, OSError):
            return JSONResponse(status_code=503,content={'status':'NOT_READY','test_only':True})
        return {'status':'OK','test_only':True}
    @r.post('/labs',status_code=201)
    def create_lab(body:LabCreate,p:Actor,key:Idem=None):admin(p);return service.create_lab(body,p.actor,key)
    @r.get('/labs')
    def labs(p:Actor):return [l for l in service.labs() if p.admin or l['id'] in p.labs]
    @r.post('/labs/{lab}/root-ca',status_code=201)
    def root(lab:str,body:RootCreate,p:Actor,key:Idem=None):admin(p);safe_id(lab);return service.create_root(lab,body,p.actor,key)
    @r.get('/labs/{lab}/root-ca')
    def root_info(lab:str,p:Actor):allowed(p,lab);return service.get_root(lab)
    @r.post('/labs/{lab}/issuers',status_code=201)
    def issuer(lab:str,body:IssuerCreate,p:Actor,key:Idem=None):admin(p);safe_id(lab);return service.create_issuer(lab,body,p.actor,key)
    @r.get('/labs/{lab}/issuers')
    def issuers(lab:str,p:Actor):allowed(p,lab);return service.issuers(lab)
    @r.post('/labs/{lab}/issuers/{issuer}/renew',status_code=201)
    def issuer_renew(lab:str,issuer:str,body:IssuerRenew,p:Actor,key:Idem=None):admin(p);safe_id(lab);safe_id(issuer);return service.renew_issuer(lab,issuer,body,p.actor,key)
    @r.post('/labs/{lab}/issuers/{issuer}/revoke')
    def issuer_revoke(lab:str,issuer:str,body:IssuerRevoke,p:Actor,key:Idem=None):admin(p);safe_id(lab);safe_id(issuer);return service.revoke_issuer(lab,issuer,body,p.actor,key)
    @r.post('/labs/{lab}/certificate-sets',status_code=201)
    def issue(lab:str,body:Issue,p:Actor,key:Idem=None):allowed(p,lab);return service.issue(lab,body,p.actor,key)
    @r.get('/labs/{lab}/certificate-sets')
    def sets(lab:str,p:Actor):allowed(p,lab);return service.sets(lab)
    @r.get('/labs/{lab}/audit')
    def audit(lab:str,p:Actor):admin(p);safe_id(lab);return service.audit(lab)
    @r.get('/certificate-sets/{id}')
    def info(id:str,p:Actor):return set_scope(p,id)
    def zip_response(id,body,p):
        return Response(service.export(id,body,p.actor),media_type='application/zip',headers={'Content-Disposition':f'attachment; filename="{id}.zip"'})
    @r.get('/certificate-sets/{id}/bundle',responses={200:{'content':{'application/zip':{}},'description':'Public certificate ZIP'}})
    def bundle(id:str,p:Actor,format:str='pem'):
        set_scope(p,id)
        require(format in ('pem','der'),'INVALID_FORMAT','Expected pem or der')
        return zip_response(id,Export(format=format),p)
    @r.post('/certificate-sets/{id}/export',responses={200:{'content':{'application/zip':{}},'description':'Certificate ZIP'}})
    def export(id:str,body:Export,p:Actor):
        set_scope(p,id)
        if body.include_private_key:private(p)
        return zip_response(id,body,p)
    @r.post('/certificate-sets/{id}/verify')
    def verify(id:str,body:Verify,p:Actor):set_scope(p,id);return service.verify(id,body)
    @r.post('/certificate-sets/{id}/renew',status_code=201)
    def renew(id:str,body:Renew,p:Actor,key:Idem=None):set_scope(p,id);return service.renew(id,body,p.actor,key)
    @r.post('/certificate-sets/{id}/revoke')
    def revoke(id:str,body:Revoke,p:Actor,key:Idem=None):set_scope(p,id);return service.revoke_set(id,body,p.actor,key)
    app.include_router(r)
    from ..fault.api import router as fault_router
    app.include_router(fault_router(service,access,auth,enabled=fault_mode,limits=fault_limits))
    from ..lifecycle.gateway import LifecycleGateway
    from ..lifecycle.api import router as lifecycle_router
    lifecycle = LifecycleGateway(service,enabled=lifecycle_mode,limits=lifecycle_limits)
    app.include_router(lifecycle_router(lifecycle,access,auth,signer=lifecycle_signer))
    from ..communication.gateway import CommunicationGateway
    from ..communication.api import router as communication_router
    communication = CommunicationGateway(service,enabled=communication_mode,limits=communication_limits,fault_mode=fault_mode,lifecycle_mode=lifecycle_mode)
    app.include_router(communication_router(communication,access,auth))
    return app
