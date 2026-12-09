"""Local CLI and safe API launcher. Legacy CLI remains unchanged."""
import argparse
import json
import os
import sys
from pathlib import Path
from pydantic import ValidationError
from . import VERSION
from .errors import LabError, require
from .store import Store, check_path, write_file
from .service import Service, Secrets
from .models import (LabCreate, RootCreate, IssuerCreate, IssuerRenew, Issue, Renew,
                     Export, Verify, Revoke, IssuerRevoke)

COMMANDS={
    'create-lab':('create_lab',LabCreate,()),'labs':('labs',None,()),
    'create-root':('create_root',RootCreate,('lab',)), 'root':('get_root',None,('lab',)),
    'create-issuer':('create_issuer',IssuerCreate,('lab',)), 'issuers':('issuers',None,('lab',)),
    'renew-issuer':('renew_issuer',IssuerRenew,('lab','issuer')), 'revoke-issuer':('revoke_issuer',IssuerRevoke,('lab','issuer')),
    'issue':('issue',Issue,('lab',)), 'sets':('sets',None,('lab',)), 'info':('get_set',None,('id',)),
    'renew':('renew',Renew,('id',)), 'revoke':('revoke_set',Revoke,('id',)), 'verify':('verify',Verify,('id',)),
    'export':('export',Export,('id',)), 'audit':('audit',None,('lab',)),
}

def source_root():return Path(__file__).resolve().parents[3]
def repository():
    artifacts=check_path(source_root()/'artifacts')
    require(artifacts.is_dir(),'ARTIFACTS_DIRECTORY_UNAVAILABLE','Expected source checkout with artifacts directory')
    return Store(artifacts/'v2-repository')

def main(argv=None):
    p=argparse.ArgumentParser(description=f'X.509 Provisioning Lab v{VERSION} — TEST ONLY')
    p.add_argument('--version',action='version',version=VERSION);sub=p.add_subparsers(dest='command',required=True)
    for name,(fn,model,args) in COMMANDS.items():
        s=sub.add_parser(name)
        for arg in args:s.add_argument('--'+arg,required=True)
        if model:s.add_argument('--json-file',type=Path,help='JSON request file (same contract as REST API); defaults to {}')
        if name=='export':s.add_argument('--out',type=Path,required=True,help='New ZIP path beneath artifacts/exports/')
        if name in ('create-lab','create-root','create-issuer','renew-issuer','revoke-issuer','issue','renew','revoke'):s.add_argument('--idempotency-key')
    from ..fault.cli import add_commands,execute,COMMANDS as FAULT_COMMANDS
    from ..fault.scope import fault_enabled
    add_commands(sub)
    from ..lifecycle.scope import lifecycle_enabled, LifecycleScope
    from ..lifecycle.cli import add_commands as add_lifecycle_commands
    add_lifecycle_commands(sub)
    from ..communication.scope import communication_enabled, CommunicationScope
    cm=sub.add_parser("communication",help="Communication Lab WS01 (no real TLS yet)")
    cm.add_argument("operation",choices=["ready","capabilities"]);cm.add_argument("--lab",required=True)
    s=sub.add_parser('serve',help='Run authenticated REST API');s.add_argument('--host',default='127.0.0.1');s.add_argument('--port',type=int,default=8000);s.add_argument('--allow-lan',action='store_true');s.add_argument('--tls-cert',type=Path);s.add_argument('--tls-key',type=Path)
    a=p.parse_args(argv)
    try:
        if a.command=='serve':
            from .api import Access,create_app
            import uvicorn
            require(1<=a.port<=65535,'INVALID_PORT','Invalid port')
            require((a.tls_cert is None)==(a.tls_key is None),'TLS_REQUIRED','Provide both API TLS certificate and key')
            if a.host not in ('127.0.0.1','::1','localhost'):
                require(a.allow_lan and a.tls_cert and a.tls_key,'LAN_TLS_REQUIRED','Non-loopback requires --allow-lan and TLS certificate/key')
            access=Access.from_env()
            enabled=fault_enabled(os.environ.get('X509LAB_ENABLE_FAULTS'))
            uvicorn.run(create_app(Service(repository(),Secrets.from_env()),access,fault_mode=enabled,lifecycle_mode=lifecycle_enabled(os.environ.get('X509LAB_ENABLE_LIFECYCLE')),communication_mode=communication_enabled(os.environ.get('X509LAB_ENABLE_COMMUNICATION'))),host=a.host,port=a.port,ssl_certfile=str(a.tls_cert) if a.tls_cert else None,ssl_keyfile=str(a.tls_key) if a.tls_key else None,access_log=False,proxy_headers=False,log_level='warning')
            return 0
        if a.command=='communication':
            from ..communication.gateway import CommunicationGateway
            enabled=communication_enabled(os.environ.get('X509LAB_ENABLE_COMMUNICATION'))
            require(enabled,'CM_DISABLED','Communication mode is disabled',403)
            g=CommunicationGateway(Service(repository(),Secrets.from_env()),enabled=enabled)
            p=CommunicationScope('local',admin=True,private_export=True)
            data=g.readiness(p,a.lab) if a.operation=='ready' else g.capabilities(p,a.lab)
            print(json.dumps({'status':'PASS','test_only':True,'result':data}));return 0
        if a.command=='lifecycle':
            from ..lifecycle.gateway import LifecycleGateway
            enabled=lifecycle_enabled(os.environ.get('X509LAB_ENABLE_LIFECYCLE'))
            require(enabled,'LC_DISABLED','Lifecycle mode is disabled',403)
            from ..lifecycle.cli import execute as execute_lifecycle
            data=execute_lifecycle(a,LifecycleGateway(Service(repository(),Secrets.from_env()),enabled=enabled))
            print(json.dumps({'status':'PASS','test_only':True,'result':data}));return 0
        if a.command in FAULT_COMMANDS:
            require(fault_enabled(os.environ.get('X509LAB_ENABLE_FAULTS')),'FAULT_MODE_DISABLED','Fault mode is disabled',403)
            data=execute(a,Service(repository(),Secrets.from_env()),source_root()/'artifacts')
            print(json.dumps({'status':'PASS','test_only':True,'result':data},ensure_ascii=False));return 0
        fn,model,args=COMMANDS[a.command]
        params=[getattr(a,k) for k in args]
        if model:params.append(model.model_validate_json(a.json_file.read_text(encoding='utf-8') if a.json_file else '{}'))
        svc=Service(repository(),Secrets.from_env())
        kw={'idem':a.idempotency_key} if hasattr(a,'idempotency_key') else {}
        data=getattr(svc,fn)(*params,**kw)
        if a.command=='export':
            base=check_path(source_root()/'artifacts'/'exports');base.mkdir(exist_ok=True)
            out=check_path(a.out if a.out.is_absolute() else base/a.out)
            require(out.parent==base and out.suffix=='.zip','UNSAFE_PATH','Output must be a new .zip directly under artifacts/exports/')
            write_file(out,data);data={'archive':str(out),'bytes':len(data)}
        print(json.dumps({'status':'PASS','test_only':True,'result':data},ensure_ascii=False));return 0
    except (LabError,ValidationError,OSError,ValueError) as e:
        code=e.code if isinstance(e,LabError) else 'INVALID_REQUEST' if isinstance(e,ValidationError) else 'IO_OR_FORMAT_ERROR'
        print(json.dumps({'status':'FAIL','test_only':True,'reason_code':code,'detail':e.detail if isinstance(e,LabError) else type(e).__name__}));return 2

if __name__=='__main__':raise SystemExit(main())
