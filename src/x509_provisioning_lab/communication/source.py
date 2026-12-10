"""Resolve fixed Normal references without exporting keys or reading CA private keys.
Fault/Lifecycle adapters are deliberately unavailable until WS-04/05. All
material reads are scoped before reading bytes; only public hashes are persisted.
"""
from pathlib import Path
import stat
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from ..v2 import pki
from ..v2.errors import LabError, require
from ..v2.store import canonical, digest, check_path, safe_object
from ..v2.service import cert_from
from .models import NormalRef, FaultRef, LifecycleRef, Plan

MAX_MATERIAL=16*1024*1024
PUBLIC={'manifest.json','leaf.cert.pem','root.cert.pem','intermediate.cert.pem','certificate-chain.pem','request.csr.pem'}

def _regular(path):
    path=check_path(path)
    s=path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and not (getattr(s,'st_file_attributes',0)&0x400),
            'CM_SOURCE_DRIFT','Source is not an independent regular file',409)
    return s

def _read(path, expected, budget):
    s=_regular(path);require(s.st_size<=budget,'CM_LIMIT','Source material exceeds byte limit',413)
    with path.open('rb') as f:data=f.read(budget+1)
    require(len(data)<=budget,'CM_LIMIT','Source material exceeds byte limit',413)
    require(len(data)==s.st_size and digest(data)==expected,'CM_SOURCE_DRIFT','Source hash mismatch',409)
    return data

def _record_files(tx,row,public,*,need_key=False):
    directory=check_path(tx.store.objects/safe_object(row['id']))
    expected=row['hashes']
    require(directory.is_dir() and set(expected)<=public|({'leaf.key.pem'} if row['kind']=='set' else {'ca.key.pem'})
            and 'manifest.json' in expected and {p.name for p in directory.iterdir()}==set(expected),
            'CM_SOURCE_DRIFT','Invalid source member inventory',409)
    result={};total=0
    for name,h in expected.items():
        path=directory/name;s=_regular(path);total+=s.st_size
        require(total<=MAX_MATERIAL,'CM_LIMIT','Source material exceeds byte limit',413)
        if name in public or (need_key and name=='leaf.key.pem'):
            result[name]=_read(path,h,MAX_MATERIAL)
    require(result['manifest.json']==canonical(row['manifest'])+b'\n','CM_SOURCE_DRIFT','Source metadata mismatch',409)
    return result,total

def _anchor(tx,lab,root_id):
    row=tx.record(root_id)
    require(row['lab']==lab and row['kind']=='root','NOT_FOUND','Root anchor not found',404)
    files,total=_record_files(tx,row,{'root.cert.pem','manifest.json'})
    cert=cert_from(files['root.cert.pem'])
    require(pki.fp(cert)==row['manifest']['fingerprint_sha256'],'CM_SOURCE_DRIFT','Root fingerprint mismatch',409)
    return {'id':root_id,'fingerprint':pki.fp(cert),'sha256':digest(files['root.cert.pem']),'revoked_at':row['revoked_at'],'reason':row['reason']},files['root.cert.pem'],total

def _resolve(tx,lab,endpoint,purpose,identity,*,material=False,local_key=True):
    ref=endpoint.source
    row=tx.record(ref.id)
    require(row['lab']==lab and row['kind']=='set','NOT_FOUND','Certificate set not found',404)
    m=row['manifest']
    require(m['kind']==endpoint.role and m['role'] in (purpose,'dual'),'CM_NOT_APPLICABLE','Source role or usage mismatch',409)
    if local_key:
        require(m['key_exportable'] and 'leaf.key.pem' in row['hashes'],'CM_KEY_UNAVAILABLE','External CSR key is not available',409)
    require({'leaf.cert.pem','root.cert.pem','certificate-chain.pem','request.csr.pem','manifest.json'}<=set(row['hashes']),'CM_SOURCE_DRIFT','Required source members missing',409)
    files,total=_record_files(tx,row,PUBLIC,need_key=material and local_key)
    leaf=cert_from(files['leaf.cert.pem']);require(pki.fp(leaf)==m['fingerprint_sha256'],'CM_SOURCE_DRIFT','Leaf fingerprint mismatch',409)
    issuer=tx.record(m['issuer_object_id']);root,root_pem,root_bytes=_anchor(tx,lab,m['root_id'])
    require(issuer['lab']==lab and issuer['kind'] in ('root','issuer'),'NOT_FOUND','Issuer not found',404)
    if issuer['kind']=='issuer':
        cf,extra=_record_files(tx,issuer,{'intermediate.cert.pem','root.cert.pem','certificate-chain.pem','manifest.json','request.csr.pem'});total+=extra
        issuer_pem=cf['intermediate.cert.pem'];require(issuer['manifest']['root_id']==root['id'],'CM_SOURCE_DRIFT','Issuer root mismatch',409)
        require(files.get('intermediate.cert.pem')==issuer_pem,'CM_SOURCE_DRIFT','Intermediate mismatch',409)
        chain=files['leaf.cert.pem']+issuer_pem
    else:
        require(issuer['id']==root['id'] and 'intermediate.cert.pem' not in files,'CM_SOURCE_DRIFT','Direct chain mismatch',409)
        issuer_pem=root_pem;chain=files['leaf.cert.pem']
    require(total+root_bytes<=MAX_MATERIAL,'CM_LIMIT','Source material exceeds byte limit',413)
    require(files['root.cert.pem']==root_pem and files['certificate-chain.pem']==chain and pki.fp(cert_from(issuer_pem))==m['issuer_fingerprint_sha256'] and root['fingerprint']==m['root_fingerprint_sha256'],'CM_SOURCE_DRIFT','Chain mismatch',409)
    leaf.verify_directly_issued_by(cert_from(issuer_pem))
    root_cert=cert_from(root_pem);root_cert.verify_directly_issued_by(root_cert)
    if issuer['kind']=='issuer':cert_from(issuer_pem).verify_directly_issued_by(root_cert)
    actual_sans=pki.san_json(list(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value))
    require(actual_sans==m['san'],'CM_SOURCE_DRIFT','Source SAN metadata mismatch',409)
    # Name match is normal-source preflight, not evidence of TLS validation.
    require(any(x['type']==identity.type and x['value']==identity.value for x in m['san']), 'CM_NOT_APPLICABLE','Expected SAN not present',409)
    pin={'kind':'normal_set','id':row['id'],'lab':lab,'role':endpoint.role,'purpose':purpose,'generation':row['generation'],
         'issuer_id':issuer['id'],'issuer_generation':m['issuer_generation_id'],'issuer_fingerprint':m['issuer_fingerprint_sha256'],
         'issuer_revoked_at':issuer['revoked_at'],'issuer_reason':issuer['reason'],'root':root,'fingerprint':m['fingerprint_sha256'],
         'revoked_at':row['revoked_at'],'reason':row['reason'],'public_hashes':{n:digest(b) for n,b in files.items() if n in PUBLIC}}
    # Store the key hash only inside the private pin digest, not as a public field.
    private_digest=digest(canonical([pin,row['hashes'].get('leaf.key.pem') if local_key else None]))
    return pin,private_digest,({k:v for k,v in files.items() if k in ('leaf.key.pem','certificate-chain.pem','root.cert.pem')} if material else None),total+root_bytes

def resolve(normal,scope,lab,plan,*,fault_enabled=False,lifecycle_enabled=False,material=False):
    require(isinstance(plan,Plan),'INVALID_REQUEST','Expected typed communication plan',422)
    plan=Plan.model_validate(plan)
    # Check all authorizations before any source read.
    for ep in (plan.client,plan.server):
        if isinstance(ep.source,FaultRef):
            require(fault_enabled and (scope.admin or scope.fault_access),'FORBIDDEN','Fault source permission required',403)
            raise LabError('CM_UNSUPPORTED','Fault source adapter is scheduled for WS-04',409)
        if isinstance(ep.source,LifecycleRef):
            require(lifecycle_enabled and (scope.admin or scope.lifecycle_access),'FORBIDDEN','Lifecycle source permission required',403)
            raise LabError('CM_UNSUPPORTED','Lifecycle source adapter is scheduled for WS-05',409)
    require(scope.private_export,'FORBIDDEN','Private key permission required',403)
    try:
        with normal.store.transaction() as tx:
            tx.lab(lab);pins={};internal={};materials={};total=0
            for side,ep,identity in [('client',plan.client,plan.client_identity),('server',plan.server,plan.server_identity)]:
                if ep.source is not None:
                    p,h,m,size=_resolve(tx,lab,ep,side,identity,material=material,local_key=not plan.single_peer or plan.single_peer.side==side);pins[side]=p;internal[side]=h;total+=size
                    if m is not None:materials[side]=m
            for side,rid in [('client',plan.client_root_id),('server',plan.server_root_id)]:
                if rid is not None:
                    pin,pem,size=_anchor(tx,lab,rid);pins[side+'_trust']=pin;total+=size
                    if material and (not plan.single_peer or plan.single_peer.side==side):materials[side+'_trust']=pem
            require(total<=MAX_MATERIAL,'CM_LIMIT','Combined source material exceeds byte limit',413)
            return pins,digest(canonical([pins,internal])),materials
    except (OSError,ValueError,KeyError,TypeError,x509.ExtensionNotFound,InvalidSignature,UnsupportedAlgorithm) as exc:
        raise LabError('CM_SOURCE_DRIFT','Source unavailable or invalid; inspect locally',409) from exc
