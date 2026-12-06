"""WS-00/G00: generate old data with an actual pre-guard v0.2.1 or v0.2.2 checkout.
Usage: python scripts/check_upgrade_ws00.py /path/to/extracted/old/checkout
Only disposable repositories are used. No synthetic fixture fallback in this script.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

BASE = Path(__file__).resolve().parents[1]
COMMON = r'''
import base64, hashlib, io, json, sqlite3, sys, zipfile
from contextlib import closing
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from x509_provisioning_lab import __version__
from x509_provisioning_lab.v2.api import Access, create_app
from x509_provisioning_lab.v2.models import LabCreate, RootCreate, IssuerCreate
from x509_provisioning_lab.v2.service import Service, Secrets
from x509_provisioning_lab.v2.store import Store

repo = Path(sys.argv[1])
s = Service(Store(repo), Secrets(b'ws00-upgrade-root-test-only', b'ws00-upgrade-ca-test-only', b'ws00-upgrade-leaf-test-only'))
api = '/api/v1'
issue_url = api + '/labs/lab/certificate-sets'
admin = 'a' * 64
operator = 'b' * 64

def client():
    return TestClient(create_app(s, Access(admin, [{'token':operator,'actor':'operator','labs':['lab'],'private_export':False}])), raise_server_exceptions=False)

def hdr(idem=None):
    return {'Authorization':'Bearer '+operator, **({'Idempotency-Key':idem} if idem is not None else {})}

def url(m):
    return api + '/certificate-sets/' + m['certificate_set_id']

def post(c, path, body, status=201, idem=None, reason=None):
    r = c.post(path, json=body, headers=hdr(idem))
    assert r.status_code == status, (path,r.status_code,r.text[:160])
    result = r.json()
    if reason is not None:
        assert result['reason_code'] == reason, (path,result)
    return result

def csr(name, entries, der):
    b = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)]))
    if entries is not None:
        b = b.add_extension(x509.SubjectAlternativeName(entries),False)
    req = b.sign(ec.generate_private_key(ec.SECP256R1()),hashes.SHA256())
    assert req.is_signature_valid
    if der:
        return {'csr_der_b64':base64.b64encode(req.public_bytes(ser.Encoding.DER)).decode('ascii')}
    return {'csr_pem':req.public_bytes(ser.Encoding.PEM).decode('ascii')}

def body(name, entries, der):
    return {'subject_id':name,'issuer_id':'ca-a','key_source':'csr','san':[{'type':'URI','value':'urn:lab:'+name}],**csr(name,entries,der)}

def snapshot():
    with closing(sqlite3.connect(repo/'lab.sqlite3')) as c:
        tables = {t:[list(r) for r in c.execute('SELECT * FROM '+t+' ORDER BY rowid')] for t in ('labs','objects','idempotency','audit')}
        schema = c.execute('PRAGMA user_version').fetchone()[0]
    files = {p.relative_to(repo).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in (repo/'objects').rglob('*') if p.is_file()}
    dirs = sorted(p.relative_to(repo).as_posix() for p in (repo/'objects').rglob('*') if p.is_dir())
    return {'tables':tables,'schema':schema,'files':files,'dirs':dirs}
'''
OLD = COMMON + r'''
assert __version__ in ('0.2.1','0.2.2'), __version__
s.create_lab(LabCreate(lab_id='lab'))
s.create_root('lab',RootCreate())
s.create_issuer('lab',IssuerCreate(issuer_id='ca-a'))
good_body = body('good',None,False)
empty_bodies = [body('empty-pem',[],False),body('empty-der',[],True)]
renew_body = {'key_mode':'csr',**csr('good',[],True)}
normal_body = body('normal',[x509.UniformResourceIdentifier('urn:lab:normal')],True)
with client() as c:
    good = post(c,issue_url,good_body,idem='old-good')
    bad = [post(c,issue_url,b,idem='old-'+b['subject_id']) for b in empty_bodies]
    bad_renew = post(c,url(good)+'/renew',renew_body,idem='old-bad-renew')
    normal = post(c,issue_url,normal_body,idem='old-normal')
    for m in [good,*bad,bad_renew,normal]:
        assert post(c,url(m)+'/verify',{},200)['status']=='VALID_LAB'
    assert bad_renew['generation']==2
    # Reproduce the historical success against the unmodified older implementation.
    for m,b in zip(bad,empty_bodies):
        assert post(c,issue_url,b,idem='old-'+b['subject_id'])==m
    assert post(c,url(good)+'/renew',renew_body,idem='old-bad-renew')==bad_renew
(repo.parent/'inputs.json').write_text(json.dumps({'old_version':__version__,'good_body':good_body,'empty_bodies':empty_bodies,'normal_body':normal_body,'renew_body':renew_body,'good':good,'bad':bad,'bad_renew':bad_renew,'normal':normal,'snapshot':snapshot()}),encoding='utf-8')
'''
NEW = COMMON + r'''
assert __version__=='0.3.0',__version__  # Release candidate runtime version.
d = json.loads((repo.parent/'inputs.json').read_text(encoding='utf-8'))
before = snapshot()
assert before == d['snapshot'], 'Opening the repository changed existing data'
assert before['schema']==2
bad = [*d['bad'],d['bad_renew']]
normal = d['normal']
with client() as c:
    ready = c.get(api+'/ready')
    assert ready.status_code==200
    listed = c.get(issue_url,headers=hdr())
    assert listed.status_code==200
    listed_ids={m['certificate_set_id'] for m in listed.json()}
    for m in bad:
        assert m['certificate_set_id'] in listed_ids
        info=c.get(url(m),headers=hdr())
        assert info.status_code==200 and info.json()==m
        post(c,url(m)+'/verify',{},400,reason='INVALID_SAN')
        for fmt in ('pem','der'):
            r=c.get(url(m)+'/bundle',params={'format':fmt},headers=hdr())
            assert r.status_code==200
            with zipfile.ZipFile(io.BytesIO(r.content)) as z:
                meta=json.loads(z.read('manifest.json'))
                assert meta['export_state']['chain_validation_performed'] is False
                assert not meta['contains_private_key']
                assert all(hashlib.sha256(z.read(n)).hexdigest()==h for n,h in meta['artifact_sha256'].items())
                csrname='request.csr.'+fmt
                parser=x509.load_pem_x509_csr if fmt=='pem' else x509.load_der_x509_csr
                req=parser(z.read(csrname))
                assert req.is_signature_valid and len(req.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)==0
                if fmt=='pem':
                    for n in meta['artifact_sha256']:
                        assert z.read(n)==(repo/'objects'/m['certificate_set_id']/n).read_bytes()
    for b in d['empty_bodies']:
        post(c,issue_url,b,409,idem='old-'+b['subject_id'],reason='INVALID_SAN')
    post(c,url(d['good'])+'/renew',d['renew_body'],409,idem='old-bad-renew',reason='INVALID_SAN')
    for m in (d['good'],normal):
        assert post(c,url(m)+'/verify',{},200)['status']=='VALID_LAB'
    assert post(c,issue_url,d['good_body'],idem='old-good')==d['good']
    assert post(c,issue_url,d['normal_body'],idem='old-normal')==normal
    # Exact error codes for new issue/renew (both PEM and DER), no side effects.
    for der in (False,True):
        name='new-empty-der' if der else 'new-empty-pem'
        post(c,issue_url,body(name,[],der),400,idem=name,reason='INVALID_SAN')
        post(c,url(normal)+'/renew',{'key_mode':'csr',**csr('normal',[],der)},400,idem='new-renew-'+name,reason='INVALID_SAN')
    assert snapshot()==before, 'Read/failed operation changed old objects, files, schema or records'
    # A genuinely absent SAN remains allowed, including a normal CSR renewal.
    renewed = post(c,url(normal)+'/renew',{'key_mode':'csr',**csr('normal',None,False)},idem='normal-renew')
    assert renewed['generation']==2 and post(c,url(renewed)+'/verify',{},200)['status']=='VALID_LAB'
    # Same keys previously rejected are available for a valid retry; failed requests did not consume them.
    for der in (False,True):
        name='new-empty-der' if der else 'new-empty-pem'
        valid=post(c,issue_url,body(name,None,der),idem=name)
        assert valid['generation']==1 and post(c,url(valid)+'/verify',{},200)['status']=='VALID_LAB'
after = snapshot()
assert after['schema']==before['schema']==2
for path,h in before['files'].items():
    assert after['files'][path]==h
for table,rows in before['tables'].items():
    assert after['tables'][table][:len(rows)]==rows, table
print(json.dumps({'status':'PASS','actual_old_version':d['old_version'],'runtime_version':__version__,'target_release':'0.3.0','work_package':'WS-00','schema':2,'old_invalid_verify_rejected':3,'old_invalid_issue_replay_rejected':2,'old_invalid_renew_replay_rejected':1,'old_invalid_info_list_preserved':3,'old_invalid_export_preserved':6,'new_empty_issue_rejected':2,'new_empty_renew_rejected':2,'old_normal_verify_and_replay':2,'old_database_4_tables_unchanged_before_valid_writes':True,'old_files_unchanged_after_valid_writes':True,'old_rows_unchanged_after_valid_writes':True,'normal_renew_generation':renewed['generation'],'absent_san_retry_success':2,'schema_migration_required':False}))
'''


def run(checkout, code, repo):
    env = {**os.environ, 'PYTHONPATH':str(checkout/'src'), 'PYTHONDONTWRITEBYTECODE':'1'}
    result = subprocess.run([sys.executable,'-c',code,str(repo)],cwd=checkout,env=env,capture_output=True,text=True,timeout=60)
    if result.returncode:
        raise RuntimeError(result.stderr or result.stdout)
    return result.stdout


if __name__ == '__main__':
    if len(sys.argv)!=2:
        raise SystemExit(__doc__)
    old = Path(sys.argv[1]).resolve()
    if old == BASE or not (old/'src/x509_provisioning_lab/__init__.py').is_file():
        raise SystemExit('Supply a separate extracted, unmodified v0.2.1 or v0.2.2 checkout')
    with tempfile.TemporaryDirectory(prefix='x509-ws00-upgrade-') as tmp:
        repo = Path(tmp)/'repo'
        run(old,OLD,repo)
        print(run(BASE,NEW,repo),end='')
