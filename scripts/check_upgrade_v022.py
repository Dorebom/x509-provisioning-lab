"""Run against an actual, separately extracted v0.2.1 checkout.
Usage: python scripts/check_upgrade_v022.py /path/to/v0.2.1/checkout
Uses a disposable repository; never opens a user's runtime repository.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

BASE=Path(__file__).resolve().parents[1]
COMMON=r'''
import hashlib,io,json,sqlite3,sys,zipfile
from contextlib import closing
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from x509_provisioning_lab import __version__
from x509_provisioning_lab.v2 import pki
from x509_provisioning_lab.v2.models import LabCreate,RootCreate,IssuerCreate,Issue,Renew,Verify,Export
from x509_provisioning_lab.v2.service import Service,Secrets
from x509_provisioning_lab.v2.store import Store
from x509_provisioning_lab.v2.errors import LabError
repo=Path(sys.argv[1]);s=Service(Store(repo),Secrets(b'upgrade-root-test-only',b'upgrade-ca-test-only',b'upgrade-leaf-test-only'))
def issue(body,key):return s.issue('lab',Issue(**body),idem=key)
def snap():
    with closing(sqlite3.connect(repo/'lab.sqlite3')) as c:
        tables={t:[list(row) for row in c.execute('SELECT * FROM '+t+' ORDER BY rowid')] for t in ('labs','objects','idempotency','audit')}
        schema=c.execute('PRAGMA user_version').fetchone()[0]
    return {'schema':schema,'tables':tables,'files':{str(p.relative_to(repo)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (repo/'objects').rglob('*') if p.is_file()}}
def rejected(fn,*args,**kw):
    try:fn(*args,**kw)
    except LabError as e:assert e.code=='INVALID_SAN',e;return e.status
    raise AssertionError('Invalid stored SAN accepted')
'''
OLD=COMMON+r'''
assert __version__=='0.2.1',__version__
s.create_lab(LabCreate(lab_id='lab'));s.create_root('lab',RootCreate());s.create_issuer('lab',IssuerCreate(issuer_id='ca-a'))
good={'subject_id':'good','issuer_id':'ca-a','san':[{'type':'URI','value':'urn:lab:dut%20one'}]}
bad={'subject_id':'bad','issuer_id':'ca-a','san':[{'type':'URI','value':'urn:lab:%ZZ'}]}
# v0.2.1 normalized the malformed external DNS SAN into a valid Leaf SAN.
# The signed CSR remains malformed and must not be silently accepted by verify.
csr=pki.make_csr(pki.new_key(),pki.subject_name('bad-csr'),[x509.DNSName('peer.test...')])
external={'subject_id':'bad-csr','issuer_id':'ca-a','key_source':'csr','csr_pem':csr.public_bytes(ser.Encoding.PEM).decode(),'role':'server'}
# Historic request with multiple root dots, but valid persisted CSR/Leaf.
normalized={'subject_id':'normalized','issuer_id':'ca-a','san':[{'type':'DNS','value':'peer.test...'}]}
a=issue(good,'good');b=issue(bad,'bad');e=issue(external,'external');d=issue(normalized,'normalized')
b2=s.renew(b['certificate_set_id'],Renew(),idem='bad-renew')
for m in (a,b,b2,e,d):assert s.verify(m['certificate_set_id'],Verify())['status']=='VALID_LAB'
(repo.parent/'input.json').write_text(json.dumps({'good':good,'bad':bad,'external':external,'normalized':normalized,'a':a,'b':b,'b2':b2,'e':e,'d':d,'snapshot':snap()}),encoding='utf-8')
'''
NEW=COMMON+r'''
assert __version__=='0.3.0',__version__
data=json.loads((repo.parent/'input.json').read_text(encoding='utf-8'));a,b,b2,e,d=[data[k] for k in ('a','b','b2','e','d')]
before=snap();assert before==data['snapshot'], 'Upgrade changed old records'
s.store.check_integrity()
assert s.verify(a['certificate_set_id'],Verify())['status']=='VALID_LAB'
assert s.verify(d['certificate_set_id'],Verify())['status']=='VALID_LAB'
assert issue(data['good'],'good')==a
assert issue(data['normalized'],'normalized')==d
for m in (b,b2,e):
    assert rejected(s.verify,m['certificate_set_id'],Verify())==400
    assert s.get_set(m['certificate_set_id'])==m
    # Export remains available for inspection, not a validation result.
    with zipfile.ZipFile(io.BytesIO(s.export(m['certificate_set_id'],Export()))) as z:
        assert z.read('leaf.cert.pem')==(repo/'objects'/m['certificate_set_id']/'leaf.cert.pem').read_bytes()
        assert not json.loads(z.read('manifest.json'))['export_state']['chain_validation_performed']
assert rejected(issue,data['bad'],'bad')==409
assert rejected(issue,data['external'],'external')==409
assert rejected(s.renew,b['certificate_set_id'],Renew(),idem='bad-renew')==409
assert rejected(s.renew,b2['certificate_set_id'],Renew(),idem='retry-new')==400
assert snap()==before, 'Rejected requests/reads changed repository'
new=s.renew(a['certificate_set_id'],Renew(),idem='normal-renew')
assert new['generation']==2 and s.verify(new['certificate_set_id'],Verify())['status']=='VALID_LAB'
assert s.get_set(a['certificate_set_id'])==a
for path,h in before['files'].items():assert hashlib.sha256((repo/path).read_bytes()).hexdigest()==h
assert snap()['schema']==2
print(json.dumps({'status':'PASS','old_version':'0.2.1','new_version':__version__,'schema':2,'existing_objects':len(before['tables']['objects']),'old_valid_verify':2,'old_valid_historical_replay':2,'old_invalid_verify_rejected':3,'old_invalid_replay_rejected':3,'old_invalid_renew_rejected':1,'old_invalid_export_preserved':3,'old_files_unchanged':True,'old_database_unchanged_before_valid_renew':True,'valid_renew_generation':new['generation'],'schema_migration_required':False}))
'''

def run(root,code,repo):
    env=os.environ.copy();env['PYTHONPATH']=str(root/'src')
    result=subprocess.run([sys.executable,'-c',code,str(repo)],env=env,cwd=root,capture_output=True,text=True,timeout=60)
    if result.returncode:
        raise RuntimeError(result.stderr or result.stdout)
    return result.stdout

if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit(__doc__)
    old=Path(sys.argv[1]).resolve()
    if not (old/'src/x509_provisioning_lab/__init__.py').is_file():raise SystemExit('Supply extracted v0.2.1 checkout')
    with tempfile.TemporaryDirectory(prefix='x509-upgrade-022-') as tmp:
        repo=Path(tmp)/'repo';run(old,OLD,repo);print(run(BASE,NEW,repo),end='')
