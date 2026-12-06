"""Upgrade check against a separately extracted v0.2.0 or v0.2.1 source checkout.
Usage: python scripts/check_upgrade.py /path/to/v0.2.x/checkout
No user database is read or modified; all generated credentials are disposable.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

BASE=Path(__file__).resolve().parents[1]
OLD_CODE=r'''
import sys,json,datetime as dt
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization as ser
from cryptography.x509.oid import NameOID
from x509_provisioning_lab import __version__
from x509_provisioning_lab.v2 import pki
from x509_provisioning_lab.v2.models import LabCreate,RootCreate,IssuerCreate,Issue
from x509_provisioning_lab.v2.service import Service,Secrets
from x509_provisioning_lab.v2.store import Store
assert __version__ in ('0.2.0','0.2.1'),__version__
repo=Path(sys.argv[1]);s=Service(Store(repo),Secrets(b'upgrade-root-test-only',b'upgrade-ca-test-only',b'upgrade-leaf-test-only'))
s.create_lab(LabCreate(lab_id='lab'));s.create_root('lab',RootCreate());s.create_issuer('lab',IssuerCreate(issuer_id='ca-a'))
name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'dut'),x509.NameAttribute(NameOID.ORGANIZATION_NAME,' Lab '),x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME,' Unit ')])
csr=x509.CertificateSigningRequestBuilder().subject_name(name).add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier('urn:lab:dut')]),False).sign(pki.new_key(),hashes.SHA256()).public_bytes(ser.Encoding.PEM).decode()
a=s.issue('lab',Issue(subject_id='dut',issuer_id='ca-a',key_source='csr',csr_pem=csr),idem='external')
stamp=pki.now().astimezone(dt.timezone(dt.timedelta(hours=9))).isoformat()
# Public generated Subject normalization and non-UTC timestamp must retain replay hash.
body=dict(subject_id='peer',issuer_id='ca-a',subject={'organization':' Lab '},not_before=stamp)
b=s.issue('lab',Issue(**body),idem='generated')
(repo.parent/'input.json').write_text(json.dumps({'csr':csr,'a':a,'b':b,'body':body}))
'''
NEW_CODE=r'''
import sys,json
from pathlib import Path
from x509_provisioning_lab import __version__
from x509_provisioning_lab.v2.models import Issue,Renew,Verify
from x509_provisioning_lab.v2.service import Service,Secrets
from x509_provisioning_lab.v2.store import Store
assert __version__=='0.3.0',__version__
repo=Path(sys.argv[1]);s=Service(Store(repo),Secrets(b'upgrade-root-test-only',b'upgrade-ca-test-only',b'upgrade-leaf-test-only'))
d=json.loads((repo.parent/'input.json').read_text());a=d['a'];b=d['b']
assert s.issue('lab',Issue(subject_id='dut',issuer_id='ca-a',key_source='csr',csr_pem=d['csr']),idem='external')==a
assert s.issue('lab',Issue(**d['body']),idem='generated')==b
assert s.verify(a['certificate_set_id'],Verify())['status']=='VALID_LAB'
new=s.renew(a['certificate_set_id'],Renew(key_mode='csr',csr_pem=d['csr']))
assert new['subject']==a['subject'] and new['generation']==2
assert s.verify(new['certificate_set_id'],Verify())['status']=='VALID_LAB'
assert len(s.sets('lab'))==3
print(json.dumps({'status':'PASS','old_database_opened':True,'idempotency_replay':2,'external_csr_subject_preserved':True,'legacy_generation_retained':True,'schema_migration_required':False}))
'''
def run(root,code,repo):
    env=os.environ.copy();env['PYTHONPATH']=str(root/'src')
    return subprocess.run([sys.executable,'-c',code,str(repo)],env=env,cwd=root,check=True,capture_output=True,text=True,timeout=60).stdout
if __name__=='__main__':
    old=Path(sys.argv[1]).resolve()
    if not (old/'src/x509_provisioning_lab/__init__.py').is_file():raise SystemExit('Supply extracted v0.2.0 or v0.2.1 source checkout')
    with tempfile.TemporaryDirectory(prefix='x509-upgrade-') as tmp:
        repo=Path(tmp)/'repo';run(old,OLD_CODE,repo);print(run(BASE,NEW_CODE,repo),end='')
