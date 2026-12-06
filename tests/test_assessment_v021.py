"""Assessment regression checks derived from v0.2.0 independent assessment.
Usage: python run_tests.py
Synthetic lab credentials only; temporary directories automatically removed.
Expected failures identify specification/operational gaps, not expected test outcomes.
"""
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'src'))
import datetime as dt
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from concurrent.futures import ThreadPoolExecutor
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from x509_provisioning_lab.v2 import pki
from x509_provisioning_lab.v2.api import Access,create_app
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.models import LabCreate,RootCreate,IssuerCreate,IssuerRenew,Issue,Renew,Export,Verify,Revoke,IssuerRevoke
from x509_provisioning_lab.v2.service import Service,Secrets
from x509_provisioning_lab.v2.store import Store
PW=Secrets(b'independent-root-test-only',b'independent-issuer-test-only',b'independent-leaf-test-only')
ADMIN='a'*64; SCOPE='b'*64; EXPORTER='c'*64; OTHER='d'*64
P='/api/v1'

def bundle(z):
    with zipfile.ZipFile(io.BytesIO(z)) as f:return {n:f.read(n) for n in f.namelist()}

class Assessment(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory(prefix='x509-independent-');self.addCleanup(t.cleanup);self.tmp=Path(t.name)
        self.path=self.tmp/'repo';self.s=Service(Store(self.path),PW)
        self.s.create_lab(LabCreate(lab_id='lab'));self.s.create_root('lab',RootCreate())
        for issuer in ['ca-a','ca-b']:self.s.create_issuer('lab',IssuerCreate(issuer_id=issuer))
        self.c=TestClient(create_app(self.s,Access(ADMIN,[{'token':SCOPE,'actor':'operator','labs':['lab'],'private_export':False},{'token':EXPORTER,'actor':'exporter','labs':['lab'],'private_export':True},{'token':OTHER,'actor':'outside','labs':['other'],'private_export':False}])),raise_server_exceptions=False)
        self.addCleanup(self.c.close)
    def post(self,path,body,token=ADMIN,idem=None):
        h={'Authorization':'Bearer '+token} if token else {}
        if idem:h['Idempotency-Key']=idem
        return self.c.post(P+path,json=body,headers=h)
    def issue(self,subject='dut',issuer='ca-a',**kw):return self.s.issue('lab',Issue(subject_id=subject,issuer_id=issuer,**kw))
    def path_for(self,m):return '/certificate-sets/'+m['certificate_set_id']
    def files(self,m):return bundle(self.s.export(m['certificate_set_id'],Export()))
    def err(self,code,f,*a,**kw):
        with self.assertRaises(LabError) as cm:f(*a,**kw)
        self.assertEqual(cm.exception.code,code)
    def test_A01_independent_openssl_validation(self):
        if not shutil.which('openssl'):self.skipTest('OpenSSL CLI unavailable')
        a=self.issue();b=self.issue('peer','ca-b',role='server',san=[{'type':'DNS','value':'peer.lab.test'}]);
        self.s.create_lab(LabCreate(lab_id='foreign',hierarchy='direct'));self.s.create_root('foreign',RootCreate());foreign=self.s.get_root('foreign')['certificate_pem']
        for m,n in [(a,'a'),(b,'b')]:
            folder=self.tmp/n;folder.mkdir()
            for name,data in self.files(m).items():(folder/name).write_bytes(data)
        (self.tmp/'wrong-root.pem').write_text(foreign)
        def check(folder,root,issuer,purpose,host=None):
            args=['openssl','verify','-x509_strict','-CAfile',str(root),'-purpose',purpose]
            if issuer:args+=['-untrusted',str(issuer)]
            if host:args+=['-verify_hostname',host]
            args+=[str(folder/'leaf.cert.pem')];r=subprocess.run(args,capture_output=True,text=True,timeout=5);return r.returncode,r.stdout+r.stderr
        a,b=self.tmp/'a',self.tmp/'b';r=a/'root.cert.pem'
        scenarios=[('DUT normal',a,r,a/'intermediate.cert.pem','sslclient',None,True),('Peer normal',b,r,b/'intermediate.cert.pem','sslserver','peer.lab.test',True),('wrong root',b,self.tmp/'wrong-root.pem',b/'intermediate.cert.pem','sslserver','peer.lab.test',False),('wrong intermediate',b,r,a/'intermediate.cert.pem','sslserver','peer.lab.test',False),('missing intermediate',b,r,None,'sslserver','peer.lab.test',False),('wrong hostname',b,r,b/'intermediate.cert.pem','sslserver','wrong.lab.test',False),('wrong EKU',a,r,a/'intermediate.cert.pem','sslserver',None,False)]
        for label,folder,root,issuer,purpose,host,want in scenarios:
            rc,out=check(folder,root,issuer,purpose,host);print(label,rc,out.strip().replace('\n',' / '),flush=True);self.assertEqual(rc==0,want,label)
    def test_A02_cross_lab_authorization_and_admin_actions(self):
        m=self.issue();path=self.path_for(m)
        for endpoint,body in [(path+'/verify',{}),(path+'/renew',{}),(path+'/revoke',{}),(path+'/export',{'include_private_key':True})]:self.assertEqual(self.post(endpoint,body,OTHER).status_code,403)
        self.assertEqual(self.post('/labs/lab/issuers',{'issuer_id':'denied'},SCOPE).status_code,403)
        self.assertEqual(self.post(path+'/export',{'include_private_key':True},SCOPE).status_code,403)
        self.assertEqual(len(self.s.sets('lab')),1);self.assertIsNone(self.s.get_set(m['certificate_set_id'])['revoked_at'])
    def test_A03_key_export_isolated_and_no_cache(self):
        m=self.issue();path=self.path_for(m)
        r=self.c.get(P+path+'/bundle',headers={'Authorization':'Bearer '+SCOPE});self.assertEqual(r.status_code,200);self.assertEqual(r.headers['cache-control'],'no-store');self.assertFalse(any('.key.' in n for n in bundle(r.content)))
        r=self.post(path+'/export',{'include_private_key':True,'key_encryption':'unencrypted'},EXPORTER);self.assertEqual(r.status_code,200);self.assertEqual(r.headers['cache-control'],'no-store');f=bundle(r.content);self.assertEqual({n for n in f if '.key.' in n},{'leaf.key.pem'});self.assertEqual(pki.public_der(ser.load_pem_private_key(f['leaf.key.pem'],None).public_key()),pki.public_der(x509.load_pem_x509_certificate(f['leaf.cert.pem']).public_key()))
        self.assertTrue((self.path/'objects'/m['certificate_set_id']/'leaf.key.pem').read_bytes().startswith(b'-----BEGIN ENCRYPTED PRIVATE KEY-----'))
    def test_A04_bad_csr_ca_extension_rejected(self):
        k=ec.generate_private_key(ec.SECP256R1());csr=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'external')])).add_extension(x509.BasicConstraints(True,0),True).sign(k,hashes.SHA256());r=self.post('/labs/lab/certificate-sets',{'subject_id':'external','issuer_id':'ca-a','key_source':'csr','csr_pem':csr.public_bytes(ser.Encoding.PEM).decode()});self.assertEqual(r.status_code,400);self.assertEqual(r.json()['reason_code'],'CSR_POLICY_MISMATCH');self.assertEqual(self.s.sets('lab'),[])
    def test_A05_concurrent_distinct_idempotency_keys_same_subject(self):
        def f(i):return self.post('/labs/lab/certificate-sets',{'subject_id':'dut','issuer_id':'ca-a'},SCOPE,idem='distinct-'+str(i)).status_code
        with ThreadPoolExecutor(max_workers=6) as pool:codes=list(pool.map(f,range(6)))
        self.assertEqual(sorted(codes),[201]+[409]*5);self.assertEqual(len(self.s.sets('lab')),1);Store(self.path)
    def test_A06_generation_pin_after_rotation(self):
        a=self.issue();b=self.issue('peer','ca-b');n=self.s.renew_issuer('lab','ca-a',IssuerRenew());a2=self.s.renew(a['certificate_set_id'],Renew());self.assertEqual(a2['issuer_generation_id'],n['issuer_generation_id']);self.s.revoke_issuer('lab','ca-a',IssuerRevoke(issuer_generation_id=a['issuer_generation_id']));self.err('CERT_REVOKED_LAB',self.s.verify,a['certificate_set_id'],Verify());self.assertEqual(self.s.verify(a2['certificate_set_id'],Verify())['status'],'VALID_LAB');self.assertEqual(self.s.verify(b['certificate_set_id'],Verify())['status'],'VALID_LAB')
    def test_A07_crash_after_file_publication_before_commit(self):
        before=self.issue('before');ids=set(p.name for p in (self.path/'objects').iterdir())
        code='''import os,sys\nfrom pathlib import Path\nfrom x509_provisioning_lab.v2.service import Service,Secrets\nfrom x509_provisioning_lab.v2.models import Issue\nfrom x509_provisioning_lab.v2.store import Store,Tx\nold=Tx.publish\ndef crash(self,*a,**kw):\n old(self,*a,**kw);os._exit(73)\nTx.publish=crash\ns=Service(Store(Path(sys.argv[1])),Secrets(b'independent-root-test-only',b'independent-issuer-test-only',b'independent-leaf-test-only'))\ns.issue('lab',Issue(subject_id='interrupted',issuer_id='ca-a'))'''
        e=os.environ.copy();e['PYTHONPATH']=str(ROOT/'src');r=subprocess.run([sys.executable,'-c',code,str(self.path)],env=e,capture_output=True,text=True,timeout=10);self.assertEqual(r.returncode,73,r.stderr)
        self.assertEqual(len(set(p.name for p in (self.path/'objects').iterdir())-ids),1);self.err('INCOMPLETE_REPOSITORY',Store,self.path);self.assertEqual(self.s.verify(before['certificate_set_id'],Verify())['status'],'VALID_LAB');self.assertEqual([x['subject_id'] for x in self.s.sets('lab')],['before'])
    def test_A08_idempotency_replay_after_file_loss(self):
        body={'subject_id':'dut','issuer_id':'ca-a'};r=self.post('/labs/lab/certificate-sets',body,SCOPE,'replay');self.assertEqual(r.status_code,201);m=r.json();(self.path/'objects'/m['certificate_set_id']/'leaf.cert.pem').unlink()
        v=self.post(self.path_for(m)+'/verify',{},SCOPE);replay=self.post('/labs/lab/certificate-sets',body,SCOPE,'replay');print('verify after loss',v.status_code,v.json(),'replay',replay.status_code,flush=True)
        self.assertEqual(v.status_code,409);self.assertGreaterEqual(replay.status_code,400,'corrupted committed result must not replay success')
    def test_A09_external_csr_renewal_preserves_subject(self):
        k=ec.generate_private_key(ec.SECP256R1());name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'external'),x509.NameAttribute(NameOID.ORGANIZATION_NAME,' Lab ')]);csr=x509.CertificateSigningRequestBuilder().subject_name(name).add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier('urn:lab:external')]),False).sign(k,hashes.SHA256()).public_bytes(ser.Encoding.PEM).decode()
        r=self.post('/labs/lab/certificate-sets',{'subject_id':'external','issuer_id':'ca-a','key_source':'csr','csr_pem':csr});self.assertEqual(r.status_code,201,r.text);m=r.json();r=self.post(self.path_for(m)+'/renew',{'key_mode':'csr','csr_pem':csr});print('external CSR O with spaces:',repr(m['subject']['organization']),'renew',r.status_code,r.json().get('reason_code'),flush=True);self.assertEqual(r.status_code,201,r.text)
    def test_A10_non_boolean_private_export_rejected(self):
        m=self.issue();r=self.post(self.path_for(m)+'/export',{'include_private_key':'yes','key_encryption':'unencrypted'},EXPORTER);print('string bool private export',r.status_code,'key present:',r.status_code==200 and 'leaf.key.pem' in bundle(r.content),flush=True);self.assertEqual(r.status_code,422)
    def test_A11_non_iso_time_rejected(self):
        m=self.issue();r=self.post(self.path_for(m)+'/verify',{'at':str(int(pki.now().timestamp()))});print('numeric string verify',r.status_code,flush=True);self.assertEqual(r.status_code,422)
    def test_A12_out_of_range_time_returns_4xx(self):
        m=self.issue();r=self.post(self.path_for(m)+'/verify',{'at':'0001-01-01T00:00:00+01:00'});print('out of range verify',r.status_code,r.json(),flush=True);self.assertTrue(400<=r.status_code<500)
    def test_A13_readiness_reports_repository_loss(self):
        self.issue();(self.path/'lab.sqlite3').unlink();self.assertEqual(self.c.get(P+'/health').status_code,200);r=self.c.get(P+'/ready');self.assertEqual(r.status_code,503);self.assertEqual(r.json()['status'],'NOT_READY')
    def test_A14_long_token_configuration_rejected(self):
        # Access construction and authentication must use the same accepted length range.
        long='x'*4097
        try:a=Access(long)
        except LabError:return
        try:a.authenticate(long)
        except LabError as e:self.fail('startup accepts an unusable token: '+e.code)
    def test_A15_revoked_export_metadata(self):
        m=self.issue();self.s.revoke_set(m['certificate_set_id'],Revoke());f=self.files(m);meta=json.loads(f['manifest.json']);print('revoked export manifest',meta.get('status'),meta.get('revoked_at'),flush=True);self.assertIsNotNone(meta.get('revoked_at'),'debug export should describe revocation or explicitly state metadata is issuance-time snapshot')
    def test_A16_legacy_cli_cannot_modify_v2_repository(self):
        # Use an isolated copy, never the source or the user's repository.
        checkout=self.tmp/'checkout';checkout.mkdir()
        shutil.copytree(ROOT/'src',checkout/'src',ignore=shutil.ignore_patterns('__pycache__'))
        shutil.copy2(ROOT/'run_x509lab.py',checkout/'run_x509lab.py')
        (checkout/'artifacts').mkdir();base=checkout/'artifacts'/'v2-repository';Store(base)
        env=os.environ.copy();env['X509LAB_CA_PASSPHRASE']='independent-legacy-test-only'
        r=subprocess.run([sys.executable,str(checkout/'run_x509lab.py'),'init-ca','--root','v2-repository/objects'],cwd=checkout,env=env,capture_output=True,text=True,timeout=10)
        print('legacy CLI v2 path exit',r.returncode,flush=True)
        try:Store(base); intact=True
        except LabError as e:print('reopen',e.code,flush=True);intact=False
        self.assertNotEqual(r.returncode,0,'legacy CLI must not write within reserved v2 repository');self.assertTrue(intact)
    def test_A17_intermediate_wrong_constraints(self):
        root=x509.load_pem_x509_certificate(self.s.get_root('lab')['certificate_pem'].encode());row=self.s.get_root('lab');raw=(self.path/'objects'/row['id']/'ca.key.pem').read_bytes();key=pki.decode_key(raw,PW.root,'root');child=pki.new_key();start=pki.now();end=start+dt.timedelta(minutes=10)
        wrong=pki.build_cert(pki.ca_name('invalid-pathlen'),child.public_key(),key,root.subject,start,end,ca=True,pathlen=1)
        self.err('CERT_POLICY_MISMATCH',pki.validate_cert,wrong,root,start,ca=True,pathlen=0)
    def test_A18_untrusted_time_is_fail_closed(self):
        m=self.issue();r=self.post(self.path_for(m)+'/verify',{'time_untrusted':True},SCOPE);self.assertEqual(r.status_code,409);self.assertEqual(r.json()['reason_code'],'TIME_UNTRUSTED')
if __name__=='__main__':unittest.main(verbosity=2)
