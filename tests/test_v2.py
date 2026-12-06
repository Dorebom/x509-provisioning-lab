"""v0.2 regression/acceptance tests. Disposable credentials only."""
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import io
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import tomllib
from link_test_support import redirected_file
from x509_provisioning_lab import __version__
import unittest
import httpx
import zipfile
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser, hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID as EKU
from fastapi.testclient import TestClient
from x509_provisioning_lab.v2 import pki
from x509_provisioning_lab.v2.api import Access, create_app
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.models import (LabCreate, RootCreate, IssuerCreate, IssuerRenew, Issue, Renew, Export, Verify, Revoke, IssuerRevoke)
from x509_provisioning_lab.v2.service import Service, Secrets
from x509_provisioning_lab.v2.store import Store

# Synthetic test secrets, never used outside each disposable temporary repository.
PW=Secrets(b'test-root-secret-123',b'test-issuer-secret-123',b'test-leaf-secret-123')
ADMIN='A'*40
READ='B'*40
EXPORT='C'*40
OTHER='D'*40

def contents(data):
    with zipfile.ZipFile(io.BytesIO(data)) as z:return {n:z.read(n) for n in z.namelist()}
def cert(data):return x509.load_pem_x509_certificate(data)
def pub(c):return pki.public_der(c.public_key())
class V2Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='x509-v2-tests-');self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name)/'repo';self.store=Store(self.base);self.s=Service(self.store,PW)
    def lab(self,id='lab',hierarchy='intermediate',root_seconds=None):
        self.s.create_lab(LabCreate(lab_id=id,hierarchy=hierarchy))
        return self.s.create_root(id,RootCreate(validity_seconds=root_seconds))
    def setup_pair(self):
        r=self.lab();a=self.s.create_issuer('lab',IssuerCreate(issuer_id='ca-a'));b=self.s.create_issuer('lab',IssuerCreate(issuer_id='ca-b'));return r,a,b
    def issue(self,subject_id='dut',issuer='ca-a',**kw):
        return self.s.issue('lab',Issue(subject_id=subject_id,issuer_id=issuer,**kw))
    def pair(self):
        self.setup_pair();a=self.issue(kind='dut');b=self.issue('peer','ca-b',role='server',kind='peer',san=[{'type':'DNS','value':'localhost'}]);return a,b
    def files(self,m,private=False,fmt='pem',unencrypted=False):
        return contents(self.s.export(m['certificate_set_id'],Export(format=fmt,include_private_key=private,key_encryption='unencrypted' if unencrypted else 'encrypted')))
    def verify(self,m,**kw):return self.s.verify(m['certificate_set_id'],Verify(**kw))
    def error(self,code,fn,*args,**kw):
        with self.assertRaises(LabError) as cm:fn(*args,**kw)
        self.assertEqual(cm.exception.code,code)
    def client(self):
        access=Access(ADMIN,[{'token':READ,'actor':'operator','labs':['lab'],'private_export':False},{'token':EXPORT,'actor':'exporter','labs':['lab'],'private_export':True},{'token':OTHER,'actor':'other','labs':['other'],'private_export':False}])
        return TestClient(create_app(self.s,access),raise_server_exceptions=False)
    def post(self,c,path,body,token=ADMIN,idem=None,status=201):
        h={'Authorization':'Bearer '+token} if token else {}
        if idem:h['Idempotency-Key']=idem
        r=c.post('/api/v1'+path,json=body,headers=h);self.assertEqual(r.status_code,status,r.text);return r.json()
    def get(self,c,path,token=ADMIN,status=200):
        r=c.get('/api/v1'+path,headers={'Authorization':'Bearer '+token});self.assertEqual(r.status_code,status,r.text if r.status_code!=200 else '');return r
    def test_T01_direct_mode(self):
        self.lab(hierarchy='direct');m=self.issue(issuer='root');f=self.files(m,True);self.assertEqual(m['chain_depth'],2);self.assertNotIn('intermediate.cert.pem',f);self.assertEqual(self.verify(m)['status'],'VALID_LAB');self.assertEqual(cert(f['root.cert.pem']).extensions.get_extension_for_class(x509.BasicConstraints).value.path_length,0)
        self.error('INVALID_HIERARCHY',self.s.create_issuer,'lab',IssuerCreate(issuer_id='ca-a'))
    def test_T02_T03_root_and_two_intermediates(self):
        r,a,b=self.setup_pair();self.assertNotEqual(a['fingerprint_sha256'],b['fingerprint_sha256']);self.assertEqual(a['root_fingerprint_sha256'],r['fingerprint_sha256']);self.assertEqual(b['root_fingerprint_sha256'],r['fingerprint_sha256'])
        root=cert(self.s.get_root('lab')['certificate_pem'].encode());self.assertEqual(root.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length,1)
        cas=[cert(x['certificate_pem'].encode()) for x in self.s.issuers('lab')];self.assertNotEqual(pub(cas[0]),pub(cas[1]))
        for ca in cas:ca.verify_directly_issued_by(root);self.assertEqual(ca.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length,0)
    def test_T04_wrong_ca_password_and_direct_root(self):
        self.setup_pair();bad=Service(self.store,Secrets(b'wrong-root-password',PW.intermediate,PW.leaf));self.error('KEY_UNLOCK_FAILED',bad.create_issuer,'lab',IssuerCreate(issuer_id='ca-c'));self.error('INVALID_ISSUER',self.issue,issuer='root')
        self.lab('other');other=cert(self.s.get_root('other')['certificate_pem'].encode());ca=cert(self.s.issuers('lab')[0]['certificate_pem'].encode());self.error('UNTRUSTED_ISSUER',pki.validate_cert,ca,other,pki.now(),ca=True,pathlen=0)
    def test_T05_dut_peer(self):
        a,b=self.pair();fa,fb=self.files(a),self.files(b);self.assertEqual(fa['root.cert.pem'],fb['root.cert.pem']);self.assertNotEqual(fa['intermediate.cert.pem'],fb['intermediate.cert.pem']);self.assertNotEqual(pub(cert(fa['leaf.cert.pem'])),pub(cert(fb['leaf.cert.pem'])))
        for m in (a,b):self.assertEqual(self.verify(m)['proof_of_possession'],'VERIFIED')
        self.assertEqual(set(cert(fb['leaf.cert.pem']).extensions.get_extension_for_class(x509.ExtendedKeyUsage).value),{EKU.SERVER_AUTH})
        self.assertEqual(len(x509.load_pem_x509_certificates(fa['certificate-chain.pem'])),2)
    def test_T06_root_locked(self):
        self.setup_pair();locked=Service(self.store,Secrets(None,PW.intermediate,PW.leaf));m=locked.issue('lab',Issue(subject_id='dut',issuer_id='ca-a'));self.assertEqual(locked.verify(m['certificate_set_id'],Verify())['status'],'VALID_LAB');self.error('CA_LOCKED',locked.create_issuer,'lab',IssuerCreate(issuer_id='ca-c'))
    def csr(self,subject='external',key=None,der=False):
        key=key or pki.new_key();name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,subject),x509.NameAttribute(NameOID.ORGANIZATION_NAME,'Lab Test')]);csr=pki.make_csr(key,name,[x509.UniformResourceIdentifier('urn:lab:external')]);return key,csr.public_bytes(ser.Encoding.DER if der else ser.Encoding.PEM)
    def test_T07_external_csr_pem_der(self):
        self.setup_pair()
        for name,der in [('external',False),('external-der',True)]:
            key,data=self.csr(name,der=der);kwargs={'csr_der_b64':base64.b64encode(data).decode()} if der else {'csr_pem':data.decode()};m=self.issue(name,key_source='csr',**kwargs);self.assertFalse(m['key_exportable']);f=self.files(m);self.assertEqual(pki.public_der(key.public_key()),pub(cert(f['leaf.cert.pem'])));self.assertEqual(self.verify(m)['proof_of_possession'],'EXTERNAL_KEY_NOT_AVAILABLE');self.error('KEY_NOT_AVAILABLE',self.files,m,True)
    def test_T08_missing_swapped_chain_and_future(self):
        a,b=self.pair();folder=self.base/'objects'/a['certificate_set_id'];path=folder/'intermediate.cert.pem';original=path.read_bytes();path.write_bytes(self.files(b)['intermediate.cert.pem']);self.error('ARTIFACT_CORRUPT',self.verify,a);path.unlink();self.error('ARTIFACT_CORRUPT',self.verify,a);path.write_bytes(original)
        future=self.issue('future',not_before=pki.now()+timedelta(seconds=60),validity_seconds=120);self.error('CERT_TIME_INVALID',self.verify,future);self.assertEqual(self.verify(future,at=pki.now()+timedelta(seconds=65))['status'],'VALID_LAB')
    def test_T09_api_pair_and_bundle(self):
        c=self.client();self.post(c,'/labs',{'lab_id':'lab'});self.post(c,'/labs/lab/root-ca',{});self.post(c,'/labs/lab/issuers',{'issuer_id':'ca-a'});self.post(c,'/labs/lab/issuers',{'issuer_id':'ca-b'})
        a=self.post(c,'/labs/lab/certificate-sets',{'subject_id':'dut','issuer_id':'ca-a'},READ);b=self.post(c,'/labs/lab/certificate-sets',{'subject_id':'peer','issuer_id':'ca-b','role':'server','san':[{'type':'IP','value':'127.0.0.1'}]},READ)
        fa=contents(self.get(c,a['bundle_url'].removeprefix('/api/v1'),READ).content);fb=contents(self.get(c,b['bundle_url'].removeprefix('/api/v1'),READ).content);self.assertEqual(fa['root.cert.pem'],fb['root.cert.pem']);self.assertNotEqual(fa['intermediate.cert.pem'],fb['intermediate.cert.pem']);self.assertNotIn('leaf.key.pem',fa)
    def test_T10_auth_scope_invalid_input(self):
        self.setup_pair();self.lab('other');m=self.issue();c=self.client()
        self.post(c,'/labs',{'lab_id':'no'},None,status=401);self.post(c,'/labs',{'lab_id':'no'},READ,status=403);self.post(c,'/labs/other/certificate-sets',{'subject_id':'dut','issuer_id':'root'},READ,status=403);self.get(c,'/certificate-sets/'+m['certificate_set_id'],OTHER,403)
        invalid=self.post(c,'/labs/lab/certificate-sets',{'subject_id':'..','issuer_id':'ca-a','secret':'DO-NOT-ECHO'},READ,status=422);self.assertNotIn('DO-NOT-ECHO',json.dumps(invalid));self.assertEqual(len(self.s.sets('lab')),1)
        self.assertEqual([x['id'] for x in self.get(c,'/labs',READ).json()],['lab'])
    def test_T11_idempotent_and_concurrent(self):
        self.setup_pair();c=self.client();body={'subject_id':'dut','issuer_id':'ca-a'}
        def issue(i):return self.post(c,'/labs/lab/certificate-sets',body,READ,idem='same')
        with ThreadPoolExecutor(max_workers=4) as pool:r=list(pool.map(issue,range(4)))
        self.assertEqual(len({m['certificate_set_id'] for m in r}),1);self.assertEqual(len(self.s.sets('lab')),1)
        self.post(c,'/labs/lab/certificate-sets',{**body,'validity_seconds':90},READ,idem='same',status=409)
        self.post(c,'/labs/lab/certificate-sets',body,READ,status=409)
        def renew(i):return self.post(c,'/certificate-sets/'+r[0]['certificate_set_id']+'/renew',{},READ,idem='renew-once')
        with ThreadPoolExecutor(max_workers=3) as pool:rr=list(pool.map(renew,range(3)))
        self.assertEqual(len({m['certificate_set_id'] for m in rr}),1);self.assertEqual(len(self.s.sets('lab')),2)
    def test_T12_export_permissions_and_der(self):
        self.setup_pair();m=self.issue();c=self.client();path='/certificate-sets/'+m['certificate_set_id']+'/export'
        self.post(c,path,{'include_private_key':True},READ,status=403)
        r=c.post('/api/v1'+path,json={'include_private_key':True,'format':'der'},headers={'Authorization':'Bearer '+EXPORT});self.assertEqual(r.status_code,200,r.text if r.status_code!=200 else '');f=contents(r.content);self.assertIn('leaf.key.der',f);self.assertNotIn('ca.key.pem',f);key=ser.load_der_private_key(f['leaf.key.der'],PW.leaf);self.assertEqual(pki.public_der(key.public_key()),pub(x509.load_der_x509_certificate(f['leaf.cert.der'])))
        f=self.files(m,True,unencrypted=True);self.assertIsNotNone(ser.load_pem_private_key(f['leaf.key.pem'],None));self.assertTrue(any('export-private-unencrypted'==x['operation'] for x in self.s.audit('lab')))
        key,csr=self.csr();ext=self.issue('external',key_source='csr',csr_pem=csr.decode());self.post(c,'/certificate-sets/'+ext['certificate_set_id']+'/export',{'include_private_key':True},EXPORT,status=409)
    def test_T13_validity_seconds_and_clamp(self):
        self.lab(root_seconds=300);self.s.create_issuer('lab',IssuerCreate(issuer_id='ca-a',validity_seconds=120));m=self.issue(validity_seconds=10);f=self.files(m);leaf=cert(f['leaf.cert.pem']);self.assertEqual((leaf.not_valid_after_utc-leaf.not_valid_before_utc).total_seconds(),10)
        n=self.issue('clamp',validity_seconds=500);self.assertTrue(n['validity_adjusted']);self.assertEqual(n['not_after'],self.s.issuers('lab')[0]['not_after'])
        start=pki.now()+timedelta(seconds=5);end=start+timedelta(seconds=10);explicit=self.issue('explicit',not_before=start,not_after=end);self.assertEqual(explicit['not_after'],pki.iso(end));self.assertEqual(explicit['not_before'],pki.iso(start));self.error('CERT_TIME_INVALID',self.verify,explicit,at=end+timedelta(seconds=1))
    def test_T14_renew_dut_peer_and_reuse(self):
        a,b=self.pair();an=self.s.renew(a['certificate_set_id'],Renew(key_mode='reuse'));self.assertEqual(an['generation'],2);self.assertNotEqual(a['fingerprint_sha256'],an['fingerprint_sha256']);self.assertEqual(pub(cert(self.files(a)['leaf.cert.pem'])),pub(cert(self.files(an)['leaf.cert.pem'])));self.assertEqual(b,self.s.get_set(b['certificate_set_id']));bn=self.s.renew(b['certificate_set_id'],Renew());self.assertNotEqual(pub(cert(self.files(b)['leaf.cert.pem'])),pub(cert(self.files(bn)['leaf.cert.pem'])));self.error('NOT_LATEST_GENERATION',self.s.renew,a['certificate_set_id'],Renew())
    def test_T15_issuer_rotation(self):
        a,b=self.pair();old=a['issuer_generation_id'];new=self.s.renew_issuer('lab','ca-a',IssuerRenew());self.assertNotEqual(old,new['issuer_generation_id']);self.assertEqual(self.verify(a)['status'],'VALID_LAB');an=self.s.renew(a['certificate_set_id'],Renew());self.assertEqual(an['issuer_generation_id'],new['issuer_generation_id']);self.assertEqual(self.verify(an)['status'],'VALID_LAB');self.assertEqual(self.verify(b)['status'],'VALID_LAB')
        another=self.s.renew_issuer('lab','ca-a',IssuerRenew(key_mode='reuse'));items=self.s.issuers('lab');previous=next(x for x in items if x['id']==new['id']);latest=next(x for x in items if x['id']==another['id']);self.assertEqual(pub(cert(previous['certificate_pem'].encode())),pub(cert(latest['certificate_pem'].encode())))
    def test_T16_revoke_leaf_and_issuer(self):
        a,b=self.pair();other=self.issue('dut2');self.s.revoke_set(a['certificate_set_id'],Revoke());self.error('CERT_REVOKED_LAB',self.verify,a);self.assertEqual(self.verify(other)['status'],'VALID_LAB');self.s.revoke_issuer('lab','ca-a',IssuerRevoke(issuer_generation_id=a['issuer_generation_id']));self.error('CERT_REVOKED_LAB',self.verify,other);self.assertEqual(self.verify(b)['status'],'VALID_LAB');self.error('CERT_REVOKED_LAB',self.issue,'new')
    def test_T17_corruption_and_database_missing(self):
        self.setup_pair();m=self.issue();(self.base/'objects'/m['certificate_set_id']/'manifest.json').write_text('{}');self.error('ARTIFACT_CORRUPT',self.verify,m);(self.base/'lab.sqlite3').unlink();self.error('REPOSITORY_MISSING',self.verify,m);self.error('REPOSITORY_MISSING',Store,self.base)
    def test_T18_bad_csr_signature_key_mismatch(self):
        self.setup_pair();key,data=self.csr(der=True);bad=bytearray(data);bad[-1]^=1;self.error('CSR_INVALID_SIGNATURE',self.issue,'external',key_source='csr',csr_der_b64=base64.b64encode(bad).decode());self.error('CSR_IDENTITY_MISMATCH',self.issue,'wrong',key_source='csr',csr_der_b64=base64.b64encode(data).decode())
        m=self.issue();f=self.files(m);self.error('KEY_CERT_MISMATCH',pki.match_key,pki.new_key(),cert(f['leaf.cert.pem']))
    def test_T19_paths_and_no_secret_export(self):
        self.setup_pair();m=self.issue();self.error('INVALID_ID',self.s.get_root,'../outside');self.error('INVALID_ID',self.s.get_set,'../anything');f=self.files(m);self.assertFalse(any('.key.' in n for n in f));self.assertFalse(any(PW.root in d or PW.intermediate in d or PW.leaf in d for d in f.values()));self.assertNotIn('ca.key.pem',json.dumps(m))
        path=self.base/'objects'/m['certificate_set_id']/'leaf.cert.pem'
        with redirected_file(path, self.tmp.name, 'test_T19_paths_and_no_secret_export'):
            self.error('UNSAFE_PATH',self.verify,m)
        self.assertEqual(self.verify(m)['status'],'VALID_LAB')
    def test_T20_openapi_docs_and_cli(self):
        c=self.client();schema=c.get('/openapi.json').json();self.assertIn('/api/v1/labs/{lab}/certificate-sets',schema['paths']);self.assertIn('HTTPBearer',schema['components']['securitySchemes']);self.assertEqual(c.get('/docs').status_code,200)
        root=Path(__file__).resolve().parents[1]
        expected=tomllib.loads((root/'pyproject.toml').read_text(encoding='utf-8'))['project']['version']
        self.assertEqual(__version__,expected)
        self.assertEqual(schema['info']['version'],expected)
        self.assertEqual(c.get('/api/v1/health').json()['version'],expected)
        r=subprocess.run([sys.executable,str(root/'run_x509lab_v2.py'),'--version'],capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(r.stdout.strip(),expected)
    def test_T21_real_mtls(self):
        a,b=self.pair();paths=[]
        for m in (a,b):
            f=self.files(m,True);folder=Path(self.tmp.name)/m['subject_id'];folder.mkdir()
            for n in ('root.cert.pem','certificate-chain.pem','leaf.key.pem'):(folder/n).write_bytes(f[n])
            paths.append(folder)
        clientdir,serverdir=paths
        server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server.verify_mode=ssl.CERT_REQUIRED;server.load_verify_locations(cafile=str(serverdir/'root.cert.pem'));server.load_cert_chain(str(serverdir/'certificate-chain.pem'),str(serverdir/'leaf.key.pem'),PW.leaf)
        client=ssl.create_default_context(ssl.Purpose.SERVER_AUTH,cafile=str(clientdir/'root.cert.pem'));client.load_cert_chain(str(clientdir/'certificate-chain.pem'),str(clientdir/'leaf.key.pem'),PW.leaf)
        # In-process independent OpenSSL TLS handshake via socketpair; both peers validate each other's chain.
        def run_server(sock):
            with server.wrap_socket(sock,server_side=True) as tls:
                self.assertTrue(tls.getpeercert());self.assertEqual(tls.recv(4),b'ping');tls.sendall(b'pong');return tls.version()
        left,right=socket.socketpair();left.settimeout(5);right.settimeout(5)
        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                future=pool.submit(run_server,left)
                with client.wrap_socket(right,server_hostname='localhost') as tls:
                    tls.sendall(b'ping');self.assertEqual(tls.recv(4),b'pong');self.assertTrue(tls.getpeercert())
                self.assertIn(future.result(timeout=10),('TLSv1.2','TLSv1.3'))
        finally:left.close();right.close()
    def test_T22_restart_and_orphan(self):
        self.setup_pair();m=self.issue();reopened=Service(Store(self.base),PW);self.assertEqual(reopened.verify(m['certificate_set_id'],Verify())['status'],'VALID_LAB');(self.base/'objects'/'.stage-orphan').mkdir();self.error('INCOMPLETE_REPOSITORY',Store,self.base)
    def test_T23_legacy_storage_isolation(self):
        legacy=Path(self.tmp.name)/'legacy';legacy.mkdir();(legacy/'profile.json').write_text('{"profile":"X509LAB-P256-DEMO-v1"}');self.error('REPOSITORY_MISSING',Store,legacy);self.assertTrue((legacy/'profile.json').exists());self.lab(hierarchy='direct');m=self.issue(issuer='root');self.assertEqual(self.verify(m)['chain_depth'],2)
    def test_extra_bad_roles_and_time_untrusted(self):
        self.setup_pair();self.error('INVALID_SAN',self.issue,'server',role='server');m=self.issue();self.error('TIME_UNTRUSTED',self.verify,m,time_untrusted=True)
    def test_extra_real_http_server_cli_and_bind_policy(self):
        source=Path(__file__).resolve().parents[1];checkout=Path(self.tmp.name)/'checkout';checkout.mkdir()
        shutil.copytree(source/'src',checkout/'src',ignore=shutil.ignore_patterns('__pycache__'))
        for n in ('run_server.py','run_x509lab_v2.py'):shutil.copy2(source/n,checkout/n)
        (checkout/'artifacts').mkdir();env=os.environ.copy();env.update(X509LAB_ROOT_CA_PASSPHRASE=PW.root.decode(),X509LAB_INTERMEDIATE_CA_PASSPHRASE=PW.intermediate.decode(),X509LAB_SUBJECT_PASSPHRASE=PW.leaf.decode(),X509LAB_API_TOKEN=ADMIN,X509LAB_LAB_TOKENS_JSON='[]')
        bad=subprocess.run([sys.executable,'run_server.py','--host','0.0.0.0'],cwd=checkout,env=env,capture_output=True,text=True,timeout=10);self.assertEqual(bad.returncode,2);self.assertIn('LAN_TLS_REQUIRED',bad.stdout)
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
            sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        with subprocess.Popen([sys.executable,'run_server.py','--port',str(port)],cwd=checkout,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as proc:
            try:
                with httpx.Client(base_url=f'http://127.0.0.1:{port}/api/v1',trust_env=False,timeout=5,headers={'Authorization':'Bearer '+ADMIN}) as c:
                    ready=False
                    for _ in range(100):
                        if proc.poll() is not None:break
                        try:
                            if c.get('/health').status_code==200:ready=True;break
                        except httpx.TransportError:pass
                        time.sleep(.05)
                    self.assertTrue(ready,'Uvicorn did not start')
                    for path,body in [('/labs',{'lab_id':'live'}),('/labs/live/root-ca',{}),('/labs/live/issuers',{'issuer_id':'ca-a'}),('/labs/live/issuers',{'issuer_id':'ca-b'})]:
                        r=c.post(path,json=body);self.assertEqual(r.status_code,201,r.text)
                    for name,issuer in [('dut','ca-a'),('peer','ca-b')]:
                        r=c.post('/labs/live/certificate-sets',json={'subject_id':name,'issuer_id':issuer});self.assertEqual(r.status_code,201,r.text)
                    command=subprocess.run([sys.executable,'run_x509lab_v2.py','sets','--lab','live'],cwd=checkout,env=env,capture_output=True,text=True,timeout=10);self.assertEqual(command.returncode,0,command.stderr);self.assertEqual(len(json.loads(command.stdout)['result']),2)
            finally:
                proc.terminate()
                try:proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.communicate()
    def test_extra_reject_invalid_subject_and_date(self):
        self.setup_pair();self.error('INVALID_SUBJECT',self.issue,'bad-cn',subject={'common_name':'a'*65});self.error('INVALID_VALIDITY',self.issue,'bad-date',not_before=pki.dt.datetime(9999,12,31,tzinfo=pki.UTC),validity_seconds=86400)
    def test_extra_failed_write_rollback(self):
        self.setup_pair();bad=Service(self.store,Secrets(PW.root,PW.intermediate,None));self.error('LEAF_KEY_LOCKED',bad.issue,'lab',Issue(subject_id='dut',issuer_id='ca-a'));self.assertEqual(self.s.sets('lab'),[]);self.assertEqual(self.issue()['generation'],1);Store(self.base)

if __name__=='__main__':unittest.main()
