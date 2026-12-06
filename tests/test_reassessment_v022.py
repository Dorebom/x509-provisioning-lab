"""Regression copy of the v0.2.1 independent assessment; assertions unchanged.
Run via python run_tests.py or run_tests_v2.py.
Only disposable test credentials and isolated temporary repositories are used.
"""
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
import base64, datetime as dt, hashlib, io, json, os, shutil, socket, sqlite3, ssl, subprocess, tempfile, time, unittest, zipfile
from concurrent.futures import ThreadPoolExecutor
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
import httpx
from x509_provisioning_lab.v2.api import Access, create_app
from x509_provisioning_lab.v2.service import Service, Secrets
from x509_provisioning_lab.v2.store import Store
from x509_provisioning_lab.v2.models import Issue, Verify
from x509_provisioning_lab.cli import resolve_lab_root, artifacts_directory
from x509_provisioning_lab.core import LabCAError
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2 import pki

PW=Secrets(b'reassessment-root-fixture',b'reassessment-issuer-fixture',b'reassessment-leaf-fixture')
ADMIN='A'*64; OP='B'*64; EXP='C'*64; OUTSIDE='D'*64
P='/api/v1'; L='/labs/lab'; ISSUE=L+'/certificate-sets'
def H(t=ADMIN,k=None):
    h={'Authorization':'Bearer '+t}
    if k is not None: h['Idempotency-Key']=k
    return h

def unpack(resp):
    with zipfile.ZipFile(io.BytesIO(resp.content)) as z:
        assert z.testzip() is None
        files={n:z.read(n) for n in z.namelist()}
    m=json.loads(files['manifest.json'])
    assert set(m['artifact_sha256'])==set(files)-{'manifest.json'}
    assert all(hashlib.sha256(files[n]).hexdigest()==d for n,d in m['artifact_sha256'].items())
    return files,m

class Reassessment(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory(prefix='independent-021-'); self.addCleanup(t.cleanup)
        self.tmp=Path(t.name);self.repo=self.tmp/'repository'; self.s=Service(Store(self.repo),PW)
        tokens=[{'actor':a,'token':t,'labs':[l],'private_export':p} for a,t,l,p in [('operator',OP,'lab',False),('exporter',EXP,'lab',True),('outside',OUTSIDE,'elsewhere',False)]]
        self.c=TestClient(create_app(self.s,Access(ADMIN,tokens)),raise_server_exceptions=False);self.addCleanup(self.c.close)
        self.post('/labs',{'lab_id':'lab'},201,key='lab-init')
        self.root=self.post(L+'/root-ca',{},201,key='root-init').json()
        self.a=self.post(L+'/issuers',{'issuer_id':'ca-a'},201,key='ca-a-init').json()
        self.b=self.post(L+'/issuers',{'issuer_id':'ca-b'},201,key='ca-b-init').json()
    def post(self,path,body,status=200,token=ADMIN,key=None):
        r=self.c.post(P+path,json=body,headers=H(token,key));self.assertEqual(r.status_code,status,(path,r.text[:500]));return r
    def get(self,path,status=200,token=ADMIN):
        r=self.c.get(P+path,headers=H(token));self.assertEqual(r.status_code,status,(path,r.text[:500]));return r
    def issue(self,subject='dut',issuer='ca-a',key=None,token=OP,**kwargs):
        return self.post(ISSUE,{'subject_id':subject,'issuer_id':issuer,**kwargs},201,token,key).json()
    def path(self,m):return '/certificate-sets/'+m['certificate_set_id']
    def artifact(self,m,name):return self.repo/'objects'/(m.get('certificate_set_id') or m['id'])/name
    def test_R01_all_mutation_replays_and_no_side_effects(self):
        # Exercise creation, renewal, revocation, and pinned generations, not just Leaf issue.
        a=self.issue(key='issue'); path=self.path(a)
        a2=self.post(path+'/renew',{},201,OP,'renew').json()
        ca2=self.post(L+'/issuers/ca-a/renew',{},201,ADMIN,'ca-renew').json()
        rev=self.post(self.path(a2)+'/revoke',{},200,OP,'leaf-revoke').json()
        irbody={'issuer_generation_id':self.a['issuer_generation_id']}
        revca=self.post(L+'/issuers/ca-a/revoke',irbody,200,ADMIN,'ca-revoke').json()
        audit=self.get(L+'/audit').json()
        self.assertEqual(self.issue(key='issue'),a)
        self.assertEqual(self.post(path+'/renew',{},201,OP,'renew').json(),a2)
        self.assertEqual(self.post(L+'/issuers/ca-a/renew',{},201,ADMIN,'ca-renew').json(),ca2)
        self.assertEqual(self.post(self.path(a2)+'/revoke',{},200,OP,'leaf-revoke').json(),rev)
        self.assertEqual(self.post(L+'/issuers/ca-a/revoke',irbody,200,ADMIN,'ca-revoke').json(),revca)
        self.assertEqual(self.get(L+'/audit').json(),audit)
        self.assertEqual(len(self.get(ISSUE).json()),2)
        self.assertEqual(self.post(ISSUE,{'subject_id':'dut','issuer_id':'ca-b'},409,OP,'issue').json()['reason_code'],'IDEMPOTENCY_CONFLICT')
    def test_R02_pinned_old_ca_key_corruption_after_rotation(self):
        a=self.issue(key='original');self.post(L+'/issuers/ca-a/renew',{},201)
        peer=self.issue('peer','ca-b',key='peer')
        target=self.artifact(self.a,'ca.key.pem');orig=target.read_bytes();target.write_bytes(orig+b'x')
        r=self.post(ISSUE,{'subject_id':'dut','issuer_id':'ca-a'},409,OP,'original')
        self.assertEqual(r.json()['reason_code'],'ARTIFACT_CORRUPT')
        self.assertEqual(self.issue('peer','ca-b',key='peer'),peer)
        self.get('/ready',503);target.write_bytes(orig);self.get('/ready')
        self.assertEqual(self.issue(key='original'),a)
    def test_R03_renewal_and_revocation_replay_checks_artifacts(self):
        a=self.issue(); b=self.post(self.path(a)+'/renew',{},201,OP,'renew').json()
        self.post(self.path(b)+'/revoke',{},200,OP,'revoke')
        target=self.artifact(b,'request.csr.pem');target.unlink()
        for path,k in [(self.path(a)+'/renew','renew'),(self.path(b)+'/revoke','revoke')]:
            self.assertEqual(self.post(path,{},409,OP,k).json()['reason_code'],'ARTIFACT_CORRUPT')
        self.assertEqual(len(self.get(ISSUE).json()),2)
    def test_R04_external_csr_reordered_dn_and_new_key(self):
        attrs=[x509.NameAttribute(NameOID.COMMON_NAME,'external'),x509.NameAttribute(NameOID.ORGANIZATION_NAME,'  開発 Lab  '),x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME,' Unit ')]
        def csr(attrs):
            k=ec.generate_private_key(ec.SECP256R1());return x509.CertificateSigningRequestBuilder().subject_name(x509.Name(attrs)).add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier('urn:lab:external')]),False).sign(k,hashes.SHA256())
        c1,c2=csr(attrs),csr(list(reversed(attrs)))
        a=self.issue('external',key_source='csr',csr_pem=c1.public_bytes(ser.Encoding.PEM).decode())
        b=self.post(self.path(a)+'/renew',{'key_mode':'csr','csr_der_b64':base64.b64encode(c2.public_bytes(ser.Encoding.DER)).decode()},201,OP).json()
        self.assertEqual(a['subject'],b['subject']);self.assertEqual(b['subject']['organization'],'  開発 Lab  ')
        f,m=unpack(self.get(self.path(b)+'/bundle',token=OP));cert=x509.load_pem_x509_certificate(f['leaf.cert.pem']);self.assertEqual(cert.subject,c2.subject);self.assertEqual(cert.public_key().public_numbers(),c2.public_key().public_numbers());self.assertFalse(any('.key.' in n for n in f))
        self.assertEqual(self.post(self.path(b)+'/verify',{},200,OP).json()['proof_of_possession'],'EXTERNAL_KEY_NOT_AVAILABLE')
        self.post(self.path(b)+'/export',{'include_private_key':True},409,EXP)
        self.post(self.path(b)+'/renew',{'key_mode':'csr','csr_pem':csr([attrs[0],x509.NameAttribute(NameOID.ORGANIZATION_NAME,'changed'),attrs[2]]).public_bytes(ser.Encoding.PEM).decode()},400,OP)
    def test_R05_strict_boolean_http_and_secret_export_audit(self):
        a=self.issue();path=self.path(a)
        audit=self.get(L+'/audit').json()
        for val in ('true','false','yes','1',0,1,None,[],{}):
            self.post(path+'/export',{'include_private_key':val,'key_encryption':'unencrypted'},422,EXP)
            self.post(path+'/verify',{'check_key':val},422,OP)
            self.post(path+'/verify',{'time_untrusted':val},422,OP)
        self.assertEqual(self.get(L+'/audit').json(),audit)
        self.post(path+'/export',{'include_private_key':True},403,OP)
        self.post(path+'/export',{'include_private_key':True},403,OUTSIDE)
        r=self.post(path+'/export',{'include_private_key':True,'key_encryption':'encrypted','format':'der'},200,EXP);f,m=unpack(r)
        self.assertEqual({n for n in f if '.key.' in n},{'leaf.key.der'});self.assertEqual(r.headers['cache-control'],'no-store');self.assertEqual(ser.load_der_private_key(f['leaf.key.der'],PW.leaf).public_key().public_numbers(),x509.load_der_x509_certificate(f['leaf.cert.der']).public_key().public_numbers())
    def test_R06_datetime_boundaries_across_mutations(self):
        a=self.issue();path=self.path(a)
        for val in ('2026-12-05 12:00:00Z','2026-12-05T12:00Z','2026-12-05T12:00:00+24:00','0001-01-01T00:00:00+00:01','9999-12-31T23:59:59-00:01',True,12345,'12345','2026-12-05T12:00:00.1234567Z'):
            self.post(path+'/verify',{'at':val},422,OP)
            self.post(path+'/renew',{'not_before':val},422,OP)
            self.post(L+'/issuers/ca-a/renew',{'not_after':val},422)
        self.post(path+'/renew',{'not_before':'9999-12-31T23:59:59Z','validity_seconds':1},400,OP)
        self.post(path+'/renew',{'validity_seconds':True},422,OP)
        self.assertEqual(len(self.get(ISSUE).json()),1)
        end=dt.datetime.fromisoformat(a['not_after'].replace('Z','+00:00'))
        self.post(path+'/verify',{'at':end.astimezone(dt.timezone(dt.timedelta(hours=-9))).isoformat()},200,OP)
        self.post(path+'/verify',{'at':(end+dt.timedelta(microseconds=1)).isoformat()},400,OP)
    def test_R07_scoped_token_boundaries_actual_http_transport(self):
        # Start a disposable real Uvicorn server with a 4096-byte scoped token.
        copy=self.tmp/'checkout';shutil.copytree(ROOT/'src',copy/'src',ignore=shutil.ignore_patterns('__pycache__'));shutil.copy2(ROOT/'run_server.py',copy/'run_server.py');shutil.copy2(ROOT/'run_x509lab_v2.py',copy/'run_x509lab_v2.py');(copy/'artifacts').mkdir()
        t='X'*4096;env=os.environ.copy();env.update(X509LAB_API_TOKEN=ADMIN,X509LAB_LAB_TOKENS_JSON=json.dumps([{'actor':'scope','token':t,'labs':['lab'],'private_export':False}]),X509LAB_ROOT_CA_PASSPHRASE=PW.root.decode(),X509LAB_INTERMEDIATE_CA_PASSPHRASE=PW.intermediate.decode(),X509LAB_SUBJECT_PASSPHRASE=PW.leaf.decode())
        with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        proc=subprocess.Popen([sys.executable,str(copy/'run_server.py'),'--port',str(port)],cwd=copy,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            with httpx.Client(base_url=f'http://127.0.0.1:{port}',timeout=3,trust_env=False) as client:
                for _ in range(60):
                    if proc.poll() is not None:self.fail('server exited')
                    try:
                        if client.get(P+'/health').status_code==200:break
                    except httpx.HTTPError:pass
                    time.sleep(.1)
                else:self.fail('server not ready')
                self.assertEqual(client.post(P+'/labs',json={'lab_id':'lab'},headers=H()).status_code,201)
                self.assertEqual(client.get(P+'/labs',headers=H(t)).status_code,200)
                self.assertEqual(client.get(P+'/labs',headers=H(t+'X')).status_code,401)
                self.assertEqual(client.post(P+L+'/root-ca',json={},headers=H(t)).status_code,403)
                self.assertEqual(client.get(P+'/labs',headers=H('X'*31)).status_code,401)
        finally:
            proc.terminate();proc.wait(timeout=10)
    def test_R08_repository_readiness_missing_database_and_recovery(self):
        self.issue(); db=self.repo/'lab.sqlite3';backup=self.tmp/'saved.sqlite3';shutil.copy2(db,backup);db.unlink()
        self.get('/health');self.get('/ready',503);self.assertFalse(db.exists())
        shutil.copy2(backup,db);self.get('/ready');self.assertEqual(len(self.get(ISSUE).json()),1)
        # Simulate a corrupt (non-SQLite) file; neither ready nor startup must create a replacement.
        raw=b'not sqlite';db.write_bytes(raw);self.get('/ready',503);self.assertEqual(db.read_bytes(),raw)
        with self.assertRaises(LabError):Store(self.repo)
        shutil.copy2(backup,db);self.get('/ready')
    def test_R09_export_pinned_revocation_states_and_hashes(self):
        a=self.issue();peer=self.issue('peer','ca-b',role='server',san=[{'type':'DNS','value':'peer.lab.test'}]);p=self.path(a)
        original=self.artifact(a,'manifest.json').read_bytes();ca2=self.post(L+'/issuers/ca-a/renew',{},201).json();new=self.post(p+'/renew',{},201,OP).json()
        self.post(L+'/issuers/ca-a/revoke',{'issuer_generation_id':self.a['issuer_generation_id'],'reason':'ca-compromise'})
        self.post(p+'/revoke',{'reason':'superseded'},200,OP)
        for fmt in ('pem','der'):
            f,m=unpack(self.get(p+'/bundle?format='+fmt,token=OP));self.assertEqual(m['issuer_generation_id'],self.a['issuer_generation_id']);self.assertIsNotNone(m['export_state']['issuer_revoked_at']);self.assertIsNotNone(m['export_state']['leaf_revoked_at']);self.assertEqual(m['export_state']['issuer_revocation_reason'],'ca-compromise');self.assertFalse(m['export_state']['chain_validation_performed']);self.assertFalse(any('.key.' in n for n in f))
            for other in (new,peer):
                _,v=unpack(self.get(self.path(other)+'/bundle?format='+fmt,token=OP));self.assertIsNone(v['export_state']['issuer_revoked_at']);self.assertIsNone(v['export_state']['leaf_revoked_at'])
        self.assertEqual(self.artifact(a,'manifest.json').read_bytes(),original)
    def test_R10_legacy_reserved_aliases_and_symlink(self):
        root=artifacts_directory()
        for p in ('v2-repository.','V2-REPOSITORY ','exports...','ExPoRtS .','v2-repository/objects','artifacts/exports/sub'):
            with self.assertRaises(LabCAError) as cm:resolve_lab_root(Path(p))
            self.assertEqual(cm.exception.code,'RESERVED_ROOT')
        if os.name!='nt':
            from unittest.mock import patch
            fake=self.tmp/'legacy-artifacts';fake.mkdir();(fake/'alias').symlink_to(self.repo,target_is_directory=True)
            with patch('x509_provisioning_lab.cli.artifacts_directory',return_value=fake):
                with self.assertRaises(LabCAError):resolve_lab_root(Path('alias')/'objects')
            with self.assertRaises(LabError):Store(fake/'alias')
    def test_R11_concurrent_readiness_issue_and_idempotency(self):
        body={'subject_id':'parallel','issuer_id':'ca-a'}
        def issue(_):return self.c.post(P+ISSUE,json=body,headers=H(OP,'parallel'))
        def ready(_):return self.c.get(P+'/ready').status_code
        with ThreadPoolExecutor(max_workers=8) as pool:
            a=[pool.submit(issue,i) for i in range(6)];b=[pool.submit(ready,i) for i in range(6)]
            results=[f.result() for f in a];codes=[f.result() for f in b]
        self.assertEqual([r.status_code for r in results],[201]*6);self.assertTrue(all(r.json()==results[0].json() for r in results));self.assertEqual(codes,[200]*6);self.assertEqual(len(self.get(ISSUE).json()),1);Store(self.repo)
    def test_R12_openssl_after_issuer_rotation(self):
        if not shutil.which('openssl'): self.skipTest('OpenSSL CLI unavailable')
        a=self.issue();b=self.issue('peer','ca-b',role='server',san=[{'type':'DNS','value':'peer.lab.test'}]);ca2=self.post(L+'/issuers/ca-a/renew',{},201).json();a2=self.post(self.path(a)+'/renew',{},201,OP).json()
        paths=[]
        for i,m in enumerate((a,b,a2)):
            f,_=unpack(self.get(self.path(m)+'/bundle',token=OP));d=self.tmp/str(i);d.mkdir()
            for n,data in f.items():(d/n).write_bytes(data)
            paths.append(d)
        self.assertEqual((paths[0]/'root.cert.pem').read_bytes(),(paths[1]/'root.cert.pem').read_bytes());self.assertNotEqual((paths[0]/'intermediate.cert.pem').read_bytes(),(paths[2]/'intermediate.cert.pem').read_bytes())
        def verify(i,issuer,purpose,host=None):
            d=paths[i];cmd=['openssl','verify','-x509_strict','-CAfile',str(d/'root.cert.pem'),'-untrusted',str(paths[issuer]/'intermediate.cert.pem'),'-purpose',purpose]
            if host:cmd+=['-verify_hostname',host]
            r=subprocess.run(cmd+[str(d/'leaf.cert.pem')],capture_output=True,text=True,timeout=10);return r.returncode
        self.assertEqual(verify(0,0,'sslclient'),0);self.assertEqual(verify(1,1,'sslserver','peer.lab.test'),0);self.assertEqual(verify(2,2,'sslclient'),0);self.assertNotEqual(verify(0,2,'sslclient'),0);self.assertNotEqual(verify(1,1,'sslserver','incorrect.lab.test'),0)

    def test_R13_normal_generation_rejects_malformed_uri_san(self):
        # RFC 5280 section 4.2.1.6 / RFC 3986 section 2.1.
        # No Fault Injection endpoint is involved. A normal issuer should reject this value.
        bad='urn:lab:device:%ZZ'
        r=self.c.post(P+ISSUE,json={'subject_id':'malformed','issuer_id':'ca-a','san':[{'type':'URI','value':bad}]},headers=H(OP))
        observed={'issue_http':r.status_code}
        if r.status_code==201:
            meta=r.json();files,_=unpack(self.get(self.path(meta)+'/bundle',token=OP));cert=x509.load_pem_x509_certificate(files['leaf.cert.pem'])
            observed['certificate_uri_san']=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)
            check=self.c.post(P+self.path(meta)+'/verify',json={},headers=H(OP));observed.update(verify_http=check.status_code,verify_status=check.json().get('status'))
        print('R13 observation:',json.dumps(observed),flush=True)
        self.assertIn(r.status_code,(400,422),'Normal issuance must reject invalid URI percent encoding')
        self.assertEqual(self.get(ISSUE).json(),[])
    def test_R14_external_csr_rejects_malformed_uri_san(self):
        # Signed CSR input must pass the same normal-profile SAN grammar checks.
        key=ec.generate_private_key(ec.SECP256R1());bad='urn:lab:device:%ZZ'
        csr=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'external-bad')])).add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(bad)]),False).sign(key,hashes.SHA256())
        self.assertTrue(csr.is_signature_valid)
        r=self.c.post(P+ISSUE,json={'subject_id':'external-bad','issuer_id':'ca-a','key_source':'csr','csr_pem':csr.public_bytes(ser.Encoding.PEM).decode()},headers=H(OP))
        observed={'issue_http':r.status_code}
        if r.status_code==201:
            meta=r.json();files,_=unpack(self.get(self.path(meta)+'/bundle',token=OP));cert=x509.load_pem_x509_certificate(files['leaf.cert.pem'])
            observed['certificate_uri_san']=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)
            check=self.c.post(P+self.path(meta)+'/verify',json={},headers=H(OP));observed.update(verify_http=check.status_code,verify_status=check.json().get('status'))
        print('R14 observation:',json.dumps(observed),flush=True)
        self.assertIn(r.status_code,(400,422),'Signed CSR does not make invalid URI syntax valid')
        self.assertEqual(self.get(ISSUE).json(),[])
    def test_R15_valid_san_controls(self):
        a=self.issue('uri-valid',san=[{'type':'URI','value':'urn:lab:device:001'},{'type':'URI','value':'https://device.lab.test/path%20name'}]);b=self.issue('ip-valid','ca-b',role='server',san=[{'type':'IP','value':'127.0.0.1'},{'type':'IP','value':'::1'},{'type':'DNS','value':'peer.lab.test'}])
        for m in (a,b):
            self.assertEqual(self.post(self.path(m)+'/verify',{},200,OP).json()['status'],'VALID_LAB');unpack(self.get(self.path(m)+'/bundle',token=OP))
    def test_R16_real_https_api_with_certificate_verification(self):
        # Verify TLS transport on loopback, not an actual LAN or DUT.
        m=self.issue('api-tls','ca-b',role='server',san=[{'type':'IP','value':'127.0.0.1'}]);f,_=unpack(self.post(self.path(m)+'/export',{'include_private_key':True,'key_encryption':'unencrypted'},200,EXP))
        for n in ('certificate-chain.pem','root.cert.pem','leaf.key.pem'):(self.tmp/n).write_bytes(f[n])
        copy=self.tmp/'https-checkout';shutil.copytree(ROOT/'src',copy/'src',ignore=shutil.ignore_patterns('__pycache__'))
        for n in ('run_server.py','run_x509lab_v2.py'):shutil.copy2(ROOT/n,copy/n)
        (copy/'artifacts').mkdir();env=os.environ.copy();env.update(X509LAB_API_TOKEN=ADMIN,X509LAB_LAB_TOKENS_JSON='[]')
        with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        proc=subprocess.Popen([sys.executable,str(copy/'run_server.py'),'--port',str(port),'--tls-cert',str(self.tmp/'certificate-chain.pem'),'--tls-key',str(self.tmp/'leaf.key.pem')],cwd=copy,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            ctx=ssl.create_default_context(cafile=str(self.tmp/'root.cert.pem'))
            with httpx.Client(base_url=f'https://127.0.0.1:{port}',verify=ctx,timeout=3,trust_env=False) as client:
                for _ in range(60):
                    if proc.poll() is not None:self.fail('TLS server exited')
                    try:
                        if client.get(P+'/health').status_code==200:break
                    except httpx.HTTPError:pass
                    time.sleep(.1)
                else:self.fail('TLS server not ready')
                self.assertEqual(client.get(P+'/ready').status_code,200)
                self.assertEqual(client.get(P+'/labs').status_code,401)
                self.assertEqual(client.get(P+'/labs',headers=H()).status_code,200)
            with httpx.Client(base_url=f'https://127.0.0.1:{port}',timeout=3,trust_env=False) as client:
                with self.assertRaises(httpx.ConnectError):client.get(P+'/health')
        finally:proc.terminate();proc.wait(timeout=10)

if __name__=='__main__':unittest.main(verbosity=2)
