"""WS-00 regression: original independent v0.2.2 Q01-Q13 expectations.

Optional X509_ASSESS_OLD: path to separately extracted v0.2.1 checkout.
When unset, Q13 uses a disposable source copy with ONLY the QA-01 guard removed
for generating the historic fixture. Validation always uses the real current
source. This fallback is not an actual v0.2.1 upgrade test; use the supplied
old checkout for the G00 quality gate. Never use a live credential repository.
"""
import base64, hashlib, io, ipaddress, json, os, pathlib, shutil, sqlite3, subprocess, sys, tempfile, unittest, zipfile
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
ROOT=pathlib.Path(__file__).resolve().parents[1]
OLD=pathlib.Path(os.environ['X509_ASSESS_OLD']).resolve() if 'X509_ASSESS_OLD' in os.environ else None
sys.path.insert(0,str(ROOT/'src'))
from x509_provisioning_lab import __version__ as CURRENT_VERSION
from x509_provisioning_lab.v2.api import Access,create_app
from x509_provisioning_lab.v2.service import Service,Secrets
from x509_provisioning_lab.v2.store import Store
from x509_provisioning_lab.v2.models import LabCreate,RootCreate,IssuerCreate,Issue
from x509_provisioning_lab.v2 import san_profile
from x509_provisioning_lab.v2.errors import LabError
PW=Secrets(b'independent-022-root-fixture',b'independent-022-ca-fixture',b'independent-022-leaf-fixture')
ADMIN='a'*64; OP='b'*64; OTHER='c'*64
API='/api/v1'; URL=API+'/labs/lab/certificate-sets'
def hdr(token=OP,idem=None):
    return {'Authorization':'Bearer '+token,**({'Idempotency-Key':idem} if idem is not None else {})}
def csr(subject,entries=None,critical=False,der=False):
    builder=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,subject)]))
    if entries is not None:builder=builder.add_extension(x509.SubjectAlternativeName(entries),critical)
    req=builder.sign(ec.generate_private_key(ec.SECP256R1()),hashes.SHA256())
    assert req.is_signature_valid
    if der:return {'csr_der_b64':base64.b64encode(req.public_bytes(ser.Encoding.DER)).decode()}
    return {'csr_pem':req.public_bytes(ser.Encoding.PEM).decode()}
def snapshot(root):
    with closing(sqlite3.connect(root/'lab.sqlite3')) as c:
        rows={t:c.execute('SELECT * FROM '+t+' ORDER BY rowid').fetchall() for t in ('labs','objects','idempotency','audit')}
    files={str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (root/'objects').rglob('*') if p.is_file()}
    dirs={str(p.relative_to(root)) for p in (root/'objects').rglob('*') if p.is_dir()}
    return rows,files,dirs
class Independent(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix='assessment-022-');self.addCleanup(tmp.cleanup)
        self.root=pathlib.Path(tmp.name)/'repo';self.s=Service(Store(self.root),PW)
        self.s.create_lab(LabCreate(lab_id='lab'));self.s.create_root('lab',RootCreate());self.s.create_issuer('lab',IssuerCreate(issuer_id='a'));self.s.create_issuer('lab',IssuerCreate(issuer_id='b'))
        self.c=self.client(self.s);self.addCleanup(self.c.close)
    def client(self,service):
        return TestClient(create_app(service,Access(ADMIN,[{'token':OP,'actor':'operator','labs':['lab'],'private_export':False},{'token':OTHER,'actor':'other','labs':['other-lab'],'private_export':True}])),raise_server_exceptions=False)
    def post(self,url,body,code=201,idem=None,token=OP):
        r=self.c.post(url,json=body,headers=hdr(token,idem));self.assertEqual(r.status_code,code,(url,r.status_code,r.text[:400]));return r.json()
    def body(self,subject='dut',**kw):return {'subject_id':subject,'issuer_id':'a',**kw}
    def path(self,m):return API+'/certificate-sets/'+m['certificate_set_id']
    def issue(self,subject='dut',**kw):return self.post(URL,self.body(subject,**kw))
    def invalid(self,url,body,idem='retry'):
        before=snapshot(self.root);r=self.c.post(url,json=body,headers=hdr(OP,idem));self.assertIn(r.status_code,(400,422),(r.status_code,r.text[:500]));self.assertEqual(snapshot(self.root),before);return r.json()
    def test_Q01_uri_component_character_matrix(self):
        # Every octet represented by a valid triplet; component syntax only,
        # no percent-decoding or scheme-specific semantics in the lab profile.
        valid='urn:lab:'+''.join(f'%{i:02X}' for i in range(256))
        self.assertEqual(san_profile.uri_name(valid),valid)
        for part in ['https://u%40ser:p%3ass@a-b.example.:000443/a%2Fb?x=/a%3F#f%23','coaps://[::ffff:192.0.2.25]:0/a','x-custom:/a//b?x=1/2?3#','urn:lab:opaque:@!$&()*+,;=']:
            self.assertEqual(san_profile.uri_name(part),part)
        invalid=['urn:lab:%A','urn:lab:%é0','https://a.example/a?x=%-0','https://a.example/#%X1','https://%GG@a.example/','https://a.example/%00[','https://a.example/\\','https://a.example/#a#b','https://[2001:db8::1]:65536','https://[::ffff:192.0.2.01]','https://a.example:１２','https://user@:443','https://a.example.:','http://a.example:1:2','https://256.0.0.1/']
        for value in invalid:
            with self.subTest(value=value),self.assertRaises(LabError) as cm:san_profile.uri_name(value)
            self.assertEqual(cm.exception.code,'INVALID_SAN')
    def test_Q02_generated_mixed_san_exact_artifact_and_openssl(self):
        u='HTTPS://User%40x@peer.example:00443/a%2fb?x=1%2B2#A';m=self.issue('peer',issuer_id='b',role='server',san=[{'type':'URI','value':u},{'type':'DNS','value':'Peer.Example.'},{'type':'IP','value':'2001:0DB8:0:0:0:0:0:5'}]);self.assertEqual(m['san'],[{'type':'URI','value':u},{'type':'DNS','value':'peer.example'},{'type':'IP','value':'2001:db8::5'}])
        self.assertEqual(self.post(self.path(m)+'/verify',{},200)['status'],'VALID_LAB')
        for fmt in ('pem','der'):
            r=self.c.get(self.path(m)+'/bundle',params={'format':fmt},headers=hdr());self.assertEqual(r.status_code,200)
            with zipfile.ZipFile(io.BytesIO(r.content)) as z:
                man=json.loads(z.read('manifest.json'));self.assertFalse(man['export_state']['chain_validation_performed']);self.assertTrue(all(hashlib.sha256(z.read(n)).hexdigest()==h for n,h in man['artifact_sha256'].items()));self.assertFalse(any('.key.' in n for n in z.namelist()))
                cert=(x509.load_pem_x509_certificate(z.read('leaf.cert.pem')) if fmt=='pem' else x509.load_der_x509_certificate(z.read('leaf.cert.der')));ext=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value;self.assertEqual(ext.get_values_for_type(x509.UniformResourceIdentifier),[u]);self.assertEqual(ext.get_values_for_type(x509.DNSName),['peer.example']);self.assertEqual(ext.get_values_for_type(x509.IPAddress),[ipaddress.ip_address('2001:db8::5')])
        if not shutil.which('openssl'):self.skipTest('OpenSSL CLI unavailable')
        d=self.root/'objects'/m['certificate_set_id'];r=subprocess.run(['openssl','verify','-x509_strict','-purpose','sslserver','-verify_hostname','peer.example','-CAfile',str(d/'root.cert.pem'),'-untrusted',str(d/'intermediate.cert.pem'),str(d/'leaf.cert.pem')],capture_output=True,text=True);self.assertEqual(r.returncode,0,r.stdout+r.stderr)
    def test_Q03_invalid_mixed_san_atomic_retry(self):
        for typ,val in [('URI','urn:lab:%G2'),('DNS','a.example..'),('IP','::1%1'),('URI','https://host.example:99999')]:
            self.invalid(URL,self.body(san=[{'type':'DNS','value':'dut.example'},{'type':typ,'value':val}]))
        m=self.post(URL,self.body(san=[{'type':'URI','value':'urn:lab:%2F'}]),idem='retry');self.assertEqual(m['generation'],1);self.assertEqual(self.post(URL,self.body(san=[{'type':'URI','value':'urn:lab:%2F'}]),idem='retry'),m)
    def test_Q04_csr_absent_san_with_api_supplied_san_allowed(self):
        for der in (False,True):
            name='absent-der' if der else 'absent-pem';q=csr(name,None,der=der);m=self.issue(name,key_source='csr',san=[{'type':'DNS','value':'peer.example'}],role='server',**q)
            self.assertEqual(self.post(self.path(m)+'/verify',{},200)['status'],'VALID_LAB')
            self.assertFalse(m['key_exportable'])
    def test_Q05_csr_present_nonempty_mismatch_and_unsupported_types(self):
        q=csr('dut',[x509.DNSName('dut.example')]);self.invalid(URL,self.body(key_source='csr',**q,san=[{'type':'DNS','value':'other.example'}]))
        for entries in ([x509.RFC822Name('device@example.test')],[x509.IPAddress(ipaddress.ip_network('192.0.2.0/24'))],[x509.DNSName('dut.example'),x509.DNSName('DUT.EXAMPLE.')],[x509.UniformResourceIdentifier('urn:lab:x%0')]):
            self.invalid(URL,self.body(key_source='csr',**csr('dut',entries,der=True),san=[{'type':'DNS','value':'dut.example'}]))
        self.invalid(URL,self.body(key_source='csr',**csr('dut',[x509.DNSName('dut.example')],critical=True)))
    def test_Q06_csr_explicit_empty_san_without_override_rejected(self):
        for der in (False,True):self.invalid(URL,self.body(key_source='csr',**csr('dut',[],der=der)))
    def test_Q07_csr_empty_san_with_valid_override_must_reject(self):
        # A present but empty GeneralNames sequence violates the normal
        # extension-request profile; unlike an omitted SAN it cannot be rescued.
        for der in (False,True):
            with self.subTest(encoding='DER' if der else 'PEM'):
                subject='empty-der' if der else 'empty-pem';q=csr(subject,[],der=der);self.invalid(URL,self.body(subject,key_source='csr',san=[{'type':'URI','value':'urn:lab:dut'}],**q),idem=subject)
    def test_Q08_csr_empty_san_renewal_must_reject(self):
        a=self.issue('dut',key_source='csr',**csr('dut',[x509.UniformResourceIdentifier('urn:lab:dut')]))
        self.invalid(self.path(a)+'/renew',{'key_mode':'csr',**csr('dut',[],der=True)})
    def test_Q09_csr_order_normalization_and_renewal(self):
        entries=[x509.DNSName('PEER.Example.'),x509.IPAddress(ipaddress.ip_address('::ffff:192.0.2.12')),x509.UniformResourceIdentifier('urn:lab:a%2F')]
        m=self.issue('dut',role='dual',key_source='csr',**csr('dut',entries),san=[{'type':'URI','value':'urn:lab:a%2F'},{'type':'IP','value':'::ffff:c000:20c'},{'type':'DNS','value':'peer.example'}]);new=self.post(self.path(m)+'/renew',{'key_mode':'csr',**csr('dut',list(reversed(entries)),der=True)},idem='renew-order');self.assertEqual(new['generation'],2);self.assertEqual(new['san'],m['san']);self.assertEqual(self.post(self.path(new)+'/verify',{},200)['status'],'VALID_LAB')
    def test_Q10_direct_mode_same_profile(self):
        self.s.create_lab(LabCreate(lab_id='direct',hierarchy='direct'));self.s.create_root('direct',RootCreate());u=API+'/labs/direct/certificate-sets'
        bad={'subject_id':'dut','issuer_id':'root','san':[{'type':'URI','value':'urn:lab:%Q0'}]};before=snapshot(self.root);r=self.c.post(u,json=bad,headers=hdr(ADMIN,'direct'));self.assertEqual(r.status_code,400);self.assertEqual(snapshot(self.root),before)
        bad['san'][0]['value']='urn:lab:ok%00';m=self.post(u,bad,token=ADMIN,idem='direct');self.assertEqual(m['chain_depth'],2);self.assertEqual(self.post(self.path(m)+'/verify',{},200,token=ADMIN)['status'],'VALID_LAB')
    def test_Q11_concurrent_valid_invalid_isolation_and_replay(self):
        def invoke(i):
            if i%2:return self.c.post(URL,json=self.body('invalid',san=[{'type':'URI','value':'urn:lab:%AA%Z0'}]),headers=hdr(OP,'bad'))
            return self.c.post(URL,json=self.body('valid',san=[{'type':'DNS','value':'a.example.'}]),headers=hdr(OP,'good'))
        with ThreadPoolExecutor(max_workers=8) as pool:res=list(pool.map(invoke,range(10)))
        self.assertEqual([r.status_code for r in res],[201,400]*5);self.assertTrue(all(res[i].json()==res[0].json() for i in range(0,10,2)));self.assertEqual(len(self.s.sets('lab')),1);self.s.store.check_integrity()
        with closing(sqlite3.connect(self.root/'lab.sqlite3')) as c:self.assertEqual(c.execute("SELECT COUNT(*) FROM idempotency WHERE key='bad'").fetchone()[0],0)
    def test_Q12_replay_scope_and_old_generation_after_revocation(self):
        body=self.body('dut',san=[{'type':'URI','value':'urn:lab:one%20two'}]);m=self.post(URL,body,idem='good');before=snapshot(self.root);self.post(URL,body,code=403,token=OTHER,idem='good');self.assertEqual(snapshot(self.root),before)
        self.post(API+'/labs/lab/issuers/a/renew',{},token=ADMIN);new=self.post(self.path(m)+'/renew',{},idem='rotate');self.assertNotEqual(m['issuer_generation_id'],new['issuer_generation_id']);self.post(self.path(m)+'/revoke',{'reason':'superseded'},200);self.assertEqual(self.post(URL,body,idem='good'),m);self.assertEqual(self.post(self.path(new)+'/verify',{},200)['status'],'VALID_LAB');self.post(self.path(m)+'/verify',{},409)
    def test_Q13_old_empty_san_verify_and_replay_must_reject(self):
        # G00: generate using the actual separately extracted v0.2.1 source.
        # Default CI: isolate a synthetic pre-fix source in a disposable tree.
        # Neither mode changes the product source or any stored manifest/hash.
        oldroot=self.root.parent/'oldrepo';code=r'''
import json,sys
from pathlib import Path
from x509_provisioning_lab import __version__
from x509_provisioning_lab.v2.service import Service,Secrets
from x509_provisioning_lab.v2.store import Store
from x509_provisioning_lab.v2.models import LabCreate,RootCreate,IssuerCreate,Issue
assert __version__=='0.2.1'
s=Service(Store(Path(sys.argv[1])),Secrets(b'independent-022-root-fixture',b'independent-022-ca-fixture',b'independent-022-leaf-fixture'))
s.create_lab(LabCreate(lab_id='lab'));s.create_root('lab',RootCreate());s.create_issuer('lab',IssuerCreate(issuer_id='a'))
print(json.dumps(s.issue('lab',Issue(**json.loads(sys.argv[2])),actor='operator',idem='old-empty')))
'''
        old=OLD
        if old is None:
            old=self.root.parent/'qa01-pre-guard-fixture'
            shutil.copytree(ROOT/'src',old/'src',ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
            copied=old/'src/x509_provisioning_lab/v2/pki.py'
            guard="                require(bool(names),'INVALID_SAN','CSR SAN extension must not be empty')\n"
            text=copied.read_text(encoding='utf-8')
            self.assertEqual(text.count(guard),1,'Fixture generator must remove exactly the QA-01 guard')
            copied.write_text(text.replace(guard,''),encoding='utf-8')
            code=code.replace("assert __version__=='0.2.1'",f"assert __version__=={CURRENT_VERSION!r}")
        body=self.body('old-empty',key_source='csr',san=[{'type':'URI','value':'urn:lab:old'}],**csr('old-empty',[],der=True));env={**os.environ,'PYTHONPATH':str(old/'src')};m=json.loads(subprocess.check_output([sys.executable,'-c',code,str(oldroot),json.dumps(body)],cwd=old,env=env,text=True,timeout=60));before=snapshot(oldroot);s=Service(Store(oldroot),PW)
        with self.client(s) as c:
            v=c.post(self.path(m)+'/verify',json={},headers=hdr());r=c.post(URL,json=body,headers=hdr(OP,'old-empty'));ex=c.get(self.path(m)+'/bundle',headers=hdr());ready=c.get(API+'/ready');self.assertEqual(ex.status_code,200);self.assertEqual(ready.status_code,200);self.assertEqual(snapshot(oldroot),before)
            self.assertEqual((v.status_code,r.status_code),(400,409),(v.status_code,v.json().get('status'),r.status_code))
if __name__=='__main__':unittest.main(verbosity=2)
