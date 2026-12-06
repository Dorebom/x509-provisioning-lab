"""WS-05: transport-to-fixture integration (disposable local credentials only).

No in-process ASGI transport for these requests. Verify the bytes actually returned
by the HTTP server, not the generator's internal representation. No DUT claims.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from x509_provisioning_lab.v2 import pki
from x509_provisioning_lab.v2.models import LabCreate, RootCreate, IssuerCreate, Issue, Renew, Export
from x509_provisioning_lab.v2.service import Service, Secrets
from x509_provisioning_lab.v2.store import Store
from x509_provisioning_lab.fault.catalog import FAULT_TYPES

ROOT = Path(__file__).resolve().parents[1]
PREFIX = '/api/v1'
PW = Secrets(b'ws05-disposable-root-test', b'ws05-disposable-issuer-test', b'ws05-disposable-leaf-test')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def snapshot(base, dbname, tables):
    with closing(sqlite3.connect(base / dbname)) as c:
        rows = {t: c.execute('SELECT * FROM '+t+' ORDER BY rowid').fetchall() for t in tables}
        version = c.execute('PRAGMA user_version').fetchone()[0]
    return version, rows, {p.relative_to(base/'objects').as_posix(): sha(p.read_bytes())
                           for p in (base/'objects').rglob('*') if p.is_file()}


def cert(b, fmt):
    return (x509.load_pem_x509_certificate if fmt=='pem' else x509.load_der_x509_certificate)(b)


def spki(obj):
    return obj.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)


def receive_exact(sock, size):
    result = bytearray()
    while len(result) < size:
        part = sock.recv(size-len(result))
        if not part:
            break
        result.extend(part)
    return bytes(result)


def tls_endpoint(operation):
    """Capture verification and secondary transport outcomes separately."""
    try:
        return ('ok' if operation() else 'incomplete', None)
    except ssl.SSLCertVerificationError as exc:
        return ('verify_error', exc.verify_code)
    except ssl.SSLError as exc:
        return ('tls_error', exc.reason)
    except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError) as exc:
        return ('transport_closed', getattr(exc, 'winerror', None) or exc.errno)


def assess_exchange(client, server, success=None, reject_side=None, verify_codes=()):
    outcomes = {'dut':client, 'peer':server}
    if client[0] == server[0] == 'ok':
        if success is False:
            raise AssertionError('Unexpected authenticated application exchange')
        return True
    # Connection closure alone is never proof of rejection. Require the
    # expected verifier to report an actual certificate validation failure.
    if success is True or any(v[0]=='ok' for v in outcomes.values()):
        raise AssertionError(f'Unexpected TLS/application failure: {outcomes}')
    verified = [v[1] for k,v in outcomes.items() if v[0]=='verify_error' and (reject_side is None or k==reject_side)]
    if not verified or (verify_codes and not any(v in verify_codes for v in verified)):
        raise AssertionError(f'Expected certificate rejection not observed: {outcomes}')
    return False


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='x509-ws05-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.checkout = self.base/'checkout'
        shutil.copytree(ROOT/'src', self.checkout/'src', ignore=shutil.ignore_patterns('__pycache__'))
        for name in ('run_server.py','run_x509lab_v2.py'):
            shutil.copy2(ROOT/name, self.checkout/name)
        self.artifacts = self.checkout/'artifacts'; self.artifacts.mkdir()
        self.normal = Store(self.artifacts/'v2-repository'); self.n = Service(self.normal,PW)
        self.n.create_lab(LabCreate(lab_id='lab'))
        self.n.create_root('lab', RootCreate(backdate_seconds=3600))
        self.a = self.n.create_issuer('lab', IssuerCreate(issuer_id='ca-a',backdate_seconds=3600))
        self.b = self.n.create_issuer('lab', IssuerCreate(issuer_id='ca-b',backdate_seconds=3600))
        self.dut = self.n.issue('lab', Issue(subject_id='dut',issuer_id='ca-a',kind='dut',backdate_seconds=600))
        self.peer = self.n.issue('lab', Issue(subject_id='peer',issuer_id='ca-b',kind='peer',role='server',san=[{'type':'DNS','value':'peer.lab.test'}],backdate_seconds=600))
        self.renewed = self.n.renew(self.peer['certificate_set_id'], Renew())
        transport = self.n.issue('lab', Issue(subject_id='api-transport',issuer_id='ca-b',role='server',san=[{'type':'IP','value':'127.0.0.1'}],backdate_seconds=600))
        with zipfile.ZipFile(io.BytesIO(self.n.export(transport['certificate_set_id'],Export(include_private_key=True,key_encryption='unencrypted')))) as z:
            for name in ('root.cert.pem','certificate-chain.pem','leaf.key.pem'):
                (self.base/name).write_bytes(z.read(name))
        self.tokens = {name:secrets.token_hex(32) for name in ('admin','operator','exporter','normal','other','key-only')}
        entries = [{'token':self.tokens[name],'actor':name,'labs':['other' if name=='other' else 'lab'],
                    'private_export':name in ('exporter','other','key-only'),'fault_access':name in ('operator','exporter','other')}
                   for name in ('operator','exporter','normal','other','key-only')]
        self.env = {k:v for k,v in os.environ.items() if not k.startswith('X509LAB_')}
        self.env.update(X509LAB_ENABLE_FAULTS='1',X509LAB_API_TOKEN=self.tokens['admin'],
                        X509LAB_LAB_TOKENS_JSON=json.dumps(entries),X509LAB_ROOT_CA_PASSPHRASE=PW.root.decode(),
                        X509LAB_INTERMEDIATE_CA_PASSPHRASE=PW.intermediate.decode(),X509LAB_SUBJECT_PASSPHRASE=PW.leaf.decode(),
                        PYTHONPATH=str(self.checkout/'src'),PYTHONUNBUFFERED='1')
        self.t = pki.iso(pki.now()); self.fault = self.artifacts/'fault-repository'

    def normal_snapshot(self):
        return snapshot(self.normal.base,'lab.sqlite3',('labs','objects','idempotency','audit'))

    def fault_snapshot(self):
        return snapshot(self.fault,'fault.sqlite3',('scenarios','runs','idempotency','audit'))

    @contextmanager
    def server(self, tls=True, enabled=True):
        with socket.socket() as s:
            s.bind(('127.0.0.1',0)); port = s.getsockname()[1]
        args = [sys.executable,str(self.checkout/'run_server.py'),'--port',str(port)]
        ctx = False
        if tls:
            args += ['--tls-cert',str(self.base/'certificate-chain.pem'),'--tls-key',str(self.base/'leaf.key.pem')]
            ctx = ssl.create_default_context(cafile=str(self.base/'root.cert.pem'))
        url = f'{"https" if tls else "http"}://127.0.0.1:{port}'
        # A fresh temporary logfile avoids deadlocks on subprocess pipes.
        logfile = self.base/f'server-{port}.log'
        with logfile.open('wb') as log:
            proc = subprocess.Popen(args,cwd=self.checkout,env={**self.env,'X509LAB_ENABLE_FAULTS':'1' if enabled else '0'},stdout=log,stderr=log)
            try:
                with httpx.Client(base_url=url,verify=ctx,timeout=10,trust_env=False) as c:
                    deadline = time.monotonic()+25
                    while time.monotonic()<deadline:
                        if proc.poll() is not None: self.fail('Integration server exited during startup')
                        try:
                            if c.get(PREFIX+'/health',timeout=1).status_code==200: break
                        except httpx.HTTPError: pass
                        time.sleep(.1)
                    else: self.fail('Integration server startup deadline exceeded')
                    yield c,url,ctx
            finally:
                proc.terminate()
                try: proc.wait(timeout=8)
                except subprocess.TimeoutExpired: proc.kill();proc.wait(timeout=8)
        self.assert_no_secrets(logfile.read_bytes())

    def assert_no_secrets(self,data):
        for value in [*self.tokens.values(),PW.root.decode(),PW.intermediate.decode(),PW.leaf.decode()]:
            self.assertTrue(value.encode() not in data,'Secret appeared in response or server log')
        self.assertTrue(b'-----BEGIN '+b'PRIVATE KEY-----' not in data,'Private key appeared in non-ZIP response or log')
        self.assertTrue(b'-----BEGIN '+b'ENCRYPTED PRIVATE KEY-----' not in data,'Encrypted key appeared in non-ZIP response or log')

    def request(self,c,method,path,status=200,actor='operator',body=None,idem=None,params=None):
        headers = {} if actor is None else {'Authorization':'Bearer '+self.tokens[actor]}
        if idem: headers['Idempotency-Key']=idem
        kw={} if body is None else {'json':body}
        r=c.request(method,PREFIX+path,headers=headers,params=params,**kw)
        self.assertEqual(r.status_code,status,f'{method} {path}: unexpected status {r.status_code}')
        self.assertEqual(r.headers.get('Cache-Control'),'no-store')
        self.assertEqual(r.headers.get('X-Content-Type-Options'),'nosniff')
        if r.headers.get('content-type','').startswith('application/json'):self.assert_no_secrets(r.content)
        return r

    def recipe(self,f,side='peer',fmt='pem',**extra):
        body={'name':'integration-'+f,'dut_set_id':self.dut['certificate_set_id'],'peer_set_id':self.peer['certificate_set_id'],
              'target':side,'fault_type':f,'artifact_format':fmt,'reference_time':{'mode':'fixed','at':self.t}}
        if f=='wrong_intermediate':body['parameters']={'replacement_issuer_object_id':(self.a if side=='peer' else self.b)['id']}
        if f=='mixed_generation':body['parameters']={'replacement_set_id':self.renewed['certificate_set_id'],'component':'key'}
        if f=='wrong_eku':body['parameters']={'verify_purpose':'server' if side=='peer' else 'client'}
        if f=='san_mismatch':body['reference_identity']={'type':'DNS','value':'peer.lab.test'} if side=='peer' else {'type':'URI','value':'urn:x509lab:test:subject:dut'}
        return {**body,**extra}

    def create(self,c,body,idem=None):
        return self.request(c,'POST','/labs/lab/fault-scenarios',201,body=body,idem=idem).json()

    def run_fixture(self,c,sc,idem=None):
        return self.request(c,'POST','/fault-scenarios/'+sc['scenario_id']+'/runs',201,body={},idem=idem).json()

    def fixture(self,c,f,side='peer',fmt='pem',**extra):
        sc=self.create(c,self.recipe(f,side,fmt,**extra)); m=self.run_fixture(c,sc)
        self.assertEqual(m['status'],'FIXTURE_READY');self.assertFalse(m['inspection']['dut_test_performed'])
        self.assertEqual(self.request(c,'POST','/fault-runs/'+m['fault_run_id']+'/inspect',body={}).json(),m['inspection'])
        return sc,m

    def unzip(self,r):
        self.assertEqual(r.headers.get('content-type'),'application/zip')
        with zipfile.ZipFile(io.BytesIO(r.content)) as z:
            self.assertIsNone(z.testzip());self.assertEqual(len(set(z.namelist())),len(z.namelist()))
            self.assertTrue(all('/' not in n and '\\' not in n for n in z.namelist()))
            files={n:z.read(n) for n in z.namelist()}
        m=json.loads(files.pop('manifest.json'));self.assertEqual(m['artifact_sha256'],{n:sha(b) for n,b in files.items()})
        self.assertFalse(any('evidence' in n or 'fault-key' in n or 'root.key' in n or 'intermediate.key' in n for n in files))
        self.assert_no_secrets(json.dumps(m).encode());return m,files

    def export_pair(self,c,m,private=False):
        pairs={};rid=m['fault_run_id']
        for side in ('dut','peer'):
            if private:r=self.request(c,'POST','/fault-runs/'+rid+'/export',actor='exporter',body={'side':side,'include_private_key':True})
            else:r=self.request(c,'GET','/fault-runs/'+rid+'/bundle',params={'side':side})
            meta,files=self.unzip(r);self.assertEqual(meta['side'],side)
            self.assertEqual(meta['contains_private_key'],private)
            for name,data in files.items():
                if name.startswith('leaf.key.'):self.assertTrue(private)
                else:self.assertEqual(sha(data),m['artifact_sha256'][side+'.'+name])
            pairs[side]=(meta,files)
        return pairs

    def oracle(self,pair,side,when,expected=True,hostname=True,error=None):
        """Only actual exported members, and the *opposite* verifier trust."""
        if not shutil.which('openssl'): self.fail('OpenSSL 3 CLI required for integration oracle')
        meta,files=pair[side];fmt=meta['artifact_format'];other='dut' if side=='peer' else 'peer'
        verifier=pair[other][1]
        with tempfile.TemporaryDirectory(dir=self.base) as tmp:
            d=Path(tmp); root=cert(verifier['trust-anchor.'+fmt],fmt)
            (d/'trust.pem').write_bytes(root.public_bytes(ser.Encoding.PEM))
            leaf=cert(files['leaf.cert.'+fmt],fmt);(d/'leaf.pem').write_bytes(leaf.public_bytes(ser.Encoding.PEM))
            chain=meta['presented_chain'][side]
            self.assertEqual(chain[0],'leaf.cert.'+fmt)
            args=['openssl','verify','-x509_strict','-attime',str(int(datetime.fromisoformat(when.replace('Z','+00:00')).timestamp())),
                  '-CAfile',str(d/'trust.pem'),'-no-CApath','-no-CAstore','-purpose','sslserver' if side=='peer' else 'sslclient']
            if len(chain)>1:
                (d/'chain.pem').write_bytes(b''.join(cert(files[n],fmt).public_bytes(ser.Encoding.PEM) for n in chain[1:]));args+=['-untrusted',str(d/'chain.pem')]
            if hostname and side=='peer':args+=['-verify_hostname','peer.lab.test']
            r=subprocess.run(args+[str(d/'leaf.pem')],capture_output=True,text=True,timeout=15)
            self.assertEqual(r.returncode==0,expected,r.stdout+r.stderr)
            if error:
                choices=(error,) if isinstance(error,str) else error
                self.assertTrue(any(x in (r.stdout+r.stderr).lower() for x in choices),r.stdout+r.stderr)

    def tls_contexts(self,pair):
        contexts={}
        with tempfile.TemporaryDirectory(dir=self.base) as temp:
            d=Path(temp)
            for side,(meta,files) in pair.items():
                self.assertEqual(meta['artifact_format'],'pem')
                ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT if side=='dut' else ssl.PROTOCOL_TLS_SERVER)
                ctx.minimum_version=ssl.TLSVersion.TLSv1_3;ctx.verify_mode=ssl.CERT_REQUIRED
                trust=d/(side+'-trust.pem');trust.write_bytes(files['trust-anchor.pem'])
                chain=d/(side+'-chain.pem');chain.write_bytes(files['certificate-chain.pem'])
                key=d/(side+'-key.pem');key.write_bytes(files['leaf.key.pem'])
                ctx.load_verify_locations(cafile=str(trust));ctx.load_cert_chain(str(chain),str(key),password=PW.leaf)
                contexts[side]=ctx
        return contexts

    def exchange(self,pair,success=None,reject_side=None,verify_codes=()):
        contexts=self.tls_contexts(pair)
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0));listener.listen();listener.settimeout(5)
            def server():
                raw,_=listener.accept()  # accept/connect failures are not certificate rejection
                with raw:
                    raw.settimeout(5)
                    def operation():
                        with contexts['peer'].wrap_socket(raw,server_side=True) as s:
                            if receive_exact(s,4)!=b'ping': return False
                            s.sendall(b'pong');return True
                    return tls_endpoint(operation)
            with ThreadPoolExecutor(max_workers=1) as pool:
                task=pool.submit(server)
                with socket.create_connection(listener.getsockname(),timeout=5) as raw:
                    def operation():
                        with contexts['dut'].wrap_socket(raw,server_hostname='peer.lab.test') as s:
                            s.sendall(b'ping');return receive_exact(s,4)==b'pong'
                    client=tls_endpoint(operation)
                server_result=task.result(timeout=10)
                accepted=assess_exchange(client,server_result,success,reject_side,verify_codes)
                print(f'WS05 TLS: dut={client} peer={server_result} accepted={accepted}',file=sys.stderr,flush=True)
                return accepted

    def test_01_https_all_24_export_oracles_and_normal_invariance(self):
        if not shutil.which('openssl'):self.skipTest('OpenSSL CLI unavailable')
        before=self.normal_snapshot()
        with self.server() as (c,url,ctx):
            actual=self.request(c,'GET','/fault-catalog').json();self.assertEqual({e['fault_type'] for e in actual['entries']},set(FAULT_TYPES))
            for f in FAULT_TYPES:
                with self.subTest(fault=f):
                    fmt='der' if f=='corrupt_leaf_der' else 'pem';sc,m=self.fixture(c,f,fmt=fmt)
                    pair=self.export_pair(c,m,private=f in ('wrong_leaf_key','mixed_generation','corrupt_leaf_key'))
                    self.oracle(pair,'dut',m['reference_at']) # unaffected presented chain; correct verifier trust
                    meta,files=pair['peer'];leafname='leaf.cert.'+fmt
                    if f in ('corrupt_leaf_pem','corrupt_leaf_der'):
                        with self.assertRaises(ValueError):cert(files[leafname],fmt)
                        self.assertNotIn('certificate-chain.pem',files)
                    elif f=='missing_leaf':self.assertNotIn(leafname,files);self.assertEqual(meta['presented_chain']['peer'],[]);self.assertNotIn('certificate-chain.pem',files)
                    elif f in ('wrong_leaf_key','mixed_generation','corrupt_leaf_key'):
                        self.oracle(pair,'peer',m['reference_at']);loader=ser.load_pem_private_key if fmt=='pem' else ser.load_der_private_key
                        if f=='corrupt_leaf_key':
                            with self.assertRaises((ValueError,TypeError)):loader(files['leaf.key.'+fmt],None)
                        else:self.assertNotEqual(spki(loader(files['leaf.key.'+fmt],PW.leaf)),spki(cert(files[leafname],fmt)))
                    elif f=='wrong_ku':
                        ku=cert(files[leafname],fmt).extensions.get_extension_for_class(x509.KeyUsage).value
                        self.assertFalse(ku.digital_signature);self.assertTrue(ku.key_agreement)
                    elif f=='invalid_san':
                        leaf=cert(files[leafname],fmt);names=leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                        self.assertIn('urn:x509lab:fault:%ZZ',names.get_values_for_type(x509.UniformResourceIdentifier))
                        leaf.verify_directly_issued_by(cert(files['intermediate.cert.'+fmt],fmt))
                    elif f.endswith('_overlay'):
                        self.oracle(pair,'peer',m['reference_at']);overlay=json.loads(files['overlay.json']);self.assertNotIn('overlay.json',pair['dut'][1]);target='leaf.cert.'+fmt if f=='leaf_revoked_overlay' else 'intermediate.cert.'+fmt
                        self.assertEqual(overlay['fingerprints_sha256'],[sha(cert(files[target],fmt).public_bytes(ser.Encoding.DER))])
                    else:
                        errors={'expired_leaf':'certificate has expired','expired_intermediate':'certificate has expired','expired_root':'certificate has expired','future_leaf':'certificate is not yet valid','future_intermediate':'certificate is not yet valid','invalid_signature':'certificate signature failure','wrong_eku':'unsuitable certificate purpose','san_mismatch':'hostname mismatch','issuer_not_ca':'invalid ca','pathlen_exceeded':'path length constraint exceeded','unknown_critical_extension':'unhandled critical extension'}
                        self.oracle(pair,'peer',m['reference_at'],False,error=errors.get(f))
                        if f=='missing_intermediate':self.assertNotIn('intermediate.cert.pem',files)
                        if f=='expired_root':
                            from datetime import timedelta
                            when=pki.iso(datetime.fromisoformat(m['reference_at'].replace('Z','+00:00'))-timedelta(seconds=90))
                            self.oracle(pair,'peer',when)
            self.request(c,'GET','/fault-ready',actor='admin');self.request(c,'GET','/ready',actor=None)
            for obj in (self.dut,self.peer):self.assertEqual(self.request(c,'POST','/certificate-sets/'+obj['certificate_set_id']+'/verify',actor='normal',body={}).json()['status'],'VALID_LAB')
        self.assertEqual(self.normal_snapshot(),before)

    def test_02_https_transport_auth_and_exported_mtls(self):
        before=self.normal_snapshot()
        with self.server() as (c,url,ctx):
            spec=c.get('/openapi.json');self.assertEqual(spec.status_code,200);self.assertEqual(spec.headers.get('Cache-Control'),'no-store')
            self.assertEqual(sum(len([method for method in ops if method in ('get','post')]) for path,ops in spec.json()['paths'].items() if 'fault-' in path),12)
            self.assertEqual(c.get('/docs').status_code,200)
            self.request(c,'GET','/fault-catalog',401,actor=None)
            self.request(c,'GET','/fault-catalog',403,actor='normal')
            self.request(c,'GET','/fault-catalog',403,actor='key-only')
            with httpx.Client(base_url=url,verify=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT),timeout=3,trust_env=False) as untrusted:
                with self.assertRaises(httpx.ConnectError):untrusted.get(PREFIX+'/health')
            for fault,side,success in [('leaf_revoked_overlay','peer',True),('expired_leaf','peer',False),('missing_intermediate','dut',False),('san_mismatch','peer',False)]:
                with self.subTest(fault=fault,side=side):
                    _,m=self.fixture(c,fault,side)
                    pair=self.export_pair(c,m,private=True)
                    if success:
                        self.exchange(pair,True)
                    else:
                        verifier='peer' if side=='dut' else 'dut'
                        codes={'expired_leaf':(10,), 'missing_intermediate':(20,21), 'san_mismatch':(62,)}[fault]
                        expected_error={'expired_leaf':'certificate has expired','missing_intermediate':('unable to get local issuer certificate','unable to verify the first certificate'),'san_mismatch':'hostname mismatch'}[fault]
                        self.oracle(pair,side,m['reference_at'],False,error=expected_error)
                        self.exchange(pair,False,verifier,codes)
            # FT09 is conditional on digitalSignature policy enforcement. The
            # lab deliberately emits keyAgreement-only EC KU. Native TLS may
            # accept it; the application-specific strict KU predicate must not.
            _,ku_run=self.fixture(c,'wrong_ku');ku_pair=self.export_pair(c,ku_run,private=True)
            ku_cert=cert(ku_pair['peer'][1]['leaf.cert.pem'],'pem')
            ku=ku_cert.extensions.get_extension_for_class(x509.KeyUsage).value
            self.assertFalse(ku.digital_signature);self.assertTrue(ku.key_agreement)
            self.assertTrue(cert(ku_pair['dut'][1]['leaf.cert.pem'],'pem').extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature)
            native=self.exchange(ku_pair)
            print('WS05 OBSERVATION: wrong_ku native TLS='+('accepted' if native else 'rejected')+'; explicit digitalSignature policy=reject; DUT not tested',file=sys.stderr,flush=True)
            _,m=self.fixture(c,'wrong_leaf_key');pair=self.export_pair(c,m,private=True)
            with self.assertRaises(ssl.SSLError):self.tls_contexts(pair)
            path='/fault-runs/'+m['fault_run_id'];self.request(c,'GET',path,404,actor='other');self.request(c,'POST',path+'/export',403,body={'side':'peer','include_private_key':True});self.request(c,'GET','/certificate-sets/'+m['fault_run_id'],400,actor='normal')
        self.assertEqual(self.normal_snapshot(),before)

    def test_03_concurrent_real_https_replay_and_restart_http(self):
        before=self.normal_snapshot()
        with self.server() as (c,url,ctx):
            sc=self.create(c,self.recipe('missing_intermediate'),'scenario-once');path='/fault-scenarios/'+sc['scenario_id']+'/runs'
            def worker(_):
                with httpx.Client(base_url=url,verify=ctx,timeout=20,trust_env=False) as client:
                    r=client.post(PREFIX+path,json={},headers={'Authorization':'Bearer '+self.tokens['operator'],'Idempotency-Key':'six-parallel'})
                    self.assertIn(r.status_code,(201,429));self.assert_no_secrets(r.content)
                    self.assertEqual(r.headers.get('Cache-Control'),'no-store')
                    if r.status_code==429:self.assertEqual(r.json()['reason_code'],'FAULT_BUSY')
                    return r.status_code,r.json()
            with ThreadPoolExecutor(max_workers=6) as pool:first=list(pool.map(worker,range(6)))
            # A bounded two-slot generator is allowed to return 429; after
            # the wave has finished, retry only busy requests with SAME key.
            self.assertTrue(any(status==201 for status,_ in first))
            rows=[body if status==201 else self.request(c,'POST',path,201,body={},idem='six-parallel').json() for status,body in first]
            self.assertTrue(all(r==rows[0] for r in rows));m=rows[0]
            print(f'WS05 OBSERVATION: concurrent requests=6, initial busy={sum(status==429 for status,_ in first)}, converged runs=1',file=sys.stderr,flush=True)
            self.assertEqual(len(self.request(c,'GET',path).json()['items']),1)
            self.assertEqual(len([a for a in self.request(c,'GET','/labs/lab/fault-audit',actor='admin').json()['items'] if a['target_id']==m['fault_run_id']]),1)
            self.request(c,'POST','/labs/lab/fault-scenarios',409,body=self.recipe('wrong_root'),idem='scenario-once')
        snap=self.fault_snapshot()
        with self.server(tls=False) as (c,_,_):
            self.assertEqual(self.request(c,'POST',path,201,body={},idem='six-parallel').json(),m)
            self.assertEqual(self.request(c,'GET','/fault-runs/'+m['fault_run_id']).json(),m)
            r=subprocess.run([sys.executable,str(self.checkout/'run_x509lab_v2.py'),'fault-run-info','--id',m['fault_run_id']],cwd=self.checkout,env=self.env,capture_output=True,timeout=15)
            self.assertEqual(r.returncode,0);self.assert_no_secrets(r.stdout);expected=dict(m);expected.pop('bundle_urls');self.assertEqual(json.loads(r.stdout)['result'],expected)
            self.export_pair(c,m)
        self.assertEqual(self.fault_snapshot(),snap);self.assertEqual(self.normal_snapshot(),before)

    def test_04_real_engine_process_crash_and_restart_isolation(self):
        before=self.normal_snapshot()
        with self.server(tls=False) as (c,_,_):
            _,old=self.fixture(c,'missing_intermediate');sc=self.create(c,self.recipe('expired_intermediate'))
        snap=self.fault_snapshot()
        code='''import os,sys\nfrom pathlib import Path\nfrom x509_provisioning_lab.v2.store import Store\nfrom x509_provisioning_lab.v2.service import Secrets\nfrom x509_provisioning_lab.fault.store import FaultTx\nfrom x509_provisioning_lab.fault.service import FaultService\nfrom x509_provisioning_lab.fault.scope import FaultScope\nbase=Path(sys.argv[1]);normal=Store(base/'v2-repository');s=FaultService.open(normal,base,enabled=True,secrets=Secrets.from_env())\noriginal=FaultTx.finish\ndef crash(self,*a,**kw):\n    original(self,*a,**kw)\n    os._exit(73)\nFaultTx.finish=crash\ns.run_scenario(FaultScope('admin',admin=True,private_export=True),'lab',sys.argv[2],idem='crash')\n'''
        p=subprocess.run([sys.executable,'-c',code,str(self.artifacts),sc['scenario_id']],env=self.env,cwd=self.checkout,capture_output=True,timeout=25)
        self.assertEqual(p.returncode,73,p.stderr.decode(errors='replace'));self.assert_no_secrets(p.stdout+p.stderr)
        after=self.fault_snapshot();self.assertEqual(after[:2],snap[:2]);self.assertTrue(set(snap[2])<set(after[2]));self.assertTrue(all(after[2][k]==v for k,v in snap[2].items()))
        with self.server() as (c,_,_):
            self.request(c,'GET','/ready',actor=None)
            self.request(c,'GET','/fault-ready',503,actor='admin')
            self.request(c,'POST','/fault-scenarios/'+sc['scenario_id']+'/runs',503,body={},idem='crash')
            self.assertEqual(self.request(c,'POST','/certificate-sets/'+self.peer['certificate_set_id']+'/verify',actor='normal',body={}).json()['status'],'VALID_LAB')
        self.assertEqual(self.fault_snapshot(),after);self.assertEqual(self.normal_snapshot(),before)

    def test_05_https_corruption_and_source_loss_are_not_faults(self):
        before=self.normal_snapshot()
        with self.server() as (c,_,_):
            sc,m=self.fixture(c,'corrupt_leaf_der',fmt='der');rid=m['fault_run_id'];path='/fault-runs/'+rid
            self.export_pair(c,m);file=self.fault/'objects'/rid/'peer.leaf.cert.der';original=file.read_bytes()
            file.write_bytes(original+b'changed-after-commit')
            self.request(c,'POST',path+'/inspect',409,body={});self.request(c,'GET',path+'/bundle',409,params={'side':'peer'});self.request(c,'GET','/fault-ready',503,actor='admin')
            self.request(c,'GET','/ready',actor=None);file.write_bytes(original);self.request(c,'GET','/fault-ready',actor='admin')
            sc=self.create(c,self.recipe('missing_intermediate'));m=self.run_fixture(c,sc,'source-loss');path='/fault-runs/'+m['fault_run_id'];k=self.normal.objects/self.peer['certificate_set_id']/'leaf.key.pem';raw=k.read_bytes();k.unlink()
            try:
                self.export_pair(c,m);self.assertEqual(self.run_fixture(c,sc,'source-loss'),m)
                self.request(c,'POST',path+'/export',409,actor='exporter',body={'side':'peer','include_private_key':True})
                self.request(c,'POST',path+'/inspect',409,body={})
                self.request(c,'GET','/ready',503,actor=None);self.request(c,'GET','/fault-ready',actor='admin')
            finally:k.write_bytes(raw)
            self.request(c,'GET','/ready',actor=None);self.request(c,'POST',path+'/inspect',body={})
        self.assertEqual(self.normal_snapshot(),before)

    def test_06_disabled_restart_and_lan_guards(self):
        before=self.normal_snapshot()
        with self.server(tls=False,enabled=False) as (c,_,_):
            self.request(c,'GET','/fault-catalog',401,actor=None)
            self.request(c,'GET','/fault-catalog',403,actor='admin');self.request(c,'GET','/ready',actor=None)
            self.assertFalse(self.fault.exists())
        for args in (['--host','0.0.0.0'],['--host','0.0.0.0','--allow-lan'],['--host','0.0.0.0','--tls-cert',str(self.base/'certificate-chain.pem'),'--tls-key',str(self.base/'leaf.key.pem')]):
            r=subprocess.run([sys.executable,str(self.checkout/'run_server.py'),*args],env=self.env,cwd=self.checkout,capture_output=True,timeout=15)
            self.assertEqual(r.returncode,2);self.assertEqual(json.loads(r.stdout)['reason_code'],'LAN_TLS_REQUIRED');self.assert_no_secrets(r.stdout+r.stderr)
        self.assertEqual(self.normal_snapshot(),before);self.assertFalse(self.fault.exists())


    def test_07_https_external_csr_and_der_key_authorization(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        # Device-side key generation; the server receives only signed CSR.
        key=ec.generate_private_key(ec.SECP256R1())
        csr=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'external')])).add_extension(x509.SubjectAlternativeName([x509.DNSName('peer.lab.test')]),critical=False).sign(key,hashes.SHA256())
        with self.server() as (c,_,_):
            self.peer=self.request(c,'POST','/labs/lab/certificate-sets',201,actor='normal',body={'subject_id':'external','issuer_id':'ca-b','role':'server','kind':'peer','key_source':'csr','csr_pem':csr.public_bytes(ser.Encoding.PEM).decode(),'backdate_seconds':600}).json()
            self.t=pki.iso(pki.now());before=self.normal_snapshot()
            _,m=self.fixture(c,'missing_intermediate',fmt='der');pairs=self.export_pair(c,m);files=pairs['peer'][1]
            self.assertEqual(spki(cert(files['leaf.cert.der'],'der')),spki(key));self.assertFalse(any('key' in n for n in files));self.oracle(pairs,'peer',m['reference_at'],False)
            path='/fault-runs/'+m['fault_run_id']+'/export';r=self.request(c,'POST',path,409,actor='exporter',body={'side':'peer','include_private_key':True});self.assertEqual(r.json()['reason_code'],'KEY_NOT_AVAILABLE')
            r=self.request(c,'POST',path,actor='exporter',body={'side':'dut','include_private_key':True,'key_encryption':'unencrypted'});meta,dut=self.unzip(r);self.assertEqual(spki(ser.load_der_private_key(dut['leaf.key.der'],None)),spki(cert(dut['leaf.cert.der'],'der')))
            audit=self.request(c,'GET','/labs/lab/fault-audit',actor='admin').json()['items'];self.assertEqual(len([r for r in audit if r['action'].startswith('export-private-')]),1)
            self.request(c,'GET','/fault-runs/'+self.peer['certificate_set_id'],404)
        self.assertEqual(self.normal_snapshot(),before)

    def test_08_https_advanced_der_and_reverse_direction(self):
        replacement=self.n.renew(self.dut['certificate_set_id'],Renew(issuer_id='ca-b',backdate_seconds=600));self.t=pki.iso(pki.now())
        before=self.normal_snapshot()
        cases=[('expired_root','dut',{}),('expired_intermediate','dut',{}),('future_intermediate','dut',{}),('wrong_eku','dut',{}),('pathlen_exceeded','peer',{}),('mixed_generation','dut',{'parameters':{'replacement_set_id':replacement['certificate_set_id'],'component':'intermediate'}}),('invalid_san','peer',{'parameters':{'variant':'empty_extension'}})]
        with self.server() as (c,_,_):
            for f,side,extra in cases:
                with self.subTest(fault=f,side=side):
                    _,m=self.fixture(c,f,side,fmt='der',**extra);pairs=self.export_pair(c,m)
                    self.oracle(pairs,'dut' if side=='peer' else 'peer',m['reference_at'])
                    if f=='invalid_san':
                        leaf=cert(pairs[side][1]['leaf.cert.der'],'der');self.assertEqual(len(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value),0)
                        leaf.verify_directly_issued_by(cert(pairs[side][1]['intermediate.cert.der'],'der'))
                    else:self.oracle(pairs,side,m['reference_at'],False)
            self.request(c,'GET','/fault-ready',actor='admin')
        self.assertEqual(self.normal_snapshot(),before)

    def test_09_two_processes_same_repository_same_idempotency_key(self):
        before=self.normal_snapshot()
        with self.server() as (c1,url1,ctx1):
            sc=self.create(c1,self.recipe('expired_intermediate'));path='/fault-scenarios/'+sc['scenario_id']+'/runs'
            with self.server() as (c2,url2,ctx2):
                from threading import Barrier
                barrier=Barrier(2)
                def worker(spec):
                    url,ctx=spec
                    with httpx.Client(base_url=url,verify=ctx,timeout=20,trust_env=False) as client:
                        barrier.wait(timeout=5)
                        return self.request(client,'POST',path,201,body={},idem='cross-process').json()
                with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(worker,[(url1,ctx1),(url2,ctx2)]))
                self.assertEqual(results[0],results[1]);self.assertEqual(len(self.request(c2,'GET',path).json()['items']),1)
                self.assertEqual(len([a for a in self.request(c1,'GET','/labs/lab/fault-audit',actor='admin').json()['items'] if a['target_id']==results[0]['fault_run_id']]),1)
                self.request(c1,'GET','/fault-ready',actor='admin');self.request(c2,'GET','/fault-ready',actor='admin')
        self.assertEqual(self.normal_snapshot(),before)


if __name__=='__main__':unittest.main(verbosity=2)
