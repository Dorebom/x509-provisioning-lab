"""WS-01 real isolated repositories, typed inputs, receipts and process boundaries."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from fastapi.testclient import TestClient
from pydantic import ValidationError
from x509_provisioning_lab.communication import store as cm
from x509_provisioning_lab.communication.gateway import CommunicationGateway
from x509_provisioning_lab.communication.models import Plan, Start, Abandon
from x509_provisioning_lab.communication.scope import CommunicationScope, communication_enabled
from x509_provisioning_lab.v2.api import Access, create_app
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.models import LabCreate, RootCreate, IssuerCreate, Issue, Renew, Revoke
from x509_provisioning_lab.v2.service import Service, Secrets
from x509_provisioning_lab.v2.store import Store
from x509_provisioning_lab.lifecycle.store import LifecycleStore
from x509_provisioning_lab.fault.store import FaultStore
from x509_provisioning_lab.cli import resolve_lab_root
from x509_provisioning_lab.core import LabCAError
from link_test_support import redirected_file

ROOT=Path(__file__).resolve().parents[1]
PATH='/api/v1/communication/labs/lab'
ADMIN='A'*40; CM='C'*40; NORMAL='N'*40; OTHER='O'*40; PRIVATE='P'*40
SECRETS=Secrets(b'fixture-root-1234',b'fixture-ca-12345',b'fixture-leaf-1234')

def hdr(t):return {'Authorization':'Bearer '+t}
def access():
    return Access(ADMIN,[dict(token=t,actor=a,labs=[lab],private_export=p,communication_access=c,lifecycle_access=True,fault_access=True) for t,a,lab,p,c in [(CM,'cm','lab',True,True),(NORMAL,'normal','lab',True,False),(OTHER,'other','other',True,True),(PRIVATE,'read-only','lab',False,True)]])
def hashes(base):return {p.relative_to(base).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in base.rglob('*') if p.is_file()}

class Foundation(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.scratch=Path(t.name);self.art=self.scratch/'artifacts';self.art.mkdir()
        self.n=Service(Store(self.art/'v2-repository'),SECRETS);self.n.create_lab(LabCreate(lab_id='lab'));self.n.create_lab(LabCreate(lab_id='other'))
        self.scope=CommunicationScope('cm',labs=frozenset({'lab'}),communication_access=True,private_export=True)
        self.admin=CommunicationScope('admin',admin=True,private_export=True)
        self.base=self.art/cm.REPOSITORY_NAME;self.db=self.base/cm.DB_NAME;self.lock=self.art/cm.LOCK_NAME
    def g(self,**kw):return CommunicationGateway(self.n,enabled=True,**kw)
    def fail(self,code,f,*a,**kw):
        with self.assertRaises(LabError) as e:f(*a,**kw)
        self.assertEqual(e.exception.code,code)
    def fixture(self,lab='lab'):
        root=self.n.create_root(lab,RootCreate(validity_seconds=86400));ca=self.n.create_issuer(lab,IssuerCreate(issuer_id='ca-a',validity_seconds=3600));cb=self.n.create_issuer(lab,IssuerCreate(issuer_id='ca-b',validity_seconds=3600))
        client=self.n.issue(lab,Issue(subject_id='dut',issuer_id='ca-a',kind='dut',role='client',san=[{'type':'URI','value':'urn:lab:dut'}],validity_seconds=1800))
        server=self.n.issue(lab,Issue(subject_id='peer',issuer_id='ca-b',kind='peer',role='server',san=[{'type':'DNS','value':'peer.lab.test'}],validity_seconds=1800))
        return Plan.model_validate(dict(mode='mtls',protocol='https',tls_version='1.3',client={'role':'dut','source':{'kind':'normal_set','id':client['certificate_set_id']}},server={'role':'peer','source':{'kind':'normal_set','id':server['certificate_set_id']}},client_root_id=root['id'],server_root_id=root['id'],server_identity={'type':'DNS','value':'peer.lab.test'},client_identity={'type':'URI','value':'urn:lab:dut'}))
    def setup_run(self,**kw):
        p=self.fixture();g=self.g(**kw);r=g.create_run(self.scope,'lab',p,'create');return g,p,r
    def start(self,g,r,key='begin',rev=0,previous=None):return g.begin_intent(self.scope,'lab',r['run_id'],Start(expected_revision=rev,previous_attempt=previous),key)
    def close(self,g,r,rev=1,key='close'):
        return g.abandon(self.admin,'lab',r['run_id'],Abandon(expected_revision=rev,quiesced=True,reason='OFFLINE_INSPECTION'),key)
    def test_off_has_no_storage_or_network(self):
        before=hashes(self.art)
        with TestClient(create_app(self.n,access())) as c:
            self.assertEqual(c.get(PATH+'/ready',headers=hdr(ADMIN)).json()['reason_code'],'CM_DISABLED')
            self.assertEqual(c.get('/api/v1/ready').json(),{'status':'OK','test_only':True})
        self.assertEqual(before,hashes(self.art));self.assertFalse(self.base.exists());self.assertFalse(self.lock.exists())
    def test_opt_in_strict_and_legacy_auth(self):
        for value in (None,'0'):self.assertFalse(communication_enabled(value))
        self.assertTrue(communication_enabled('1'))
        for value in (True,1,'true',' 1'):self.fail('INVALID_COMMUNICATION_CONFIG',communication_enabled,value)
        legacy=Access(ADMIN,[dict(token=NORMAL,actor='legacy',labs=['lab'],private_export=True)])
        self.assertFalse(legacy.authenticate(NORMAL).communication_access)
        self.fail('INVALID_AUTH_CONFIG',Access,ADMIN,[dict(token=NORMAL,actor='legacy',labs=['lab'],private_export=True,communication_access=1)])
    def test_readiness_scope_and_no_mutation_endpoint(self):
        with TestClient(create_app(self.n,access(),communication_mode=True)) as c:
            for token,expected in [(None,401),(NORMAL,403),(OTHER,403),(CM,200),(PRIVATE,200),(ADMIN,200)]:
                self.assertEqual(c.get(PATH+'/ready',headers=hdr(token) if token else {}).status_code,expected)
            cap=c.get(PATH+'/capabilities',headers=hdr(CM)).json();self.assertFalse(cap['native_tls_available']);self.assertFalse(cap['network_enabled'])
            self.assertEqual(c.post(PATH+'/runs',headers=hdr(CM),json={}).status_code,404)
            self.assertEqual(c.get(PATH+'/capabilities?foo=bar',headers=hdr(CM)).status_code,422)
        self.assertEqual(self.lock.read_bytes(),b'')
    def test_corrupt_db_not_recreated_and_other_apis_survive(self):
        self.g();self.db.unlink()
        with TestClient(create_app(self.n,access(),communication_mode=True)) as c:
            self.assertEqual(c.get(PATH+'/ready',headers=hdr(CM)).json()['reason_code'],'CM_NOT_READY')
            self.assertEqual(c.get('/api/v1/ready').status_code,200)
        self.assertFalse(self.db.exists())
    def test_schema_and_unknown_schema_refused(self):
        s=cm.CommunicationStore(self.art);self.assertEqual(s.check_integrity()['schema'],1)
        with closing(sqlite3.connect(self.db)) as c:c.execute('PRAGMA user_version=99');c.commit()
        before=self.db.read_bytes();self.fail('CM_NOT_READY',cm.CommunicationStore,self.art);self.assertEqual(before,self.db.read_bytes())
    def test_private_permission_before_source_io(self):
        p=self.fixture();g=self.g();scope=CommunicationScope('read-only',labs=frozenset({'lab'}),communication_access=True)
        with patch('x509_provisioning_lab.communication.gateway.resolve',side_effect=AssertionError('read before auth')):
            self.fail('FORBIDDEN',g.create_run,scope,'lab',p,'k')
    def test_fixed_generation_and_historical_replay(self):
        g,p,r=self.setup_run();old=p.client.source.id
        self.n.renew(old,Renew(validity_seconds=1200));self.assertEqual(g.create_run(self.scope,'lab',p,'create'),r)
        a=self.start(g,r);self.assertEqual(g.status(self.scope,'lab',r['run_id'])['source_refs']['client']['id'],old);self.assertFalse(a['worker_started'])
    def test_cross_lab_and_ca_leaf_type(self):
        p=self.fixture();other=self.fixture('other');g=self.g()
        for ref in (other.client.source.id,p.client_root_id):
            d=p.model_dump(mode='json');d['client']['source']['id']=ref
            if ref.startswith('ca-'):
                with self.assertRaises(ValidationError):Plan.model_validate(d)
            else:self.fail('NOT_FOUND',g.create_run,self.scope,'lab',Plan.model_validate(d),'k')
    def test_fault_lifecycle_adapters_fail_closed(self):
        p=self.fixture();d=p.model_dump(mode='json');d['server']['source']={'kind':'fault_run','id':'frun-'+'1'*32,'side':'peer'};f=Plan.model_validate(d)
        g=self.g(fault_mode=True,lifecycle_mode=True);self.fail('FORBIDDEN',g.create_run,self.scope,'lab',f,'k')
        self.fail('CM_UNSUPPORTED',g.create_run,self.admin,'lab',f,'k')
        d['server']['source']={'kind':'lifecycle_confirmed','logical':'peer','expected_revision':0};l=Plan.model_validate(d)
        self.fail('FORBIDDEN',g.create_run,self.scope,'lab',l,'k');self.fail('CM_UNSUPPORTED',g.create_run,self.admin,'lab',l,'k')
    def test_source_bytes_tamper_and_revocation_drift(self):
        g,p,r=self.setup_run();path=self.n.store.objects/p.server.source.id/'certificate-chain.pem';original=path.read_bytes();path.write_bytes(original+b'\n')
        self.fail('CM_SOURCE_DRIFT',self.start,g,r);path.write_bytes(original)
        self.n.revoke_set(p.server.source.id,Revoke());self.fail('CM_SOURCE_DRIFT',self.start,g,r)
        self.assertIsNone(g.status(self.scope,'lab',r['run_id'])['attempt'])
    def test_key_material_audit_and_no_secret_db(self):
        g,p,r=self.setup_run();a=self.start(g,r);before=hashes(self.n.store.base)
        material=g.acquire_material(self.scope,'lab',r['run_id'],a['attempt_id'],a['fence'])
        self.assertEqual(set(material['client']),{'leaf.key.pem','certificate-chain.pem','root.cert.pem'})
        self.assertTrue(material['server']['leaf.key.pem'].startswith(b'-----BEGIN ENCRYPTED PRIVATE KEY-----'))
        self.fail('CM_UNKNOWN',g.acquire_material,self.scope,'lab',r['run_id'],a['attempt_id'],a['fence'])
        self.assertEqual(before,hashes(self.n.store.base));self.assertNotIn(SECRETS.leaf,self.db.read_bytes());self.assertNotIn(material['client']['leaf.key.pem'],self.db.read_bytes())
        with g._store.transaction() as c:self.assertEqual(c.execute("SELECT count(*) FROM events WHERE kind='KEY_USE'").fetchone()[0],1)
        report=json.dumps(g.status(self.scope,'lab',r['run_id']));self.assertNotIn('private_pin',report);self.assertNotIn('leaf.key.pem',report)
    def test_external_csr_rejected(self):
        from x509_provisioning_lab.v2 import pki
        from cryptography.hazmat.primitives import serialization
        p=self.fixture();key=pki.new_key();sans=pki.sans_to_x509([{'type':'URI','value':'urn:lab:dut'}]);csr=pki.make_csr(key,pki.subject_name('external',None),sans)
        m=self.n.issue('lab',Issue(subject_id='external',issuer_id='ca-a',kind='dut',role='client',key_source='csr',csr_pem=csr.public_bytes(serialization.Encoding.PEM).decode(),validity_seconds=1200))
        d=p.model_dump(mode='json');d['client']['source']['id']=m['certificate_set_id'];self.fail('CM_KEY_UNAVAILABLE',self.g().create_run,self.scope,'lab',Plan.model_validate(d),'key')
    def test_idempotency_across_actions_and_restart(self):
        g,p,r=self.setup_run();self.assertEqual(self.g().create_run(self.scope,'lab',p,'create'),r)
        self.fail('CM_CONFLICT',self.start,g,r,'create');a=self.start(g,r)
        h=self.g();self.assertEqual(h.status(self.scope,'lab',r['run_id'])['state'],'UNKNOWN')
        self.fail('CM_UNKNOWN',self.start,h,r);self.fail('CM_CONFLICT',self.start,h,r,'new-key')
        self.fail('FORBIDDEN',h.abandon,self.scope,'lab',r['run_id'],Abandon(expected_revision=1,quiesced=True,reason='INTERRUPTED'),'close')
        result=self.close(h,r);self.assertEqual(self.close(self.g(),r),result);self.assertEqual(result['state'],'CLOSED')
        b=self.start(h,r,'retry',2,a['attempt_id']);self.assertEqual(b['fence'],2);self.fail('CM_CONFLICT',h.acquire_material,self.scope,'lab',r['run_id'],a['attempt_id'],1)
    def test_parallel_same_key_has_one_intent(self):
        g,p,r=self.setup_run()
        def call(_):
            try:return self.start(self.g(),r)
            except LabError as e:return e.code
        with ThreadPoolExecutor(2) as ex:results=list(ex.map(call,range(2)))
        self.assertEqual(sum(isinstance(x,dict) for x in results),1);self.assertIn('CM_UNKNOWN',results)
        with g._store.transaction() as c:self.assertEqual(c.execute('SELECT count(*) FROM attempts').fetchone()[0],1)
    def test_quota_active_and_event_recovery_reservation(self):
        g,p,r=self.setup_run(limits=cm.Limits(active_global=1,runs_per_lab=2,events_per_run=4));r2=g.create_run(self.scope,'lab',p,'create2');self.fail('CM_LIMIT',g.create_run,self.scope,'lab',p,'create3')
        self.start(g,r);self.fail('CM_LIMIT',self.start,g,r2,'other-begin');self.close(g,r);self.start(g,r2,'other-begin')
    def test_strict_models_and_no_arbitrary_endpoints(self):
        p=self.fixture();d=p.model_dump(mode='json');d['host']='example.invalid'
        with self.assertRaises(ValidationError):Plan.model_validate(d)
        with self.assertRaises(ValidationError):Abandon(expected_revision=1,quiesced=1,reason='INTERRUPTED')
    def test_reserved_names(self):
        for path in (self.base,self.lock):
            path.mkdir()
            self.fail('UNSAFE_PATH',Store,path/'test');self.fail('UNSAFE_PATH',LifecycleStore,path);self.fail('UNSAFE_PATH',FaultStore,path)
            path.rmdir()
    def test_communication_db_real_link(self):
        cm.CommunicationStore(self.art)
        with redirected_file(self.db,self.scratch,'test_communication_db_real_link'):
            self.fail('UNSAFE_PATH',cm.CommunicationStore,self.art)
    def test_communication_lock_real_link(self):
        cm.CommunicationStore(self.art)
        with redirected_file(self.lock,self.scratch,'test_communication_lock_real_link'):
            self.fail('UNSAFE_PATH',cm.CommunicationStore,self.art)
    def test_hardlink_and_unexpected_member(self):
        cm.CommunicationStore(self.art);other=self.scratch/'hard';os.link(self.db,other)
        self.fail('CM_NOT_READY',cm.CommunicationStore,self.art);other.unlink();(self.base/'unknown').touch();self.fail('CM_NOT_READY',cm.CommunicationStore,self.art)

    def test_sidecar_journal_disappearance(self):
        g,p,r=self.setup_run();journal=Path(str(self.db)+'-journal');original=cm._regular
        for commit in (False,True):
            with self.subTest(commit=commit),closing(sqlite3.connect(self.db,isolation_level=None)) as w:
                w.execute('PRAGMA journal_mode=DELETE');w.execute('BEGIN IMMEDIATE');w.execute('UPDATE runs SET revision=revision+1')
                self.assertTrue(journal.is_file());seen=[]
                def finish(path,*a,**kw):
                    if path==journal and not seen:
                        (w.commit if commit else w.rollback)();self.assertFalse(journal.exists());seen.append(True)
                    return original(path,*a,**kw)
                with patch.object(cm,'_regular',finish):g._store._layout()
                self.assertEqual(seen,[True])
            g._store.check_integrity()
    def test_communication_sidecar_links(self):
        s=cm.CommunicationStore(self.art)
        for suffix in ('journal','wal','shm'):
            p=Path(str(self.db)+'-'+suffix);p.touch()
            try:
                with redirected_file(p,self.scratch,'test_communication_sidecar_'+suffix) as mode:
                    self.fail('UNSAFE_PATH',s.check_integrity)
                    if mode=='file_symlink':
                        target=p.resolve(strict=True);other=target.with_name('missing-temporarily');target.rename(other)
                        try:self.fail('UNSAFE_PATH',s.check_integrity)
                        finally:other.rename(target)
            finally:p.unlink()
        s.check_integrity()
    def test_source_key_tamper_audited_before_read_and_denied(self):
        g,p,r=self.setup_run();a=self.start(g,r);path=self.n.store.objects/p.server.source.id/'leaf.key.pem';old=path.read_bytes();path.write_bytes(old+b'changed')
        self.fail('CM_SOURCE_DRIFT',g.acquire_material,self.scope,'lab',r['run_id'],a['attempt_id'],a['fence']);path.write_bytes(old)
        self.fail('CM_UNKNOWN',g.acquire_material,self.scope,'lab',r['run_id'],a['attempt_id'],a['fence'])
        with g._store.transaction() as c:self.assertEqual(c.execute("SELECT count(*) FROM events WHERE kind='KEY_USE'").fetchone()[0],1)
        self.assertEqual(self.close(g,r)['state'],'CLOSED')
    def test_cli_off_and_on(self):
        from x509_provisioning_lab.v2 import launcher
        from contextlib import redirect_stdout
        import io
        out=io.StringIO()
        with patch.dict(os.environ,{'X509LAB_ENABLE_COMMUNICATION':'0'}),patch.object(launcher,'repository',side_effect=AssertionError('repository opened while off')),redirect_stdout(out):
            self.assertEqual(launcher.main(['communication','ready','--lab','lab']),2)
        self.assertEqual(json.loads(out.getvalue())['reason_code'],'CM_DISABLED');self.assertFalse(self.base.exists())
        out=io.StringIO()
        with patch.dict(os.environ,{'X509LAB_ENABLE_COMMUNICATION':'1'}),patch.object(launcher,'repository',return_value=self.n.store),redirect_stdout(out):
            self.assertEqual(launcher.main(['communication','capabilities','--lab','lab']),0)
        self.assertFalse(json.loads(out.getvalue())['result']['native_tls_available'])
    def test_global_database_byte_quota(self):
        s=cm.CommunicationStore(self.art,cm.Limits(max_db_bytes=1024*1024))
        with self.assertRaises(LabError) as e:
            with s.transaction(True) as c:c.execute("INSERT INTO recipes VALUES('fixture','lab',zeroblob(2097152),'hash')")
        self.assertEqual(e.exception.code,'CM_LIMIT')
        with s.transaction() as c:self.assertEqual(c.execute('SELECT count(*) FROM recipes').fetchone()[0],0)
        s.check_integrity()
    def test_intent_commit_and_process_death_no_automatic_retry(self):
        g,p,r=self.setup_run();run_id=r['run_id'];script=r'''
import sys,json,time
from pathlib import Path
from x509_provisioning_lab.communication.gateway import CommunicationGateway
from x509_provisioning_lab.communication.scope import CommunicationScope
from x509_provisioning_lab.communication.models import Start
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.service import Service
from x509_provisioning_lab.v2.store import Store
art=Path(sys.argv[1]);run=sys.argv[2];mode=sys.argv[3]
g=CommunicationGateway(Service(Store(art/'v2-repository')),enabled=True)
s=CommunicationScope('cm',labs=frozenset({'lab'}),communication_access=True,private_export=True)
try: result=g.begin_intent(s,'lab',run,Start(expected_revision=0),'process-key')
except LabError as e:result={'error':e.code}
print(json.dumps(result),flush=True)
if mode=='first':
 (art.parent/'intent-committed').touch()
 time.sleep(30)
'''
        env={**os.environ,'PYTHONPATH':str(ROOT/'src')};children=[]
        def launch(mode):
            child=subprocess.Popen([sys.executable,'-c',script,str(self.art),run_id,mode],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);children.append(child);return child
        try:
            a=launch('first');deadline=time.monotonic()+20
            while not (self.scratch/'intent-committed').exists():
                self.assertIsNone(a.poll());self.assertLess(time.monotonic(),deadline);time.sleep(.02)
            b=launch('second');out,err=b.communicate(timeout=20);self.assertEqual(b.returncode,0,err);self.assertEqual(json.loads(out),{'error':'CM_UNKNOWN'})
            a.kill();out,err=a.communicate(timeout=10);self.assertEqual(json.loads(out)['state'],'INTENT_RECORDED')
            restarted=self.g();self.assertEqual(restarted.status(self.scope,'lab',run_id)['state'],'UNKNOWN')
            self.assertEqual(self.close(restarted,r)['state'],'CLOSED')
            with restarted._store.transaction() as c:self.assertEqual(c.execute('SELECT count(*) FROM attempts').fetchone()[0],1)
        finally:
            for child in children:
                if child.poll() is None:child.kill();child.communicate(timeout=10)

# Actual subprocess contention. The first initializer pauses after mkdir; the
# second signals actual failed OS lock acquisition, not a guessed sleep.
PROCESS=r'''
import json,sys,time
from pathlib import Path
from unittest.mock import patch
from x509_provisioning_lab.communication import store as cm
from x509_provisioning_lab.lifecycle import store as lc
from x509_provisioning_lab.v2.errors import LabError
art=Path(sys.argv[1]);signals=Path(sys.argv[2]);mode=sys.argv[3]
def execute():
 try: print(json.dumps(cm.CommunicationStore(art).check_integrity()),flush=True)
 except LabError as e:print(json.dumps({'status':e.code}),flush=True)
if mode=='first':
 original=cm.write_file
 def pause(*a,**kw):
  (signals/'paused').touch();end=time.monotonic()+35
  while not (signals/'release').exists():
   if time.monotonic()>end:raise RuntimeError('barrier timeout')
   time.sleep(.02)
  return original(*a,**kw)
 with patch.object(cm,'write_file',pause):execute()
else:
 original=lc._try_init_lock
 def probe(fd):
  ok=original(fd)
  if not ok:(signals/'contended').touch()
  return ok
 with patch.object(lc,'_try_init_lock',probe):execute()
'''

class ProcessTests(unittest.TestCase):
    def exercise(self,kill):
        with tempfile.TemporaryDirectory() as t:
            tmp=Path(t);art=tmp/'artifacts';art.mkdir();env={**os.environ,'PYTHONPATH':str(ROOT/'src')}
            children=[]
            def launch(mode):
                p=subprocess.Popen([sys.executable,'-c',PROCESS,str(art),str(tmp),mode],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);children.append(p);return p
            def wait(name,p):
                end=time.monotonic()+25
                while not (tmp/name).exists():
                    if p.poll() is not None: self.fail('Child exited before barrier: '+str(p.communicate()))
                    if time.monotonic()>end:self.fail('Barrier timeout '+name)
                    time.sleep(.02)
            try:
                a=launch('first');wait('paused',a);b=launch('second');wait('contended',b)
                if kill:a.kill();a.communicate(timeout=10)
                else:
                    (tmp/'release').touch();out,err=a.communicate(timeout=25);self.assertEqual(a.returncode,0,err);self.assertEqual(json.loads(out)['status'],'OK')
                out,err=b.communicate(timeout=25);self.assertEqual(b.returncode,0,err);self.assertEqual(json.loads(out)['status'],'CM_NOT_READY' if kill else 'OK')
                self.assertEqual((art/cm.REPOSITORY_NAME/cm.DB_NAME).exists(),not kill)
            finally:
                for p in children:
                    if p.poll() is None:p.kill();p.communicate(timeout=10)
    def test_two_processes_initialize_serially(self):self.exercise(False)
    def test_process_killed_after_mkdir_is_not_recreated(self):self.exercise(True)
