"""WS-01 contracts. No real certificate installation or renewal is simulated here."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from pydantic import ValidationError
from x509_provisioning_lab.lifecycle.models import Target, Intent, Attempt, Transition, Policy, CertificateRef
from x509_provisioning_lab.lifecycle.scope import LifecycleScope, lifecycle_enabled
from x509_provisioning_lab.lifecycle.store import LifecycleStore, LifecycleLimits
from x509_provisioning_lab.lifecycle.gateway import LifecycleGateway
from x509_provisioning_lab.v2.api import Access, create_app
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.models import LabCreate
from x509_provisioning_lab.v2.service import Service
from x509_provisioning_lab.v2.store import Store
from x509_provisioning_lab.fault.store import FaultStore
from x509_provisioning_lab.cli import resolve_lab_root
from link_test_support import redirected_file

ROOT=Path(__file__).resolve().parents[1]
ADMIN='A'*40; LC='L'*40; NORMAL='N'*40; FAULT='F'*40; PRIVATE='P'*40; OTHER='O'*40
PATH='/api/v1/lifecycle/labs/lab/ready'
def headers(t):return {'Authorization':'Bearer '+t}
def access():
    return Access(ADMIN,[dict(token=t,actor=actor,labs=[lab],private_export=private,fault_access=fault,lifecycle_access=lc) for t,actor,lab,private,fault,lc in [
        (LC,'lc','lab',False,False,True),(NORMAL,'normal','lab',False,False,False),(FAULT,'fault','lab',False,True,False),(PRIVATE,'private','lab',True,False,False),(OTHER,'other','other',False,False,True)]])

class Foundation(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.artifacts=Path(tmp.name)/'artifacts';self.artifacts.mkdir()
        self.normal=Service(Store(self.artifacts/'v2-repository'));self.normal.create_lab(LabCreate(lab_id='lab'));self.normal.create_lab(LabCreate(lab_id='other'))
        self.base=self.artifacts/'lifecycle-repository';self.db=self.base/'lifecycle.sqlite3'
        self.target=Target(lab='lab',kind='leaf',logical='dut');self.actor=LifecycleScope('operator',labs=frozenset({'lab'}),lifecycle_access=True)
    def store(self,**kw):return LifecycleStore(self.artifacts,**kw)
    def gateway(self,**kw):return LifecycleGateway(self.normal,enabled=True,**kw)
    def client(self,enabled=True,**kw):return TestClient(create_app(self.normal,access(),lifecycle_mode=enabled,**kw))
    def intent(self,revision=0,**kw):return Intent(action='renew',expected_revision=revision,request_hash='a'*64,**kw)
    def started(self,s):s.create_target(self.target,'operator');return s.begin_intent(self.target,'operator',self.intent(),'key')
    def assert_code(self,code,func,*args,**kw):
        with self.assertRaises(LabError) as cm:func(*args,**kw)
        self.assertEqual(cm.exception.code,code)
    def test_disabled_no_storage_side_effect(self):
        with self.client(False) as c:
            self.assertEqual(c.get(PATH,headers=headers(ADMIN)).json()['reason_code'],'LC_DISABLED')
            self.assertEqual(c.get('/api/v1/ready').status_code,200)
        self.assertFalse(self.base.exists())
    def test_missing_token(self):
        with self.client() as c:self.assertEqual(c.get(PATH).status_code,401)
    def test_scoped_permissions_independent(self):
        with self.client() as c:
            for token in (NORMAL,FAULT,PRIVATE,OTHER):self.assertEqual(c.get(PATH,headers=headers(token)).status_code,403)
            for token in (LC,ADMIN):self.assertEqual(c.get(PATH,headers=headers(token)).status_code,200)
    def test_legacy_scoped_token_defaults_false(self):
        a=Access(ADMIN,[dict(token=NORMAL,actor='normal',labs=['lab'],private_export=True,fault_access=True)])
        self.assertFalse(a.authenticate(NORMAL).lifecycle_access)
    def test_token_config_strict_bool(self):
        self.assert_code('INVALID_AUTH_CONFIG',Access,ADMIN,[dict(token=LC,actor='lc',labs=['lab'],private_export=False,lifecycle_access=1)])
    def test_enable_strict(self):
        for v in (None,'0'):self.assertFalse(lifecycle_enabled(v))
        self.assertTrue(lifecycle_enabled('1'))
        for v in (True,'true',' 1','2'):self.assert_code('INVALID_LIFECYCLE_CONFIG',lifecycle_enabled,v)
    def test_ready_unknown_lab(self):
        with self.client() as c:self.assertEqual(c.get('/api/v1/lifecycle/labs/absent/ready',headers=headers(ADMIN)).status_code,404)
    def test_ready_scope_ca(self):
        g=self.gateway();target=Target(lab='lab',kind='issuer',logical='ca-a')
        self.assert_code('FORBIDDEN',g.create_target,self.actor,target)
        a=LifecycleScope('admin',admin=True);g.create_target(a,target)
        self.assert_code('FORBIDDEN',g.begin_intent,self.actor,target,self.intent(),'key')
    def test_cross_lab_object_not_found(self):
        g=self.gateway();g.create_target(self.actor,self.target);o=g.begin_intent(self.actor,self.target,self.intent(),'key')
        other=LifecycleScope('other',labs=frozenset({'other'}),lifecycle_access=True)
        self.assert_code('NOT_FOUND',g.operation,other,'lab',o['op_id']);self.assert_code('NOT_FOUND',g.operation,other,'other',o['op_id'])
        self.assert_code('NOT_FOUND',g.get_target,other,self.target)
    def test_mutation_routes_require_request_and_key(self):
        with self.client() as c:
            self.assertEqual(c.post('/api/v1/lifecycle/labs/lab/targets/leaf/dut/renewals',headers=headers(ADMIN),json={}).status_code,422)
            self.assertTrue(c.get(PATH,headers=headers(ADMIN)).json()['execution_available'])
    def test_schema_and_no_normal_change(self):
        n=self.normal.store.db.read_bytes();s=self.store();self.assertEqual(s.check_integrity()['schema'],5);self.assertEqual(n,self.normal.store.db.read_bytes());self.assertFalse((self.artifacts/'fault-repository').exists())
        with s._connect() as c:
            self.assertEqual(c.execute('PRAGMA foreign_keys').fetchone()[0],1);self.assertEqual(c.execute('PRAGMA synchronous').fetchone()[0],2);self.assertEqual(c.execute('PRAGMA busy_timeout').fetchone()[0],30000)
    def test_target_not_registered_or_confirmed(self):
        s=self.store();d=s.create_target(self.target,'operator');self.assertEqual(d['health'],'UNINITIALIZED');self.assertIsNone(d['confirmed_id']);self.assertIsNone(d['desired_id']);self.assertIsNone(d['candidate_id']);self.assertEqual(d['fence'],0)
        with s._connect() as c:p=dict(c.execute('SELECT * FROM policies').fetchone());self.assertIsNone(p['threshold_seconds']);self.assertEqual(p['auto_rollback'],0)
    def test_duplicate_target_conflict(self):
        s=self.store();s.create_target(self.target,'operator');self.assert_code('LC_CONFLICT',s.create_target,self.target,'operator')
    def test_target_quota(self):
        s=self.store(limits=LifecycleLimits(targets_per_lab=1));s.create_target(self.target,'operator');self.assert_code('LC_QUOTA',s.create_target,Target(lab='lab',kind='leaf',logical='peer'),'operator');s.create_target(Target(lab='other',kind='leaf',logical='dut'),'operator')
    def test_operation_intent_persist_and_idem(self):
        s=self.store();o=self.started(s);s=self.store();self.assertEqual(o,s.begin_intent(self.target,'operator',self.intent(),'key'));self.assertEqual(o['normal_idem'],o['op_id']);self.assertEqual(o['normal_actor'],'operator');self.assertEqual(s.get_target(self.target)['revision'],1)
        self.assertNotIn(b'key\x00',self.db.read_bytes());self.assertEqual(s.events('lab',o['op_id'])['items'][0]['reason'],'REQUESTED')
    def test_idem_conflict_changed_request(self):
        s=self.store();self.started(s);self.assert_code('LC_CONFLICT',s.begin_intent,self.target,'operator',Intent(action='renew',expected_revision=0,request_hash='b'*64),'key')
    def test_idem_conflict_other_target(self):
        s=self.store();self.started(s);p=Target(lab='lab',kind='leaf',logical='peer');s.create_target(p,'operator');self.assert_code('LC_CONFLICT',s.begin_intent,p,'operator',self.intent(),'key')
    def test_idem_requires_valid_key(self):
        s=self.store();s.create_target(self.target,'operator')
        for k in (None,'','bad key','x'*129):self.assert_code('INVALID_IDEMPOTENCY_KEY',s.begin_intent,self.target,'operator',self.intent(),k)
    def test_revision_and_concurrent_open_operation(self):
        s=self.store();self.started(s);self.assert_code('LC_CONFLICT',s.begin_intent,self.target,'operator',self.intent(),'new');self.assert_code('LC_CONFLICT',s.begin_intent,self.target,'operator',self.intent(1),'new')
    def test_concurrent_same_key(self):
        s=self.store();s.create_target(self.target,'operator')
        with ThreadPoolExecutor(max_workers=4) as ex:rows=list(ex.map(lambda _:s.begin_intent(self.target,'operator',self.intent(),'same'),range(4)))
        self.assertEqual(len({r['op_id'] for r in rows}),1)
    def test_concurrent_distinct_keys(self):
        s=self.store();s.create_target(self.target,'operator')
        def begin(i):
            try:return s.begin_intent(self.target,'operator',self.intent(),str(i))['op_id']
            except LabError as e:return e.code
        with ThreadPoolExecutor(max_workers=4) as ex:rows=list(ex.map(begin,range(4)))
        self.assertEqual(rows.count('LC_CONFLICT'),3)
    def test_operation_quota(self):
        s=self.store(limits=LifecycleLimits(operations_per_lab=1));o=self.started(s);s.transition('lab',o['op_id'],'operator',Transition(expected_op_revision=0,state='FAILED',reason='FAILED_BEFORE_EFFECT'));self.assert_code('LC_QUOTA',s.begin_intent,self.target,'operator',self.intent(1),'new')
    def test_unknown_blocks_restart(self):
        s=self.store();o=self.started(s);s.transition('lab',o['op_id'],'operator',Transition(expected_op_revision=0,state='UNKNOWN',reason='OUTCOME_UNKNOWN'));s=self.store();self.assertEqual(s.get_target(self.target)['health'],'UNKNOWN');self.assert_code('LC_CONFLICT',s.begin_intent,self.target,'operator',self.intent(2),'new');s.transition('lab',o['op_id'],'operator',Transition(expected_op_revision=1,state='RECOVERY_REQUIRED',reason='RECONCILE_REQUIRED'));self.assertEqual(s.get_target(self.target)['health'],'BLOCKED')
    def test_terminal_and_no_success_transition(self):
        s=self.store();o=self.started(s);self.assert_code('LC_CONFLICT',s.transition,'lab',o['op_id'],'operator',Transition(expected_op_revision=0,state='SUCCEEDED',reason='REQUESTED'));s.transition('lab',o['op_id'],'operator',Transition(expected_op_revision=0,state='FAILED',reason='FAILED_BEFORE_EFFECT'));self.assert_code('LC_CONFLICT',s.transition,'lab',o['op_id'],'operator',Transition(expected_op_revision=1,state='REQUESTING',reason='RETRY'))
    def test_attempt_time_and_event_pagination(self):
        s=self.store();o=self.started(s);a=Attempt(stage='REQUESTING',result='TEMPORARY_FAILURE',reason='TEMPORARY_FAILURE',evaluation_at='2030-01-01T00:00:00Z',public_evidence_sha256='f'*64);self.assertEqual(s.append_attempt('lab',o['op_id'],'operator',a),1);s.transition('lab',o['op_id'],'operator',Transition(expected_op_revision=0,state='RETRY_WAIT',reason='TEMPORARY_FAILURE'));p=s.events('lab',o['op_id'],limit=2);self.assertEqual(len(p['items']),2);self.assertEqual(p['items'][1]['evaluation_at'],a.evaluation_at);self.assertNotEqual(p['items'][1]['real_at'],a.evaluation_at);self.assertEqual(len(s.events('lab',o['op_id'],after=p['next_after'])['items']),1)
    def test_attempt_and_transition_quota(self):
        s=self.store(limits=LifecycleLimits(attempts_per_operation=1,transitions_per_operation=1));o=self.started(s);a=Attempt(stage='REQUESTING',result='TEMPORARY_FAILURE',reason='TEMPORARY_FAILURE');s.append_attempt('lab',o['op_id'],'operator',a);self.assert_code('LC_QUOTA',s.append_attempt,'lab',o['op_id'],'operator',a);s.transition('lab',o['op_id'],'operator',Transition(expected_op_revision=0,state='RETRY_WAIT',reason='TEMPORARY_FAILURE'));self.assert_code('LC_QUOTA',s.transition,'lab',o['op_id'],'operator',Transition(expected_op_revision=1,state='REQUESTING',reason='RETRY'))
    def test_immutable_events_and_rollback(self):
        s=self.store();o=self.started(s)
        with self.assertRaises(LabError):
            with s._transaction(write=True) as c:c.execute('DELETE FROM events')
        self.assertEqual(len(s.events('lab',o['op_id'])['items']),1)
    def test_transaction_atomic_failure(self):
        s=self.store();s.create_target(self.target,'operator')
        with patch.object(s,'_event',side_effect=RuntimeError('injected before commit')):
            with self.assertRaises(RuntimeError):s.begin_intent(self.target,'operator',self.intent(),'key')
        self.assertEqual(s.get_target(self.target)['revision'],0);self.assertEqual(s.begin_intent(self.target,'operator',self.intent(),'key')['revision'],0)
    def test_missing_db_never_recreated(self):
        self.store();self.db.unlink();self.assert_code('LC_NOT_READY',self.store);self.assertFalse(self.db.exists())
    def test_corruption_isolated(self):
        self.store();self.db.write_bytes(b'not sqlite');before=self.db.read_bytes()
        with self.client(fault_mode=True) as c:
            self.assertEqual(c.get(PATH,headers=headers(ADMIN)).status_code,503);self.assertEqual(c.get('/api/v1/ready').status_code,200);self.assertEqual(c.get('/api/v1/fault-ready',headers=headers(ADMIN)).status_code,200)
        self.assertEqual(self.db.read_bytes(),before)
    def test_unexpected_member_and_schema(self):
        self.store();(self.base/'orphan').write_bytes(b'orphan');self.assert_code('LC_NOT_READY',self.store);(self.base/'orphan').unlink()
        # Connection.__exit__ commits/rolls back but does not close the handle.
        # Keep the transaction scope inside the explicit connection lifetime.
        with closing(sqlite3.connect(self.db)) as c, c:
            c.execute('DROP TRIGGER events_no_update')
        with self.assertRaises(sqlite3.ProgrammingError):
            c.execute('SELECT 1')
        self.assert_code('LC_NOT_READY',self.store)
        # Linux permits unlink of an open DB; Windows does not. Keep the
        # closed-connection assertion above as a portable regression check.
        self.db.unlink()
        self.assertFalse(self.db.exists())
    def test_connections_closed_on_success_and_schema_rejection(self):
        # Retain strong references so garbage collection cannot mask a leak.
        connections=[]
        connect=sqlite3.connect
        def tracked_connect(*args,**kwargs):
            connection=connect(*args,**kwargs)
            self.addCleanup(connection.close)
            connections.append(connection)
            return connection
        with patch('x509_provisioning_lab.lifecycle.store.sqlite3.connect',side_effect=tracked_connect):
            s=self.store()
            s.create_target(self.target,'operator')
            s.check_integrity()
            self.assertGreaterEqual(len(connections),3)
            for c in connections:
                with self.assertRaises(sqlite3.ProgrammingError):
                    c.execute('SELECT 1')
            with closing(connect(self.db)) as c, c:
                c.execute('DROP TRIGGER events_no_update')
            before=len(connections)
            self.assert_code('LC_NOT_READY',self.store)
            self.assertEqual(len(connections),before+1)
            with self.assertRaises(sqlite3.ProgrammingError):
                connections[-1].execute('SELECT 1')
        self.db.unlink()
        self.assertFalse(self.db.exists())
    def test_link_and_hardlink(self):
        self.store()
        with redirected_file(self.db,self.artifacts,'test_lifecycle_real_link'):
            with self.assertRaises(LabError):self.store()
        outside=self.artifacts/'hardcopy';os.link(self.db,outside)
        try:self.assert_code('LC_NOT_READY',self.store)
        finally:outside.unlink()
    def test_reserved_names(self):
        from x509_provisioning_lab.cli import resolve_lab_root
        from x509_provisioning_lab.core import LabCAError
        for name in ('lifecycle-repository','LIFECYCLE-REPOSITORY','lifecycle-repository.','lifecycle-repository ','lifecycle-repository/sub'):
            with self.assertRaises(LabCAError):resolve_lab_root(Path(name))
        self.store();self.assert_code('UNSAFE_PATH',Store,self.base/'normal');self.assert_code('UNSAFE_PATH',FaultStore,self.base);self.assert_code('UNSAFE_PATH',LifecycleStore,self.normal.store.base)
    def test_strict_models_no_payload(self):
        for model,body in [(Target,dict(lab='lab',kind='leaf',logical='../bad')),(Intent,dict(action='renew',expected_revision=True,request_hash='a'*64)),(Intent,dict(action='renew',expected_revision=0,request_hash='a'*64,csr='secret')),(CertificateRef,dict(object_id='frun-'+'a'*32,fingerprint_sha256='a'*64,spki_sha256='a'*64)),(Policy,dict(retry_max=11)),(Attempt,dict(stage='REQUESTING',result='UNKNOWN',reason='OUTCOME_UNKNOWN',evaluation_at='2030-01-01T00:00:00+00:00'))]:
            with self.assertRaises(ValidationError):model.model_validate(body)
    def test_cli_opt_in_and_ready(self):
        env={**os.environ,'PYTHONPATH':str(ROOT/'src'),'X509LAB_ENABLE_LIFECYCLE':'0'}
        cmd=[sys.executable,str(ROOT/'run_x509lab_v2.py'),'lifecycle','ready','--lab','lab'];p=subprocess.run(cmd,env=env,capture_output=True,text=True,timeout=20);self.assertEqual(p.returncode,2);self.assertIn('LC_DISABLED',p.stdout)
        from x509_provisioning_lab.v2 import launcher
        with patch.object(launcher,'repository',return_value=self.normal.store),patch.dict(os.environ,{'X509LAB_ENABLE_LIFECYCLE':'1'}):self.assertEqual(launcher.main(['lifecycle','ready','--lab','lab']),0)
