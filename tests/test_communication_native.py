"""WS-02A internal native TLS tests with real sockets and disposable credentials."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from x509_provisioning_lab.communication.models import Plan, Start, Abandon
from x509_provisioning_lab.communication.native import run_native, NativeResult
from x509_provisioning_lab.communication.scope import CommunicationScope
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.models import Revoke, Issue
import test_communication_foundation as cf
SECRETS=cf.SECRETS

class NativeTLS(unittest.TestCase):
    def setUp(self):
        self.fixture = cf.Foundation('test_strict_models_and_no_arbitrary_endpoints')
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.f = self.fixture
        self.plan = self.f.fixture()
        self.g = self.f.g()

    def plan_for(self,mode='mtls',version='1.3',protocol='tls_echo'):
        d=self.plan.model_dump(mode='json');d.update(mode=mode,tls_version=version,protocol=protocol)
        if mode=='tls':
            d['client']['source']=d['server_root_id']=d['client_identity']=None
        return Plan.model_validate(d)

    def create(self,plan=None,key='create'):
        return self.g.create_run(self.f.scope,'lab',plan or self.plan,key)

    def execute(self,run,key='start',rev=0,previous=None):
        return self.g.execute_native(self.f.scope,'lab',run['run_id'],Start(expected_revision=rev,previous_attempt=previous),key)

    def test_native_matrix_tls_mtls_versions_protocols(self):
        i=0
        for mode in ('tls','mtls'):
            for version in ('1.2','1.3'):
                for protocol in ('tls_echo','https'):
                    with self.subTest(mode=mode,version=version,protocol=protocol):
                        i+=1;run=self.create(self.plan_for(mode,version,protocol),f'create-{i}')
                        result=self.execute(run,f'start-{i}')
                        self.assertEqual(result['verdict'],'PASS',result)
                        self.assertEqual(result['native_result']['client']['version'],'TLSv'+version)
                        self.assertEqual(result['native_result']['server']['version'],'TLSv'+version)
                        self.assertEqual(self.g.status(self.f.scope,'lab',run['run_id'])['verdict'],'PASS')
        # Roles are independent of TLS endpoint directions. Exercise IP SAN
        # with a DUT server and peer client, in addition to the matrix above.
        client=self.f.n.issue('lab',Issue(subject_id='peer-client',issuer_id='ca-a',kind='peer',role='client',san=[{'type':'URI','value':'urn:lab:peer'}],validity_seconds=1800))
        server=self.f.n.issue('lab',Issue(subject_id='dut-server',issuer_id='ca-b',kind='dut',role='server',san=[{'type':'IP','value':'127.0.0.1'}],validity_seconds=1800))
        d=self.plan.model_dump(mode='json');d.update(client={'role':'peer','source':{'kind':'normal_set','id':client['certificate_set_id']}},server={'role':'dut','source':{'kind':'normal_set','id':server['certificate_set_id']}},server_identity={'type':'IP','value':'127.0.0.1'},client_identity={'type':'URI','value':'urn:lab:peer'})
        self.assertEqual(self.execute(self.create(Plan.model_validate(d),'reverse'),'start-reverse')['verdict'],'PASS')
        self.g._store.check_integrity()

    def test_durable_receipt_and_replay(self):
        run=self.create();result=self.execute(run);self.assertEqual(result['verdict'],'PASS')
        self.g=self.f.g()
        with patch('x509_provisioning_lab.communication.gateway.run_native',side_effect=AssertionError('unexpected repeat')):
            self.assertEqual(self.execute(run),result)
        self.assertEqual(self.g.status(self.f.scope,'lab',run['run_id'])['native_result'],result['native_result'])
        with self.g._store.transaction() as c:
            self.assertEqual(c.execute('SELECT count(*) FROM attempts').fetchone()[0],1)
            self.assertEqual(c.execute("SELECT count(*) FROM events WHERE kind='KEY_USE'").fetchone()[0],1)

    def test_wrong_trust_is_native_failure(self):
        # Other Lab has unrelated root; use low-level worker only to prove
        # native verification, not a source resolver/preflight rejection.
        p=self.plan_for('tls');_,_,m=self.g._resolve(self.f.scope,'lab',p,material=True)
        other=self.f.fixture('other');_,_,om=self.g._resolve(self.f.admin,'other',other,material=True)
        m['client_trust']=om['client_trust']
        result=run_native(p,m,SECRETS.leaf)
        self.assertEqual(result.verdict,'FAIL');self.assertEqual(result.client.phase,'HANDSHAKE');self.assertEqual(result.client.outcome,'TLS_REJECTED')

    def test_wrong_uri_is_post_handshake_policy_failure(self):
        p=self.plan;_,_,m=self.g._resolve(self.f.scope,'lab',p,material=True)
        d=p.model_dump(mode='json');d['client_identity']['value']='urn:lab:wrong';wrong=Plan.model_validate(d)
        result=run_native(wrong,m,SECRETS.leaf)
        self.assertEqual(result.verdict,'FAIL');self.assertEqual(result.server.phase,'POLICY');self.assertEqual(result.server.outcome,'POLICY_REJECTED')

    def test_worker_error_preserves_intent_and_fence(self):
        run=self.create()
        with patch('x509_provisioning_lab.communication.gateway.run_native',side_effect=LabError('CM_UNKNOWN','fixture',409)):
            self.f.fail('CM_UNKNOWN',self.execute,run)
        status=self.g.status(self.f.scope,'lab',run['run_id']);self.assertEqual(status['state'],'UNKNOWN');self.assertEqual(status['verdict'],'UNKNOWN')
        self.f.fail('CM_UNKNOWN',self.execute,run)
        self.g.abandon(self.f.admin,'lab',run['run_id'],Abandon(expected_revision=1,quiesced=True,reason='OFFLINE_INSPECTION'),'recover')
        result=self.execute(run,'retry',2,status['attempt']['attempt_id']);self.assertEqual(result['fence'],2);self.assertEqual(result['verdict'],'PASS')

    def test_keylog_environment_and_material_absent_after_worker(self):
        run=self.create();keylog=self.f.scratch/'ssl-keys.log'
        with patch.dict(os.environ,{'SSLKEYLOGFILE':str(keylog),'TMPDIR':str(self.f.scratch),'TEMP':str(self.f.scratch),'TMP':str(self.f.scratch)}),patch.object(tempfile,'tempdir',str(self.f.scratch)):
            result=self.execute(run)
        self.assertEqual(result['verdict'],'PASS');self.assertFalse(keylog.exists());self.assertEqual(list(self.f.scratch.glob('x509lab-native-*')),[])
        self.assertNotIn(SECRETS.leaf,self.f.db.read_bytes());self.assertNotIn(b'BEGIN ENCRYPTED PRIVATE KEY',self.f.db.read_bytes())

    def test_no_private_permission_or_revoked_source(self):
        run=self.create();scope=CommunicationScope('no-key',labs=frozenset({'lab'}),communication_access=True)
        with patch('x509_provisioning_lab.communication.gateway.run_native',side_effect=AssertionError('unexpected worker')):
            self.f.fail('FORBIDDEN',self.g.execute_native,scope,'lab',run['run_id'],Start(expected_revision=0),'start')
            self.f.n.revoke_set(self.plan.server.source.id,Revoke())
            self.f.fail('CM_SOURCE_DRIFT',self.execute,run)
        self.assertIsNone(self.g.status(self.f.scope,'lab',run['run_id'])['attempt'])

    def test_worker_exit_failure_no_receipt(self):
        from x509_provisioning_lab.communication import native
        real=native._bounded_process
        # Force a real child timeout during encrypted-material preparation.
        # The supervisor must kill/reap and remove the work directory even
        # though the worker left a file behind. Shorter timeout in this test.
        harness="""import sys,json,base64,time,pathlib
import struct
p=json.loads(sys.stdin.buffer.read(struct.unpack('!I',sys.stdin.buffer.read(4))[0]));d=pathlib.Path(sys.argv[1]);(d/'server.encrypted').write_bytes(base64.b64decode(p['material']['server']['leaf.key.pem']));time.sleep(30)
"""
        paths=[]
        def invoke(args,**kwargs):
            paths.append(Path(args[3]));kwargs['timeout']=3
            try:
                return real([args[0],'-I','-c',harness,args[3]],**kwargs)
            except LabError as exc:
                self.assertEqual(exc.code,'CM_UNKNOWN')
                self.assertTrue((paths[-1]/'server.encrypted').is_file())
                raise
        run=self.create()
        with patch('x509_provisioning_lab.communication.native._bounded_process',side_effect=invoke):
            self.f.fail('CM_UNKNOWN',self.execute,run)
        self.assertEqual(len(paths),1);self.assertFalse((paths[0]/'server.encrypted').exists())
        self.assertEqual(self.g.status(self.f.scope,'lab',run['run_id'])['state'],'UNKNOWN')

    def test_real_worker_crash_after_handshake(self):
        # Test harness only: replace the worker entry point with a wrapper
        # that terminates the actual TLS process at the post-handshake boundary.
        from x509_provisioning_lab.communication import native
        real=native._bounded_process
        harness="""import importlib.util,json,os,sys
spec=importlib.util.spec_from_file_location('worker',sys.argv[1]);w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
original=w._peer
def crash(sock,identity,material,server_peer):
    original(sock,identity,material,server_peer)
    if not server_peer:os._exit(17)
w._peer=crash
w.run(w.read_payload(),__import__('pathlib').Path(sys.argv[2]))
"""
        def invoke(args,**kwargs):
            result=real([args[0],'-I','-c',harness,args[2],args[3]],**kwargs)
            self.assertEqual(result.returncode,17)
            return result
        run=self.create()
        with patch('x509_provisioning_lab.communication.native._bounded_process',side_effect=invoke):
            self.f.fail('CM_UNKNOWN',self.execute,run)
        self.assertEqual(self.g.status(self.f.scope,'lab',run['run_id'])['state'],'UNKNOWN')
        self.f.fail('CM_UNKNOWN',self.execute,run)
        self.g._store.check_integrity()

    def test_result_rejected_on_wrong_fence_and_no_key_audit(self):
        run=self.create();intent=self.f.start(self.g,run)
        result=NativeResult.model_validate(dict(mode='mtls',protocol='https',tls_version='1.3',client={'phase':'COMPLETE','outcome':'OK','version':'TLSv1.3'},server={'phase':'COMPLETE','outcome':'OK','version':'TLSv1.3'},verdict='PASS'))
        complete=self.g._store.complete_native
        self.f.fail('CM_CONFLICT',complete,self.f.scope.actor,'lab',run['run_id'],intent['attempt_id'],2,result)
        self.f.fail('CM_UNKNOWN',complete,self.f.scope.actor,'lab',run['run_id'],intent['attempt_id'],1,result)
        self.assertEqual(self.g.status(self.f.scope,'lab',run['run_id'])['verdict'],'UNKNOWN')

    def test_native_receipt_at_soft_limit(self):
        from x509_provisioning_lab.communication.store import Limits
        self.g=self.f.g(limits=Limits(max_db_bytes=1024*1024))
        run=self.create();intent=self.f.start(self.g,run)
        # Trusted synthetic filler magnifies receipt size to hit the soft cap.
        s=self.g._store
        _,pin=s.plan('lab',run['run_id'])
        for i in range(999):
            try:s.create(self.f.scope.actor,'lab',self.plan,{'server':{'padding':'x'*8192}},pin,f'fill-{i}')
            except LabError as exc:
                self.assertEqual(exc.code,'CM_LIMIT');break
        else:self.fail('did not reach quota')
        material=self.g.acquire_material(self.f.scope,'lab',run['run_id'],intent['attempt_id'],intent['fence'])
        result=run_native(self.plan,material,SECRETS.leaf)
        receipt=s.complete_native(self.f.scope.actor,'lab',run['run_id'],intent['attempt_id'],intent['fence'],result)
        self.assertEqual(receipt['verdict'],'PASS')
        with s.transaction() as c:
            _,hard,res=s._capacity(c)
            self.assertFalse(res);self.assertLessEqual(c.execute('PRAGMA page_count').fetchone()[0],hard)

    def test_worker_result_malformed_or_inconsistent(self):
        from subprocess import CompletedProcess
        run=self.create()
        with patch('x509_provisioning_lab.communication.native._bounded_process',return_value=CompletedProcess([],0,b'{"verdict":"PASS"}')):
            self.f.fail('CM_UNKNOWN',self.execute,run)
        self.assertEqual(self.g.status(self.f.scope,'lab',run['run_id'])['state'],'UNKNOWN')
