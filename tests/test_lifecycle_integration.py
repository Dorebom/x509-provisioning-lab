"""WS-06 localhost HTTP(S) integration, using disposable PKI fixtures.

HTTPS verifies server identity/CA. This is not native TLS by the simulated DUT.
"""
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import sqlite3
import unittest
import httpx
import test_fault_integration as fixture
from x509_provisioning_lab.v2.models import Revoke

LC='/lifecycle/labs/lab'
D=LC+'/targets/leaf/dut'
P=LC+'/targets/leaf/peer'
CA=LC+'/targets/issuer/ca-a'

class LifecycleIntegrationTests(unittest.TestCase):
    server=fixture.IntegrationTests.server
    request=fixture.IntegrationTests.request
    assert_no_secrets=fixture.IntegrationTests.assert_no_secrets
    normal_snapshot=fixture.IntegrationTests.normal_snapshot
    fault_snapshot=fixture.IntegrationTests.fault_snapshot
    recipe=fixture.IntegrationTests.recipe

    def setUp(self):
        fixture.IntegrationTests.setUp(self)
        entries=json.loads(self.env['X509LAB_LAB_TOKENS_JSON'])
        for e in entries:
            e['lifecycle_access']=e['actor'] in ('operator','other')
            if e['actor']=='operator':e['fault_access']=False
        self.env['X509LAB_LAB_TOKENS_JSON']=json.dumps(entries)
        self.env['X509LAB_ENABLE_LIFECYCLE']='1'
        self.lid=self.dut['certificate_set_id'];self.pid=self.renewed['certificate_set_id']
        self.lcdb=self.artifacts/'lifecycle-repository'/'lifecycle.sqlite3'

    def get(self,c,path,actor='operator',status=200):
        return self.request(c,'GET',path,status,actor=actor).json()

    def post(self,c,path,body,key,actor='operator',status=200):
        return self.request(c,'POST',path,status,actor=actor,body=body,idem=key).json()

    def register(self,c):
        self.post(c,CA+'/register',{'object_id':self.a['id'],'expected_revision':0},'register-ca',actor='admin')
        self.post(c,D+'/register',{'object_id':self.lid,'expected_revision':0,'simulated':True},'register-dut')
        self.post(c,P+'/register',{'object_id':self.pid,'expected_revision':0,'simulated':True},'register-peer')

    def pins(self,c,target=D):
        s=self.get(c,target)
        return {'expected_revision':s['revision'],'expected_snapshot':s['observed_snapshot_sha256']}

    def renewal(self,c,**kw):
        return {**self.pins(c),'renewal':{'issuer_id':'ca-a',**kw}}

    def renew(self,c,key='renew',**kw):
        return self.post(c,D+'/renewals',self.renewal(c,**kw),key,status=202)

    def apply(self,c,o,key='apply',fault='NONE'):
        q={**self.pins(c),'candidate_id':o['result_id'],'expected_op_revision':o['revision'],'fault':fault}
        return self.post(c,D+'/activate',q,key,status=202)

    def steps(self):
        return {'kind':'leaf','logical':'dut','steps':[
            {'action':'renew','renewal':{'issuer_id':'ca-a','key_mode':'new'},'expect':{'state':'STAGED','confirmed':'INITIAL'}},
            {'action':'activate','fault':'AFTER_COMMIT','expect':{'state':'UNKNOWN','confirmed':'INITIAL'}},
            {'action':'reconcile','expect':{'state':'SUCCEEDED','confirmed':'LATEST'}},
            {'action':'rollback','expect':{'state':'ROLLED_BACK','confirmed':'INITIAL'}}]}

    def start(self,c):
        sc=self.post(c,LC+'/scenarios',self.steps(),'scenario',status=201)
        return self.post(c,LC+'/scenarios/'+sc['scenario_id']+'/runs',self.pins(c),'run',status=202)

    def advance(self,c,r,n):
        return self.post(c,LC+'/runs/'+r['run_id']+'/advance',{'expected_revision':n},'advance-'+str(n))

    def count_dut(self):
        with closing(sqlite3.connect(self.normal.db)) as c:
            return c.execute("SELECT count(*) FROM objects WHERE lab='lab' AND kind='set' AND logical='dut'").fetchone()[0]

    def test_I01_verified_https_scenario_restart_and_peer_invariance(self):
        with self.server(tls=True) as (c,url,ctx):
            self.register(c);peer=self.get(c,P+'/device');r=self.start(c)
            r=self.advance(c,r,0);r=self.advance(c,r,1)
            self.assertEqual(r['steps'][1]['actual']['state'],'UNKNOWN')
            self.assertEqual(self.get(c,D)['confirmed_id'],self.lid)
            self.assertNotEqual(self.get(c,D+'/device')['device']['object_id'],self.lid)
        with self.server(tls=True) as (c,url,ctx):
            path=LC+'/runs/'+r['run_id'];self.assertEqual(self.get(c,path),r)
            self.assertEqual(self.advance(c,r,1),r)
            r=self.advance(c,r,2);self.assertEqual(r['steps'][2]['actual']['proof_of_possession'],'VERIFIED_SIMULATED')
            r=self.advance(c,r,3);self.assertEqual(r['verdict'],'PASS')
            self.assertTrue(all(x['verdict']=='PASS' for x in r['steps']))
            self.assertEqual(self.get(c,D+'/device')['device']['object_id'],self.lid)
            self.assertEqual(self.get(c,P+'/device'),peer)
            self.assertEqual(self.count_dut(),2);self.assertEqual(self.get(c,path),r)
            self.assert_no_secrets(self.lcdb.read_bytes())
            with httpx.Client(base_url=url,trust_env=False,timeout=5) as untrusted:
                with self.assertRaises(httpx.ConnectError):untrusted.get('/api/v1/health')

    def test_I02_real_http_auth_and_opt_in(self):
        self.env['X509LAB_ENABLE_LIFECYCLE']='0'
        with self.server(tls=False) as (c,_,_):
            self.get(c,LC+'/ready',actor='admin',status=403)
            self.request(c,'GET','/ready',actor=None)
            self.request(c,'GET','/fault-catalog',actor='exporter')
            self.assertFalse(self.lcdb.exists())
        self.env['X509LAB_ENABLE_LIFECYCLE']='1'
        with self.server(tls=False) as (c,_,_):
            # Explicitly enabled launcher initializes the empty DB at startup.
            self.assertTrue(self.lcdb.exists());before=self.normal_snapshot();lc_before=self.lcdb.read_bytes()
            self.get(c,LC+'/ready',actor=None,status=401)
            for actor in ('normal','exporter','key-only'):self.get(c,D,actor=actor,status=403)
            self.get(c,D,actor='other',status=404)
            self.request(c,'GET','/fault-catalog',403,actor='operator')
            self.request(c,'POST','/certificate-sets/'+self.lid+'/export',403,actor='operator',body={'include_private_key':True})
            self.post(c,CA+'/register',{'object_id':self.a['id'],'expected_revision':0},'deny-ca',status=403)
            self.assertEqual(lc_before,self.lcdb.read_bytes());self.assertEqual(before,self.normal_snapshot())

    def test_I03_two_servers_same_key_only_one_issuance(self):
        with self.server(tls=True) as (c1,_,_), self.server(tls=True) as (c2,_,_):
            self.register(c1);q=self.renewal(c1,key_mode='new');headers={'Authorization':'Bearer '+self.tokens['operator'],'Idempotency-Key':'parallel'}
            def send(c):return c.post(fixture.PREFIX+D+'/renewals',json=q,headers=headers,timeout=60)
            with ThreadPoolExecutor(max_workers=2) as pool:responses=list(pool.map(send,(c1,c2)))
            self.assertIn(202,[r.status_code for r in responses]);winner=next(r.json() for r in responses if r.status_code==202)
            for r in responses:
                if r.status_code==202:self.assertEqual(r.json(),winner)
                else:self.assertEqual((r.status_code,r.json()['reason_code']),(409,'LC_UNKNOWN'))
            self.assertEqual(self.post(c2,D+'/renewals',q,'parallel',status=202),winner)
            self.assertEqual(len(self.get(c2,D+'/operations')['items']),1);self.assertEqual(self.count_dut(),2)
            changed={**q,'renewal':{'issuer_id':'ca-a','key_mode':'reuse'}}
            self.assertEqual(self.post(c2,D+'/renewals',changed,'parallel',status=409)['reason_code'],'LC_CONFLICT')

    def test_I04_two_servers_parallel_distinct_keys_and_stale_step(self):
        with self.server(tls=False) as (c1,_,_),self.server(tls=False) as (c2,_,_):
            self.register(c1);r=self.start(c1);path=fixture.PREFIX+LC+'/runs/'+r['run_id']+'/advance'
            def send(item):
                c,k=item;return c.post(path,json={'expected_revision':0},headers={'Authorization':'Bearer '+self.tokens['operator'],'Idempotency-Key':k},timeout=60)
            with ThreadPoolExecutor(max_workers=2) as pool:responses=list(pool.map(send,((c1,'a'),(c2,'b'))))
            self.assertEqual(sorted(response.status_code for response in responses),[200,409])
            report=self.get(c2,LC+'/runs/'+r['run_id']);step=report['steps'][0];actual=step.get('actual') or {}
            diagnostic={k:actual.get(k) for k in ('state','error_code','health','reason')}
            diagnostic.update(step_verdict=step['verdict'],run_verdict=report['verdict'])
            self.assertEqual(step['verdict'],'PASS',diagnostic);self.assertIsNone(actual.get('error_code'),diagnostic)
            self.assertEqual(actual.get('state'),'STAGED',diagnostic);self.assertIsNotNone(actual.get('op_id'),diagnostic)
            self.assertEqual(report['steps'][1]['verdict'],'NOT_RUN');self.assertEqual(self.count_dut(),2)
            self.assertEqual(len(self.get(c2,D+'/operations')['items']),1)

    def test_I05_normal_fault_lifecycle_cross_boundary(self):
        with self.server(tls=True) as (c,_,_):
            self.register(c);peer=self.get(c,P+'/device')
            sc=self.request(c,'POST','/labs/lab/fault-scenarios',201,actor='exporter',body=self.recipe('wrong_root'),idem='fscenario').json()
            run=self.request(c,'POST','/fault-scenarios/'+sc['scenario_id']+'/runs',201,actor='exporter',body={},idem='frun').json()
            f0=self.fault_snapshot();n0=self.normal_snapshot();before=self.get(c,D)
            self.post(c,LC+'/targets/leaf/invalid/register',{'object_id':run['fault_run_id'],'expected_revision':0,'simulated':True},'bad-fixture',status=422)
            self.assertEqual(self.get(c,D)['confirmed_id'],before['confirmed_id']);self.assertEqual(self.normal_snapshot(),n0);self.assertEqual(self.fault_snapshot(),f0)
            o=self.renew(c);self.assertEqual(self.apply(c,o)['state'],'SUCCEEDED')
            self.assertEqual(self.fault_snapshot(),f0);self.assertEqual(self.get(c,P+'/device'),peer)
            inspect=self.request(c,'POST','/fault-runs/'+run['fault_run_id']+'/inspect',actor='exporter',body={}).json();self.assertEqual(inspect,run['inspection'])
            self.assertEqual(self.fault_snapshot(),f0)

    def test_I06_external_normal_renewal_detected_over_https(self):
        with self.server(tls=True) as (c,_,_):
            self.register(c);r=self.start(c)
            new=self.request(c,'POST','/certificate-sets/'+self.lid+'/renew',201,actor='normal',body={},idem='external-renew').json()
            s=self.get(c,D);self.assertEqual(s['latest_issued_id'],new['certificate_set_id']);self.assertEqual(s['confirmed_id'],self.lid);self.assertTrue(s['reconciliation_required'])
            self.assertEqual(self.post(c,LC+'/runs/'+r['run_id']+'/advance',{'expected_revision':0},'advance-stale',status=409)['reason_code'],'LC_RECONCILE_REQUIRED')
            self.assertEqual(self.get(c,LC+'/runs/'+r['run_id'])['steps'][0]['verdict'],'NOT_RUN');self.assertEqual(self.count_dut(),2)

    def test_I07_cli_process_and_http_shared_repository(self):
        with self.server(tls=False) as (c,_,_):
            self.register(c);recipe=self.base/'recipe.json';recipe.write_text(json.dumps(self.steps()),encoding='utf-8')
            r=subprocess.run([sys.executable,str(self.checkout/'run_x509lab_v2.py'),'lifecycle','scenario-create','--lab','lab','--idempotency-key','cli-recipe','--json-file',str(recipe)],cwd=self.checkout,env=self.env,capture_output=True,timeout=60)
            self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));self.assert_no_secrets(r.stdout+r.stderr)
            result=json.loads(r.stdout)['result'];self.assertEqual(self.get(c,LC+'/scenarios/'+result['scenario_id']),result);self.assertEqual(self.count_dut(),1)

    def test_I08_revoked_candidate_cannot_apply(self):
        with self.server(tls=True) as (c,_,_):
            self.register(c);o=self.renew(c);self.n.revoke_set(o['result_id'],Revoke())
            q={**self.pins(c),'candidate_id':o['result_id'],'expected_op_revision':o['revision']}
            self.post(c,D+'/activate',q,'apply-revoked',status=409)
            self.assertEqual(self.get(c,D+'/device')['device']['object_id'],self.lid);self.assertEqual(self.get(c,D)['confirmed_id'],self.lid)

    def replace_fixture_file(self,obj,name,data):
        # Test a self-consistent storage hash with a semantically wrong key or
        # issuer. This is a disposable lab, not a supported repository edit.
        import hashlib
        path=self.normal.objects/obj/name;path.write_bytes(data)
        with closing(sqlite3.connect(self.normal.db)) as c,c:
            h=json.loads(c.execute('SELECT hashes FROM objects WHERE id=?',(obj,)).fetchone()[0]);h[name]=hashlib.sha256(data).hexdigest()
            c.execute('UPDATE objects SET hashes=? WHERE id=?',(json.dumps(h),obj))

    def test_I09_mixed_private_key_rejected_before_effect(self):
        with self.server(tls=True) as (c,_,_):
            self.register(c);o=self.renew(c,key_mode='new');q={**self.pins(c),'candidate_id':o['result_id'],'expected_op_revision':o['revision']}
            old=(self.normal.objects/self.lid/'leaf.key.pem').read_bytes();self.replace_fixture_file(o['result_id'],'leaf.key.pem',old)
            self.assertEqual(self.post(c,D+'/activate',q,'mixed-key',status=409)['reason_code'],'LC_PROOF_INVALID')
            self.assertEqual(self.get(c,D+'/device')['device']['object_id'],self.lid)
            self.assertEqual(self.get(c,D)['confirmed_id'],self.lid)

    def test_I10_mixed_intermediate_rejected_before_effect(self):
        with self.server(tls=True) as (c,_,_):
            self.register(c);o=self.renew(c);q={**self.pins(c),'candidate_id':o['result_id'],'expected_op_revision':o['revision']}
            other=(self.normal.objects/self.b['id']/'intermediate.cert.pem').read_bytes();self.replace_fixture_file(o['result_id'],'intermediate.cert.pem',other)
            self.assertEqual(self.post(c,D+'/activate',q,'mixed-ca',status=409)['reason_code'],'UNTRUSTED_ISSUER')
            self.assertEqual(self.get(c,D+'/device')['device']['object_id'],self.lid)

    def test_I11_before_send_recovery_then_new_explicit_request(self):
        with self.server(tls=False) as (c,_,_):
            self.register(c);o=self.renew(c);r=self.apply(c,o,fault='BEFORE_SEND')
            self.assertEqual(r['state'],'FAILED');self.assertEqual(self.get(c,D+'/device')['device']['object_id'],self.lid)
            self.assertEqual(self.count_dut(),2)
            # A confirmed failed effect is terminal. A new, explicit operation
            # (not replaying the terminal effect) may issue a fresh generation.
            o2=self.renew(c,key='new-renew');self.assertNotEqual(o['op_id'],o2['op_id'])
            self.assertEqual(self.apply(c,o2,key='new-apply')['state'],'SUCCEEDED');self.assertEqual(self.count_dut(),3)

    def test_I12_lifecycle_missing_db_does_not_disable_normal_fault(self):
        with self.server(tls=False) as (c,_,_):self.register(c);self.get(c,LC+'/ready')
        original=self.lcdb.read_bytes();self.lcdb.rename(self.lcdb.with_suffix('.held'))
        with self.server(tls=False) as (c,_,_):
            self.get(c,LC+'/ready',status=503);self.request(c,'GET','/ready',actor=None);self.request(c,'GET','/fault-catalog',actor='exporter')
            self.assertFalse(self.lcdb.exists());self.assertEqual(self.lcdb.with_suffix('.held').read_bytes(),original)
