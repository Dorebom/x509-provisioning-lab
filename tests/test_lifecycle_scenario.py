"""WS-05 public transport contracts, bounded recipes and persistent evidence."""
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, redirect_stdout
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from x509_provisioning_lab.lifecycle.gateway import LifecycleGateway
from x509_provisioning_lab.lifecycle.store import LifecycleStore, LEGACY_DDL, ADDITIONAL_DDL, RENEWAL_DDL, EFFECT_DDL
from x509_provisioning_lab.lifecycle.scope import LifecycleScope
from x509_provisioning_lab.lifecycle.public import PublicLifecycle, call_id
from x509_provisioning_lab.lifecycle.scenario import ScenarioLab
from x509_provisioning_lab.lifecycle.recovery import SimulatedTransport
from x509_provisioning_lab.v2.api import Access,create_app
from x509_provisioning_lab.v2 import pki,launcher
from x509_provisioning_lab.v2.models import LabCreate,RootCreate,IssuerCreate,Issue,Renew,Revoke
from x509_provisioning_lab.v2.service import Service,Secrets
from x509_provisioning_lab.v2.store import Store
from x509_provisioning_lab.v2.errors import LabError

ROOT=Path(__file__).resolve().parents[1]
ADMIN='A'*40; OP='B'*40; OTHER='C'*40; NORMAL='D'*40; FAULT='E'*40; PRIVATE='F'*40
PW=Secrets(b'fixture-root-password',b'fixture-issuer-password',b'fixture-leaf-password')
PREFIX='/api/v1/lifecycle/labs/lab'; TARGET='/targets/leaf/dut'; CA='/targets/issuer/ca-a'

def access():
    def row(t,a,lab,lc=False,fault=False,private=False):return dict(token=t,actor=a,labs=[lab],lifecycle_access=lc,fault_access=fault,private_export=private)
    return Access(ADMIN,[row(OP,'operator','lab',True),row(OTHER,'other','other',True),row(NORMAL,'normal','lab'),row(FAULT,'fault','lab',fault=True),row(PRIVATE,'private','lab',private=True)])

class ScenarioTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.art=Path(tmp.name)/'artifacts';self.art.mkdir()
        self.normal=Service(Store(self.art/'v2-repository'),PW);self.normal.create_lab(LabCreate(lab_id='lab'));self.normal.create_lab(LabCreate(lab_id='other'))
        self.normal.create_root('lab',RootCreate(validity_seconds=86400));self.ca=self.normal.create_issuer('lab',IssuerCreate(issuer_id='ca-a',validity_seconds=7200))
        self.leaf=self.normal.issue('lab',Issue(subject_id='dut',issuer_id='ca-a',kind='dut',validity_seconds=1800));self.lid=self.leaf['certificate_set_id']
        self.peer=self.normal.issue('lab',Issue(subject_id='peer',issuer_id='ca-a',kind='peer',validity_seconds=1800));self.cid=self.ca['id']
        self.reopen()
        self.ok(self.post(CA+'/register',{'object_id':self.cid,'expected_revision':0},'ca',ADMIN))
        self.ok(self.post(TARGET+'/register',{'object_id':self.lid,'expected_revision':0,'simulated':True},'register'))
        self.db=self.art/'lifecycle-repository'/'lifecycle.sqlite3'
    def reopen(self,**kw):
        if hasattr(self,'c'):self.c.close()
        self.app=create_app(self.normal,access(),lifecycle_mode=True,**kw);self.c=TestClient(self.app);self.addCleanup(self.c.close)
    def headers(self,token=OP,key=None):return {'Authorization':'Bearer '+token,**({'Idempotency-Key':key} if key is not None else {})}
    def post(self,path,body,key,token=OP):return self.c.post(PREFIX+path,json=body,headers=self.headers(token,key))
    def get(self,path,token=OP):return self.ok(self.c.get(PREFIX+path,headers=self.headers(token)))
    def ok(self,r):self.assertLess(r.status_code,300,r.text);return r.json()
    def fail_code(self,r,code,status=409):self.assertEqual(r.status_code,status,r.text);self.assertEqual(r.json()['reason_code'],code)
    def status(self,clock=None,target=TARGET):return self.get(target+('?clock_id='+clock if clock else ''))
    def pins(self,clock=None,target=TARGET):
        v=self.status(clock,target);return dict(expected_revision=v['revision'],expected_snapshot=v['observed_snapshot_sha256'],clock_id=clock)
    def renewal(self,clock=None,**kw):return dict(**self.pins(clock),renewal={'issuer_id':'ca-a',**kw})
    def renew(self,key='renew',**kw):return self.ok(self.post(TARGET+'/renewals',self.renewal(**kw),key))
    def effect(self,o,**kw):return dict(**self.pins(o['clock_id']),candidate_id=o['result_id'],expected_op_revision=o['revision'],**kw)
    def apply(self,o,key='apply',**kw):return self.ok(self.post(TARGET+'/activate',self.effect(o,**kw),key))
    def op(self,o):return self.get('/operations/'+o['op_id'])
    def recipe(self,steps=None,kind='leaf',logical='dut'):
        return dict(kind=kind,logical=logical,steps=steps or [dict(action='renew',renewal={'issuer_id':'ca-a'},expect={'state':'STAGED','confirmed':'INITIAL'}),dict(action='activate',fault='AFTER_COMMIT',expect={'state':'UNKNOWN','confirmed':'INITIAL'}),dict(action='reconcile',expect={'state':'SUCCEEDED','confirmed':'LATEST'}),dict(action='rollback',expect={'state':'ROLLED_BACK','confirmed':'INITIAL'})])
    def scenario(self,recipe=None,key='scenario'):return self.ok(self.post('/scenarios',recipe or self.recipe(),key))
    def start(self,sc,key='run',clock=None):
        pins=self.pins(clock)
        if clock:pins['expected_clock_revision']=self.get('/clocks/'+clock)['revision']
        return self.ok(self.post('/scenarios/'+sc['scenario_id']+'/runs',pins,key))
    def advance(self,run,n,key=None,seconds=0,token=OP):return self.post('/runs/'+run['run_id']+'/advance',dict(expected_revision=n,seconds=seconds),key or 'advance-'+str(n),token)
    def report(self,run):return self.get('/runs/'+run['run_id'])
    def test_openapi_and_ready(self):
        self.assertIn('/api/v1/lifecycle/labs/{lab}/scenarios/{id}/runs',self.app.openapi()['paths']);self.assertEqual(self.get('/ready')['schema'],5);self.assertTrue(self.get('/ready')['execution_available'])
    def test_missing_disabled_and_independent_permissions(self):
        self.assertEqual(self.c.get(PREFIX+TARGET).status_code,401)
        for token in (NORMAL,FAULT,PRIVATE):self.assertEqual(self.c.get(PREFIX+TARGET,headers=self.headers(token)).status_code,403)
        with TestClient(create_app(self.normal,access(),lifecycle_mode=False)) as c:self.fail_code(c.get(PREFIX+TARGET,headers=self.headers(ADMIN)),'LC_DISABLED',403)
        self.assertEqual(self.c.get('/api/v1/fault-catalog',headers=self.headers(OP)).status_code,403)
    def test_cross_lab_lookup_and_ca_permission(self):
        self.assertEqual(self.c.get(PREFIX+TARGET,headers=self.headers(OTHER)).status_code,404)
        self.assertEqual(self.post(CA+'/renewals',{'renewal':{}},'ca-denied').status_code,403)
        self.assertEqual(self.c.put(PREFIX+CA+'/policy',json={},headers=self.headers(OP,'ca-policy')).status_code,403)
    def test_simulated_declaration_strict_and_device_persisted(self):
        peer='/targets/leaf/peer';q={'object_id':self.peer['certificate_set_id'],'expected_revision':0}
        self.fail_code(self.post(peer+'/register',q,'peer-missing'),'LC_OBSERVATION_REQUIRED')
        self.assertEqual(self.post(peer+'/register',{**q,'simulated':1},'peer-int').status_code,422)
        self.ok(self.post(peer+'/register',{**q,'simulated':True},'peer-valid'));self.reopen()
        d=self.get(peer+'/device');self.assertEqual(d['device']['object_id'],q['object_id']);self.assertEqual(d['observation_mode'],'SIMULATED')
    def test_target_snapshot_and_pinned_root(self):
        s=self.status();self.assertEqual(s['confirmed_id'],self.lid);self.assertEqual(s['validity'][self.lid]['components'][0]['state'],'VALID');self.assertEqual(self.get('/root')['components'][0]['kind'],'root')
    def test_strict_body_and_duplicate_key(self):
        for raw in (b'{"kind":"leaf","kind":"issuer"}',b'{"x":NaN}',b'[]',b'{'):
            r=self.c.post(PREFIX+'/scenarios',content=raw,headers={**self.headers(OP,'bad-json'),'Content-Type':'application/json'});self.assertEqual(r.status_code,422,r.text)
        self.assertEqual(self.post(TARGET+'/renewals',{**self.renewal(),'actor':'admin'},'bad-actor').status_code,422)
    def test_bounded_body_chunked(self):
        r=self.c.post(PREFIX+'/scenarios',content=iter([b'{"x":"',b'a'*(256*1024),b'"}']),headers={**self.headers(OP,'big'),'Content-Type':'application/json'});self.fail_code(r,'LC_REQUEST_TOO_LARGE',413)
    def test_idempotency_header_and_query_strict(self):
        for key in (None,'','x'*129,'bad key'):self.assertEqual(self.post('/scenarios',self.recipe(),key).status_code,422)
        r=self.c.post(PREFIX+'/scenarios',json=self.recipe(),headers=[('Authorization','Bearer '+OP),('Idempotency-Key','k1'),('Idempotency-Key','k2')]);self.assertEqual(r.status_code,422)
        self.assertEqual(self.c.get(PREFIX+TARGET+'?clock_id=x&clock_id=y',headers=self.headers()).status_code,422)
        self.assertEqual(self.c.get(PREFIX+TARGET+'?actor=admin',headers=self.headers()).status_code,422)
    def test_idempotency_replay_changed_body_or_action(self):
        q=self.renewal();r=self.ok(self.post(TARGET+'/renewals',q,'renew'));self.reopen();self.assertEqual(self.ok(self.post(TARGET+'/renewals',q,'renew')),r)
        self.fail_code(self.post(TARGET+'/renewals',{**q,'renewal':{'issuer_id':'ca-a','key_mode':'reuse'}},'renew'),'LC_CONFLICT')
        self.fail_code(self.post('/scenarios',self.recipe(),'renew'),'LC_CONFLICT')
        self.assertEqual(len(self.get(TARGET+'/operations')['items']),1)
    def test_operation_and_events_no_internal_idempotency(self):
        o=self.renew();self.assertNotIn('normal_idem',o);self.assertNotIn('request_hash',self.op(o));e=self.get('/operations/'+o['op_id']+'/events?limit=1');self.assertEqual(len(e['items']),1);self.assertIsNotNone(e['next_after']);self.assertEqual(self.get('/operations/'+o['op_id']+'/events?after='+str(e['next_after']))['items'][0]['op_id'],o['op_id'])
    def test_apply_replay_and_fencing(self):
        o=self.renew();q=self.effect(o,fault='AFTER_COMMIT');r=self.ok(self.post(TARGET+'/activate',q,'apply'));self.assertEqual(r['state'],'UNKNOWN');self.assertEqual(self.get(TARGET+'/device')['device']['object_id'],o['result_id']);self.reopen();self.assertEqual(self.ok(self.post(TARGET+'/activate',q,'apply')),r);self.assertEqual(self.status()['fence'],1)
        rec=self.ok(self.post('/operations/'+o['op_id']+'/reconcile',{'expected_op_revision':r['revision']},'reconcile'));self.assertEqual(rec['state'],'SUCCEEDED');self.assertEqual(self.ok(self.post(TARGET+'/activate',q,'apply')),r)
    def test_stale_revision_rejected(self):
        o=self.renew();r=self.apply(o,fault='AFTER_COMMIT');self.fail_code(self.post('/operations/'+o['op_id']+'/reconcile',{'expected_op_revision':o['revision']},'stale'),'LC_CONFLICT');self.assertEqual(self.op(o)['revision'],r['revision'])
    def test_step_cannot_create_or_change_renewal(self):
        q=self.renewal();o=self.ok(self.post(TARGET+'/renewals',q,'renew'));path='/operations/'+o['op_id']+'/step';req={'original_key':'missing','expected_op_revision':o['revision'],'request':q};self.fail_code(self.post(path,req,'step-missing'),'LC_CONFLICT');req['original_key']='renew';req['request']={**q,'renewal':{'issuer_id':'ca-a','key_mode':'reuse'}};self.fail_code(self.post(path,req,'step-changed'),'LC_CONFLICT');self.assertEqual(self.op(o)['result_id'],o['result_id'])
    def test_explicit_retry_same_operation(self):
        q=self.renewal();old=self.normal.secrets;self.normal.secrets=Secrets(old.root,None,old.leaf)
        try:o=self.ok(self.post(TARGET+'/renewals',q,'renew'))
        finally:self.normal.secrets=old
        self.assertEqual(o['state'],'RETRY_WAIT');self.assertEqual(self.ok(self.post(TARGET+'/renewals',q,'renew')),o)
        # Use a future trusted real clock in the renewal module only to exercise retry delay.
        from datetime import timedelta
        original=pki.now
        with patch('x509_provisioning_lab.lifecycle.renewal.pki.now',side_effect=lambda:original()+timedelta(seconds=6)):
            r=self.ok(self.post('/operations/'+o['op_id']+'/step',{'original_key':'renew','expected_op_revision':o['revision'],'request':q},'step'))
        self.assertEqual(r['op_id'],o['op_id']);self.assertEqual(r['state'],'STAGED');self.assertEqual(r['dispatches'],2)
    def test_public_rollback(self):
        o=self.renew();self.apply(o);q={**self.pins(),'object_id':self.lid};r=self.ok(self.post(TARGET+'/rollbacks',q,'rollback'));self.assertEqual(r['state'],'ROLLED_BACK');self.assertEqual(self.status()['confirmed_id'],self.lid);self.assertEqual(self.ok(self.post(TARGET+'/rollbacks',q,'rollback')),r)
    def test_external_csr_and_trusted_signer(self):
        key=pki.new_key();csr=pki.make_csr(key,pki.subject_name('dut'),pki.sans_to_x509(self.leaf['san']));pem=csr.public_bytes(serialization.Encoding.PEM).decode()
        o=self.renew(key_mode='csr',csr_pem=pem);self.fail_code(self.post(TARGET+'/activate',self.effect(o),'no-signer'),'KEY_NOT_AVAILABLE')
        self.reopen(lifecycle_signer=lambda t,i,m:key.sign(m,ec.ECDSA(hashes.SHA256())))
        self.assertEqual(self.apply(o,key='with-signer')['state'],'SUCCEEDED');self.assertFalse(self.normal.get_set(o['result_id'])['key_exportable']);self.assertNotIn(pem.encode(),self.db.read_bytes())
        r=self.ok(self.post(TARGET+'/rollbacks',{**self.pins(),'object_id':self.lid},'rollback'));self.assertEqual(r['state'],'ROLLED_BACK')
    def test_recovery_requires_admin_and_abandon_offline_only(self):
        q={**self.renewal(key_mode='new'),'recovery':True};self.assertEqual(self.post(TARGET+'/renewals',q,'rec').status_code,403)
        self.assertNotIn('/api/v1/lifecycle/labs/{lab}/operations/{id}/abandon',self.app.openapi()['paths'])
    def test_clock_mutation_and_replay(self):
        q=dict(run_id='clock',evaluation_at=pki.iso(pki.now()),dedicated_lab=True);a=self.ok(self.post('/clocks',q,'clock'));self.assertEqual(self.ok(self.post('/clocks',q,'clock')),a)
        b=self.ok(self.post('/clocks/clock/advance',{'seconds':5,'expected_revision':0},'advance'));self.assertEqual(b['revision'],1);self.assertEqual(self.get('/clocks/clock')['revision'],1);self.fail_code(self.post('/clocks/clock/advance',{'seconds':5,'expected_revision':0},'stale'),'LC_CONFLICT')
    def test_scenario_validate_limits_and_no_payloads(self):
        for steps in ([],[{'action':'status','expect':{'health':'CONFIRMED'}}]*101,[{'action':'renew','renewal':{'issuer_id':'ca-a','csr_pem':'bad'},'expect':{'state':'STAGED'}}],[{'action':'status','fault':'BEFORE_SEND','expect':{'health':'CONFIRMED'}}],[{'action':'status','expect':{}}]):
            self.assertEqual(self.post('/scenarios',self.recipe(steps) if steps else {'kind':'leaf','logical':'dut','steps':[]},'bad').status_code,422)
    def test_scenario_immutable_and_paged(self):
        sc=self.scenario();self.assertEqual(self.scenario(),sc);self.scenario(key='sc2');page=self.get('/scenarios?limit=1');self.assertEqual(len(page['items']),1);self.assertEqual(len(self.get('/scenarios?after='+page['next_after'])['items']),1)
        with closing(sqlite3.connect(self.db)) as c,self.assertRaises(sqlite3.DatabaseError):c.execute('UPDATE lifecycle_scenarios SET recipe=recipe')
    def test_full_scenario_failure_reconcile_rollback(self):
        sc=self.scenario();r=self.start(sc);self.assertEqual(r['verdict'],'NOT_COMPLETE');self.assertTrue(all(x['verdict']=='NOT_RUN' for x in r['steps']))
        for i in range(4):r=self.ok(self.advance(r,i));self.assertEqual(r['steps'][i]['verdict'],'PASS');self.reopen()
        self.assertEqual(r['verdict'],'PASS');self.assertEqual(self.report(r),r);self.assertEqual(self.status()['confirmed_id'],self.lid);self.assertEqual(r['steps'][2]['actual']['proof_of_possession'],'VERIFIED_SIMULATED');self.assertIsNotNone(r['steps'][2]['actual']['confirmation_evidence']);self.get('/ready')
        self.assertEqual(self.get('/scenarios/'+sc['scenario_id']+'/runs')['items'][0]['run_id'],r['run_id'])
    def test_expected_mismatch_stops_next_step(self):
        sc=self.scenario(self.recipe([{'action':'status','expect':{'health':'BLOCKED'}},{'action':'status','expect':{'health':'CONFIRMED'}}]));r=self.start(sc);r=self.ok(self.advance(r,0));self.assertEqual(r['verdict'],'FAIL');self.assertEqual(r['steps'][1]['verdict'],'NOT_RUN');self.fail_code(self.advance(r,1),'LC_CONFLICT')
    def test_scenario_clock_advance_requires_exact_seconds(self):
        self.ok(self.post('/clocks',dict(run_id='clock',evaluation_at=pki.iso(pki.now()),dedicated_lab=True),'clock'));sc=self.scenario(self.recipe([{'action':'clock','seconds':2000,'expect':{'health':'BLOCKED'}},{'action':'status','expect':{'health':'BLOCKED'}}]));r=self.start(sc,clock='clock')
        self.fail_code(self.advance(r,0,seconds=1,key='wrong'),'INVALID_REQUEST',422);r=self.ok(self.advance(r,0,seconds=2000));self.assertEqual(r['steps'][0]['verdict'],'PASS');self.assertEqual(self.ok(self.advance(r,1))['verdict'],'PASS')
    def test_run_drift_blocks_execution(self):
        r=self.start(self.scenario());self.normal.renew(self.lid,Renew());self.fail_code(self.advance(r,0),'LC_RECONCILE_REQUIRED');self.assertEqual(self.report(r)['steps'][0]['verdict'],'NOT_RUN')
    def test_run_owner_and_cross_lab(self):
        r=self.start(self.scenario());self.assertEqual(self.advance(r,0,token=ADMIN).status_code,403);self.assertEqual(self.c.get(PREFIX+'/runs/'+r['run_id'],headers=self.headers(OTHER)).status_code,404)
    def test_run_advance_replay_and_parallel(self):
        r=self.start(self.scenario());
        with ThreadPoolExecutor(max_workers=2) as pool:responses=list(pool.map(lambda k:self.advance(r,0,key=k),['first','second']))
        self.assertEqual(sorted(x.status_code for x in responses),[200,409])
        winner='first' if responses[0].status_code==200 else 'second'
        report=self.ok(responses[0] if winner=='first' else responses[1])
        self.assert_renewal_step(report)
        self.assertEqual(self.ok(self.advance(r,0,key=winner)),report)
        self.assertEqual(len(self.get(TARGET+'/operations')['items']),1)

    def assert_renewal_step(self,report):
        step=report['steps'][0];actual=step.get('actual') or {}
        # Log only bounded public state/error codes, not the full request,
        # credentials, environment, or arbitrary exception contents.
        diagnostic={k:actual.get(k) for k in ('state','error_code','health','reason')}
        diagnostic.update(step_verdict=step['verdict'],run_verdict=report['verdict'])
        self.assertEqual(step['verdict'],'PASS',diagnostic)
        self.assertEqual(actual.get('error_code'),None,diagnostic)
        self.assertEqual(actual.get('state'),'STAGED',diagnostic)
        self.assertIsNotNone(actual.get('op_id'),diagnostic)
        self.assertEqual(report['steps'][1]['verdict'],'NOT_RUN',diagnostic)

    def test_journal_disappearance_during_scenario_renewal(self):
        # Hold a real SQLite writer while renewal starts, then force rollback
        # exactly at the sidecar inspection boundary. This reproduces the
        # previous 200/409 + zero-operation outcome without timing sleeps.
        from x509_provisioning_lab.lifecycle import store
        from x509_provisioning_lab.lifecycle.renewal import RenewalEngine
        r=self.start(self.scenario());journal=Path(str(self.db)+'-journal')
        original_prepare=RenewalEngine._prepare;original_regular=store._regular
        observed=[];db=self.db;test=self
        def prepare(engine,*args,**kwargs):
            owner=threading.get_ident()
            with closing(sqlite3.connect(db,isolation_level=None,timeout=30)) as writer:
                test.assertEqual(writer.execute('PRAGMA journal_mode=DELETE').fetchone()[0].lower(),'delete')
                writer.execute('BEGIN IMMEDIATE');writer.execute('UPDATE policies SET revision=revision+1')
                test.assertTrue(journal.is_file())
                def inspect(path,*a,**kw):
                    if path==journal and threading.get_ident()==owner and not observed:
                        test.assertTrue(journal.is_file());writer.rollback();test.assertFalse(journal.exists());observed.append(True)
                    return original_regular(path,*a,**kw)
                with patch.object(store,'_regular',inspect):
                    return original_prepare(engine,*args,**kwargs)
        with patch.object(RenewalEngine,'_prepare',prepare):
            response=self.advance(r,0,key='first')
        self.assertEqual(observed,[True])
        report=self.ok(response)
        self.assert_renewal_step(report)
        self.assertEqual(self.advance(r,0,key='second').status_code,409)
        self.assertEqual(self.ok(self.advance(r,0,key='first')),report)
        ops=self.get(TARGET+'/operations')['items'];self.assertEqual(len(ops),1)
        self.assertEqual(ops[0]['op_id'],report['steps'][0]['actual']['op_id'])
        self.assertEqual(self.status()['confirmed_id'],self.lid)
    def test_process_exit_during_scenario_step(self):
        # Execute first step, then actually exit after simulated apply commit.
        r=self.start(self.scenario());r=self.ok(self.advance(r,0));script=r'''
import os,sys
from pathlib import Path
from x509_provisioning_lab.v2.service import Service,Secrets
from x509_provisioning_lab.v2.store import Store
from x509_provisioning_lab.lifecycle.gateway import LifecycleGateway
from x509_provisioning_lab.lifecycle.public import PublicLifecycle
from x509_provisioning_lab.lifecycle.scope import LifecycleScope
from x509_provisioning_lab.lifecycle.scenario import ScenarioLab,RunAdvance
from x509_provisioning_lab.lifecycle.recovery import SimulatedTransport
s=Service(Store(Path(sys.argv[1])/'v2-repository'),Secrets(b'fixture-root-password',b'fixture-issuer-password',b'fixture-leaf-password'))
g=LifecycleGateway(s,enabled=True);p=PublicLifecycle(g,LifecycleScope('operator',labs=frozenset({'lab'}),lifecycle_access=True),'lab')
original=SimulatedTransport.deliver
def stop(self,t,step):
    original(self,t,step);os._exit(91)
SimulatedTransport.deliver=stop
ScenarioLab(p).advance(sys.argv[2],RunAdvance(expected_revision=1),'crashed')
'''
        env=os.environ.copy();env['PYTHONPATH']=str(ROOT/'src');child=subprocess.run([sys.executable,'-c',script,str(self.art),r['run_id']],env=env,capture_output=True,timeout=60);self.assertEqual(child.returncode,91,child.stderr.decode(errors='replace'));self.reopen();r=self.report(r);self.assertEqual(r['verdict'],'UNKNOWN');self.assertEqual(r['steps'][1]['verdict'],'UNKNOWN');self.assertEqual(r['steps'][2]['verdict'],'NOT_RUN');self.fail_code(self.advance(r,1,key='crashed'),'LC_UNKNOWN');self.fail_code(self.advance(r,1,key='new'),'LC_CONFLICT');self.get('/ready');o=self.get(TARGET+'/operations')['items'][0];result=self.ok(self.post('/operations/'+o['op_id']+'/reconcile',{'expected_op_revision':o['revision']},'manual'));self.assertEqual(result['state'],'SUCCEEDED');self.assertEqual(self.report(r)['verdict'],'UNKNOWN')
    def test_cli_shared_db_and_json_contract(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'recipe.json';p.write_text(json.dumps(self.recipe()),encoding='utf-8')
            with patch.object(launcher,'repository',return_value=self.normal.store),patch.object(Secrets,'from_env',return_value=PW),patch.dict(os.environ,{'X509LAB_ENABLE_LIFECYCLE':'1'}),redirect_stdout(io.StringIO()) as out:
                self.assertEqual(launcher.main(['lifecycle','scenario-create','--lab','lab','--idempotency-key','local-scenario','--json-file',str(p)]),0)
            result=json.loads(out.getvalue())['result'];self.assertEqual(self.get('/scenarios/'+result['scenario_id']),result)
    def test_no_secret_in_public_journal(self):
        q=self.renewal();k='unique-idempotency-secret-123';o=self.ok(self.post(TARGET+'/renewals',q,k));self.apply(o);raw=self.db.read_bytes();self.assertNotIn(k.encode(),raw);self.assertNotIn(OP.encode(),raw);self.assertNotIn(PW.leaf,raw);self.assertNotIn('normal_idem',json.dumps(self.op(o)))

class MigrationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.art=Path(tmp.name);self.base=self.art/'lifecycle-repository';self.base.mkdir();self.db=self.base/'lifecycle.sqlite3'
        with closing(sqlite3.connect(self.db)) as c,c:
            for sql in LEGACY_DDL+ADDITIONAL_DDL+RENEWAL_DDL+EFFECT_DDL:c.execute(sql)
            c.execute('PRAGMA user_version=4')
    def test_schema4_migrates(self):
        self.assertEqual(LifecycleStore(self.art).check_integrity()['schema'],5)
    def test_schema4_corruption_rejected_without_rewrite(self):
        with closing(sqlite3.connect(self.db)) as c,c:c.execute('DROP TRIGGER effect_steps_no_delete')
        before=self.db.read_bytes()
        with self.assertRaises(LabError):LifecycleStore(self.art)
        self.assertEqual(self.db.read_bytes(),before)
    def test_schema4_migration_failure_atomic(self):
        from x509_provisioning_lab.lifecycle import store
        with patch.object(store,'SCENARIO_DDL',store.SCENARIO_DDL+('INVALID SQL',)):
            with self.assertRaises(LabError):LifecycleStore(self.art)
        with closing(sqlite3.connect(self.db)) as c:self.assertEqual(c.execute('PRAGMA user_version').fetchone()[0],4);self.assertIsNone(c.execute("SELECT name FROM sqlite_master WHERE name='public_calls'").fetchone())
