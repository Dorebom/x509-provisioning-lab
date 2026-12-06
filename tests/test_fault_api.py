"""WS-04 acceptance: real service + HTTP transport + raw ZIP verification."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import base64
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from fastapi.testclient import TestClient
from x509_provisioning_lab.v2 import pki
from x509_provisioning_lab.v2.api import Access,create_app
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.models import LabCreate,RootCreate,IssuerCreate,Issue,Renew
from x509_provisioning_lab.v2.service import Service,Secrets
from x509_provisioning_lab.v2.store import Store,digest
from x509_provisioning_lab.fault.catalog import FAULT_TYPES
from x509_provisioning_lab.fault.generator import CORRUPT_KEY
from x509_provisioning_lab.fault.store import FaultLimits

# These values are disposable test fixtures, never deployment credentials.
PW=Secrets(b'ws04-root-testing-only',b'ws04-intermediate-testing-only',b'ws04-leaf-testing-only')
ADMIN='A'*40; OP='F'*40; PRIVATE='P'*40; NORMAL='N'*40; OTHER='O'*40; KEY_ONLY='K'*40
PREFIX='/api/v1'

def token(value):return {'Authorization':'Bearer '+value} if value else {}

def access():
    return Access(ADMIN,[
        {'token':OP,'actor':'operator','labs':['lab'],'private_export':False,'fault_access':True},
        {'token':PRIVATE,'actor':'exporter','labs':['lab'],'private_export':True,'fault_access':True},
        {'token':NORMAL,'actor':'normal','labs':['lab'],'private_export':False},
        {'token':KEY_ONLY,'actor':'key-only','labs':['lab'],'private_export':True},
        {'token':OTHER,'actor':'other','labs':['other'],'private_export':True,'fault_access':True},
    ])

class FaultAPITests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='x509-ws04-');self.addCleanup(self.tmp.cleanup)
        self.artifacts=Path(self.tmp.name)/'artifacts';self.artifacts.mkdir()
        self.normal=Store(self.artifacts/'v2-repository');self.n=Service(self.normal,PW)
        self.n.create_lab(LabCreate(lab_id='lab'))
        self.n.create_root('lab',RootCreate(backdate_seconds=3600))
        self.a=self.n.create_issuer('lab',IssuerCreate(issuer_id='ca-a',backdate_seconds=3600))
        self.b=self.n.create_issuer('lab',IssuerCreate(issuer_id='ca-b',backdate_seconds=3600))
        self.dut=self.n.issue('lab',Issue(subject_id='dut',issuer_id='ca-a',kind='dut',backdate_seconds=600))
        self.peer=self.n.issue('lab',Issue(subject_id='peer',issuer_id='ca-b',kind='peer',role='server',san=[{'type':'DNS','value':'peer.lab.test'}],backdate_seconds=600))
        self.t=pki.iso(pki.now());self.db=self.artifacts/'fault-repository'/'fault.sqlite3'
    def client(self,enabled=True,limits=None):
        c=TestClient(create_app(self.n,access(),fault_mode=enabled,fault_limits=limits),raise_server_exceptions=False)
        c.__enter__();self.addCleanup(c.__exit__,None,None,None);return c
    def req(self,c,method,path,status=200,actor=OP,body=None,idem=None,**kw):
        headers=token(actor)
        if idem is not None:headers['Idempotency-Key']=idem
        if body is not None:kw['json']=body
        r=c.request(method,PREFIX+path,headers=headers,**kw)
        self.assertEqual(r.status_code,status,r.text[:500] if r.status_code!=status else '')
        self.assertEqual(r.headers.get('Cache-Control'),'no-store');self.assertEqual(r.headers.get('X-Content-Type-Options'),'nosniff')
        return r
    def error(self,c,method,path,status,code,**kw):
        r=self.req(c,method,path,status,**kw);self.assertEqual(r.json()['reason_code'],code,r.json());return r
    def recipe(self,f='missing_intermediate',side='peer',fmt='pem',**kw):
        data={'name':'ws04-test','dut_set_id':self.dut['certificate_set_id'],'peer_set_id':self.peer['certificate_set_id'],'target':side,'fault_type':f,'artifact_format':fmt,'reference_time':{'mode':'fixed','at':self.t}}
        if f=='wrong_intermediate':data['parameters']={'replacement_issuer_object_id':self.a['id'] if side=='peer' else self.b['id']}
        if f=='wrong_eku':data['parameters']={'verify_purpose':'server' if side=='peer' else 'client'}
        if f=='san_mismatch':data['reference_identity']={'type':'DNS','value':'peer.lab.test'}
        data.update(kw);return data
    def scenario(self,c,body=None,idem=None,actor=OP):return self.req(c,'POST','/labs/lab/fault-scenarios',201,actor=actor,body=self.recipe() if body is None else body,idem=idem).json()
    def run_fixture(self,c,sc,idem=None,actor=OP):return self.req(c,'POST','/fault-scenarios/'+sc['scenario_id']+'/runs',201,actor=actor,body={},idem=idem).json()
    def fixture(self,c,f='missing_intermediate',side='peer',fmt='pem',**kw):return self.run_fixture(c,self.scenario(c,self.recipe(f,side,fmt,**kw)))
    def path(self,m):return '/fault-runs/'+m['fault_run_id']
    def archive(self,r):
        self.assertEqual(r.headers['content-type'],'application/zip')
        with zipfile.ZipFile(io.BytesIO(r.content)) as z:
            self.assertIsNone(z.testzip());self.assertEqual(len(z.namelist()),len(set(z.namelist())))
            self.assertTrue(all('/' not in n and '\\' not in n for n in z.namelist()))
            files={n:z.read(n) for n in z.namelist()}
        m=json.loads(files.pop('manifest.json'));self.assertEqual(m['artifact_sha256'],{n:digest(v) for n,v in files.items()})
        self.assertTrue(all(not n.startswith(('dut.','peer.','evidence-','fault-key','ca.key')) for n in files));return m,files
    def snapshot(self):
        with closing(sqlite3.connect(self.normal.db)) as c:rows={t:c.execute('SELECT * FROM '+t+' ORDER BY rowid').fetchall() for t in ('labs','objects','idempotency','audit')}
        return rows,{p.relative_to(self.normal.objects).as_posix():digest(p.read_bytes()) for p in self.normal.objects.rglob('*') if p.is_file()}
    def counts(self):
        with closing(sqlite3.connect(self.db)) as c:return tuple(c.execute('SELECT count(*) FROM '+t).fetchone()[0] for t in ('scenarios','runs','idempotency','audit'))
    def test_01_disabled_no_store_and_auth_order(self):
        c=self.client(False);self.error(c,'GET','/fault-catalog',401,'UNAUTHORIZED',actor=None);self.error(c,'POST','/labs/lab/fault-scenarios',403,'FAULT_MODE_DISABLED',actor=ADMIN,content=b'broken json');self.error(c,'GET','/fault-catalog',403,'FAULT_MODE_DISABLED',actor=OP);self.assertFalse(self.db.parent.exists());self.req(c,'GET','/ready',actor=None)
    def test_02_old_token_config_and_strict_permission(self):
        a=access();self.assertFalse(a.authenticate(NORMAL).fault_access);self.assertTrue(a.authenticate(OP).fault_access);self.assertTrue(a.authenticate(ADMIN).admin)
        entry={'token':'Z'*40,'actor':'test','labs':['lab'],'private_export':False}
        for value in ('true',1,None,[],'false'):
            with self.subTest(value=value),self.assertRaises(LabError):Access(ADMIN,[{**entry,'fault_access':value}])
        with self.assertRaises(LabError):Access(ADMIN,[{**entry,'extra':True}])
    def test_03_catalog_and_admin_ready(self):
        c=self.client();m=self.req(c,'GET','/fault-catalog').json();self.assertEqual({e['fault_type'] for e in m['entries']},set(FAULT_TYPES));self.assertTrue(m['generator_available']);self.error(c,'GET','/fault-ready',403,'FORBIDDEN');self.assertTrue(self.req(c,'GET','/fault-ready',actor=ADMIN).json()['generator_available'])
        for actor in (NORMAL,KEY_ONLY):self.error(c,'GET','/fault-catalog',403,'FORBIDDEN',actor=actor)
    def test_04_openapi_docs_and_existing_api(self):
        c=self.client();spec=c.get('/openapi.json').json();paths=spec['paths'];self.assertEqual(sum(len([m for m in v if m in ('get','post')]) for k,v in paths.items() if 'fault-' in k),12)
        self.assertTrue(all(op.get('security') for k,v in paths.items() if 'fault-' in k for method,op in v.items() if method in ('get','post')));self.assertEqual(c.get('/docs').status_code,200)
        self.req(c,'GET','/certificate-sets/'+self.dut['certificate_set_id'],actor=NORMAL)
        self.req(c,'POST','/certificate-sets/'+self.dut['certificate_set_id']+'/verify',body={},actor=NORMAL)
    def test_05_scenario_revision_and_pagination(self):
        c=self.client();a=self.scenario(c,idem='a');b=self.scenario(c,self.recipe(name='new revision',revision_of=a['scenario_id']),idem='b');self.assertEqual(self.req(c,'GET','/fault-scenarios/'+a['scenario_id']).json(),a);self.assertEqual(b['recipe']['revision_of'],a['scenario_id']);seen=[];after=None
        while True:
            q='?limit=1'+('&after='+after if after else '');p=self.req(c,'GET','/labs/lab/fault-scenarios'+q).json();seen.extend(x['scenario_id'] for x in p['items']);after=p['next_after']
            if after is None:break
        self.assertEqual(seen,sorted([a['scenario_id'],b['scenario_id']]))
    def test_06_run_repeat_and_inspect(self):
        c=self.client();s=self.scenario(c);a=self.run_fixture(c,s,'once');b=self.run_fixture(c,s,'once');self.assertEqual(a,b);self.assertEqual(a['status'],'FIXTURE_READY');self.assertFalse(a['inspection']['dut_test_performed']);self.assertEqual(self.req(c,'GET',self.path(a)).json(),a);self.assertEqual(self.req(c,'POST',self.path(a)+'/inspect',body={}).json(),a['inspection']);new=self.run_fixture(c,s,'twice');self.assertNotEqual(a['fault_run_id'],new['fault_run_id']);self.assertEqual(a['reference_at'],new['reference_at']);p=self.req(c,'GET','/fault-scenarios/'+s['scenario_id']+'/runs?limit=1').json();self.assertEqual(len(p['items']),1);self.assertIsNotNone(p['next_after']);self.assertEqual(len(self.req(c,'GET','/fault-scenarios/'+s['scenario_id']+'/runs?after='+p['next_after']).json()['items']),1)
    def test_07_cross_lab_hidden_object_and_source(self):
        c=self.client();s=self.scenario(c);m=self.run_fixture(c,s)
        for path,method,body in [('/fault-scenarios/'+s['scenario_id'],'GET',None),('/fault-scenarios/'+s['scenario_id']+'/runs','POST',{}),('/fault-scenarios/'+s['scenario_id']+'/runs','GET',None),(self.path(m),'GET',None),(self.path(m)+'/inspect','POST',{}),(self.path(m)+'/bundle?side=peer','GET',None),(self.path(m)+'/export','POST',{'side':'peer','include_private_key':True})]:
            self.error(c,method,path,404,'NOT_FOUND',actor=OTHER,body=body)
        self.error(c,'GET','/labs/lab/fault-scenarios',403,'FORBIDDEN',actor=OTHER)
        self.n.create_lab(LabCreate(lab_id='other'));self.error(c,'POST','/labs/other/fault-scenarios',404,'NOT_FOUND',actor=OTHER,body=self.recipe())
    def test_08_normal_and_key_only_tokens_no_fault_access(self):
        c=self.client();m=self.fixture(c)
        for actor in (NORMAL,KEY_ONLY):
            self.error(c,'POST',self.path(m)+'/export',403,'FORBIDDEN',actor=actor,body={'side':'peer','include_private_key':True});self.error(c,'GET',self.path(m)+'/bundle?side=peer',403,'FORBIDDEN',actor=actor)
        self.error(c,'GET',self.path(m),401,'UNAUTHORIZED',actor=None)
    def test_09_public_bundle_exact_missing_intermediate(self):
        c=self.client();m=self.fixture(c);r=self.req(c,'GET',self.path(m)+'/bundle?side=peer');meta,f=self.archive(r);self.assertEqual(meta['side'],'peer');self.assertFalse(meta['contains_private_key']);self.assertNotIn('intermediate.cert.pem',f);self.assertEqual(meta['expected_absent'],['intermediate.cert.pem']);self.assertEqual(f['certificate-chain.pem'],f['leaf.cert.pem']);self.assertEqual(meta['presented_chain'],{'peer':['leaf.cert.pem']});self.assertTrue(r.headers['content-disposition'].endswith(m['fault_run_id']+'-peer.zip"'))
        md,d=self.archive(self.req(c,'GET',self.path(m)+'/bundle?side=dut'));self.assertIn('intermediate.cert.pem',d);self.assertFalse(any('key' in n for n in d))
    def test_10_private_key_requires_independent_permission_and_audit(self):
        c=self.client();m=self.fixture(c);before=self.snapshot();n=self.counts();path=self.path(m)+'/export';self.error(c,'POST',path,403,'FORBIDDEN',body={'side':'peer','include_private_key':True});self.assertEqual(self.counts(),n)
        for mode in ('encrypted','unencrypted','encrypted'):
            meta,f=self.archive(self.req(c,'POST',path,actor=PRIVATE,body={'side':'dut','include_private_key':True,'key_encryption':mode}));k=ser.load_pem_private_key(f['leaf.key.pem'],PW.leaf if mode=='encrypted' else None);leaf=x509.load_pem_x509_certificate(f['leaf.cert.pem']);self.assertEqual(pki.public_der(k.public_key()),pki.public_der(leaf.public_key()));self.assertEqual(meta['key_encryption'],mode);self.assertTrue(meta['contains_private_key'])
        self.assertEqual(self.counts()[-1],n[-1]+3);audit=self.req(c,'GET','/labs/lab/fault-audit',actor=ADMIN).json()['items'];self.assertEqual(len([r for r in audit if r['action'].startswith('export-private-dut-')]),3);self.assertTrue(all(r['actor']=='exporter' for r in audit if r['action'].startswith('export-private-')));self.req(c,'GET','/fault-ready',actor=ADMIN);self.assertEqual(self.snapshot(),before)
    def test_11_der_and_wrong_key_export(self):
        c=self.client();m=self.fixture(c,'wrong_leaf_key',fmt='der');path=self.path(m)+'/export';meta,f=self.archive(self.req(c,'POST',path,actor=PRIVATE,body={'side':'peer','include_private_key':True,'key_encryption':'unencrypted'}));k=ser.load_der_private_key(f['leaf.key.der'],None);leaf=x509.load_der_x509_certificate(f['leaf.cert.der']);self.assertNotEqual(pki.public_der(k.public_key()),pki.public_der(leaf.public_key()));self.assertEqual(meta['key_integrity'],'INTENTIONALLY_MISMATCHED');self.assertNotIn('certificate-chain.pem',f);self.assertEqual(meta['presented_chain']['peer'],['leaf.cert.der','intermediate.cert.der'])
    def test_12_external_csr_no_key(self):
        key=pki.new_key();csr=pki.make_csr(key,x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,'external')]),[x509.DNSName('peer.lab.test')]);self.peer=self.n.issue('lab',Issue(subject_id='external',issuer_id='ca-b',kind='peer',role='server',key_source='csr',csr_pem=csr.public_bytes(ser.Encoding.PEM).decode(),san=[{'type':'DNS','value':'peer.lab.test'}],backdate_seconds=600));c=self.client();m=self.fixture(c);self.archive(self.req(c,'GET',self.path(m)+'/bundle?side=peer'));self.error(c,'POST',self.path(m)+'/export',409,'KEY_NOT_AVAILABLE',actor=PRIVATE,body={'side':'peer','include_private_key':True})
    def test_13_intentional_corrupt_key_not_real_secret(self):
        c=self.client();m=self.fixture(c,'corrupt_leaf_key');path=self.path(m)+'/export'
        for mode in ('encrypted','unencrypted'):
            meta,f=self.archive(self.req(c,'POST',path,actor=PRIVATE,body={'side':'peer','include_private_key':True,'key_encryption':mode}));self.assertEqual(f['leaf.key.pem'],CORRUPT_KEY);self.assertIsNone(meta['key_encryption']);self.assertEqual(meta['key_integrity'],'INTENTIONALLY_CORRUPT');self.assertIn('leaf.key.pem',meta['expected_malformed'])
    def test_14_corrupt_or_missing_leaf_bundle_preserves_bytes(self):
        c=self.client()
        for f,fmt in [('corrupt_leaf_pem','pem'),('corrupt_leaf_der','der'),('missing_leaf','pem')]:
            m=self.fixture(c,f,fmt=fmt);meta,files=self.archive(self.req(c,'GET',self.path(m)+'/bundle?side=peer'))
            if f=='missing_leaf':self.assertNotIn('leaf.cert.pem',files);self.assertNotIn('certificate-chain.pem',files)
            else:
                self.assertIn('leaf.cert.'+fmt,meta['expected_malformed']);loader=x509.load_pem_x509_certificate if fmt=='pem' else x509.load_der_x509_certificate
                with self.assertRaises(ValueError):loader(files['leaf.cert.'+fmt])
    def test_15_root_shadow_trust_and_internal_evidence_not_exported(self):
        c=self.client();m=self.fixture(c,'expired_root');dm,d=self.archive(self.req(c,'GET',self.path(m)+'/bundle?side=dut'));pm,p=self.archive(self.req(c,'GET',self.path(m)+'/bundle?side=peer'));self.assertNotEqual(d['trust-anchor.pem'],p['trust-anchor.pem']);self.assertEqual(dm['trust_overrides']['dut'],pki.fp(x509.load_pem_x509_certificate(d['trust-anchor.pem'])));self.assertTrue(all(not n.startswith('evidence-') for n in list(d)+list(p)))
    def test_16_all_catalog_routes(self):
        # All 24 profiles cross the public API boundary, not just service tests.
        c=self.client();replacement=self.n.renew(self.peer['certificate_set_id'],Renew());before=self.snapshot()
        for f in FAULT_TYPES:
            with self.subTest(f=f):
                kw={'parameters':{'replacement_set_id':replacement['certificate_set_id'],'component':'key'}} if f=='mixed_generation' else {}
                m=self.fixture(c,f,fmt='der' if f=='corrupt_leaf_der' else 'pem',**kw);self.assertEqual(m['fault_type'],f);self.assertEqual(self.req(c,'POST',self.path(m)+'/inspect',body={}).json()['status'],'INTENDED_FAULT_CONFIRMED');self.archive(self.req(c,'GET',self.path(m)+'/bundle?side=peer'))
        self.assertEqual(self.snapshot(),before)
    def test_17_strict_inputs_and_no_echo(self):
        c=self.client();m=self.fixture(c);before=self.counts();path=self.path(m)+'/export';secret='WS04-DO-NOT-ECHO-INPUT'
        for body in ({'side':'peer','include_private_key':'yes'},{'side':'peer','include_private_key':1},{'side':'peer','include_private_key':False,'key_encryption':'unencrypted'},{'side':'peer','format':'der'},{'side':'peer','secret':secret},{'side':'invalid'}):
            r=self.error(c,'POST',path,422,'INVALID_REQUEST',actor=PRIVATE,body=body);self.assertNotIn(secret,r.text)
        self.error(c,'POST','/labs/lab/fault-scenarios',422,'INVALID_REQUEST',body=self.recipe('expired_leaf',parameters={'offset_seconds':'60'}));self.error(c,'POST','/labs/lab/fault-scenarios',422,'INVALID_REQUEST',body=self.recipe('expired_leaf',reference_time={'mode':'fixed','at':'2026-12-06'}));self.error(c,'GET',self.path(m)+'/bundle',422,'INVALID_REQUEST');self.error(c,'GET',self.path(m)+'/bundle?side=bad',422,'INVALID_REQUEST');self.assertEqual(before,self.counts())
    def test_18_size_limits_actual_body_and_auth_precedence(self):
        c=self.client();raw=b' '*65537;self.error(c,'POST','/labs/lab/fault-scenarios',413,'FAULT_REQUEST_TOO_LARGE',content=raw);self.error(c,'POST','/labs/lab/fault-scenarios',413,'FAULT_REQUEST_TOO_LARGE',content=iter([b' '*32768,b' '*32769]));self.error(c,'POST','/labs/lab/fault-scenarios',401,'UNAUTHORIZED',actor=None,content=raw);self.assertEqual(self.counts(),(0,0,0,0))
    def test_19_quota_idem_replay_and_conflict(self):
        c=self.client(limits=FaultLimits(scenarios_per_lab=1,runs_per_lab=1));s=self.scenario(c,idem='s');self.assertEqual(s,self.scenario(c,idem='s'));self.error(c,'POST','/labs/lab/fault-scenarios',409,'IDEMPOTENCY_CONFLICT',idem='s',body=self.recipe(name='changed'));self.error(c,'POST','/labs/lab/fault-scenarios',409,'FAULT_QUOTA_EXCEEDED',body=self.recipe(name='another'));m=self.run_fixture(c,s,'r');self.assertEqual(m,self.run_fixture(c,s,'r'));self.error(c,'POST','/fault-scenarios/'+s['scenario_id']+'/runs',409,'FAULT_QUOTA_EXCEEDED',body={});self.assertEqual(self.counts(),(1,1,2,2))
    def test_20_concurrent_run_retry_same_key(self):
        c=self.client();s=self.scenario(c);path=PREFIX+'/fault-scenarios/'+s['scenario_id']+'/runs';h={**token(OP),'Idempotency-Key':'parallel'}
        def invoke(_):return c.post(path,json={},headers=h)
        with ThreadPoolExecutor(max_workers=6) as pool:r=list(pool.map(invoke,range(6)))
        self.assertTrue(all(x.status_code in (201,429) for x in r),[x.status_code for x in r]);self.assertTrue(any(x.status_code==201 for x in r));m=self.run_fixture(c,s,'parallel');self.assertEqual({x.json()['fault_run_id'] for x in r if x.status_code==201},{m['fault_run_id']});self.assertEqual(self.counts()[:2],(1,1));self.assertEqual(self.counts()[-1],2)
    def test_21_live_corruption_replay_and_ready(self):
        c=self.client();s=self.scenario(c);m=self.run_fixture(c,s,'r');directory=self.db.parent/'objects'/m['fault_run_id'];(directory/'peer.leaf.cert.pem').write_bytes(b'changed after commit');self.error(c,'GET',self.path(m)+'/bundle?side=peer',409,'FAULT_ARTIFACT_CORRUPT');self.error(c,'POST','/fault-scenarios/'+s['scenario_id']+'/runs',409,'FAULT_ARTIFACT_CORRUPT',body={},idem='r');self.error(c,'GET','/fault-ready',503,'FAULT_NOT_READY',actor=ADMIN);self.req(c,'GET','/ready',actor=None)
    def test_22_startup_fault_failure_isolated(self):
        self.db.parent.mkdir();c=self.client();self.error(c,'GET','/fault-ready',503,'FAULT_NOT_READY',actor=ADMIN);self.error(c,'GET','/fault-catalog',503,'FAULT_NOT_READY');self.req(c,'GET','/ready',actor=None);self.assertFalse(self.db.exists());self.req(c,'POST','/certificate-sets/'+self.peer['certificate_set_id']+'/verify',actor=NORMAL,body={})
    def test_23_missing_source_key_public_bundle_survives(self):
        c=self.client();m=self.fixture(c);(self.normal.objects/self.peer['certificate_set_id']/'leaf.key.pem').unlink();self.archive(self.req(c,'GET',self.path(m)+'/bundle?side=peer'));self.error(c,'POST',self.path(m)+'/export',409,'KEY_NOT_AVAILABLE',actor=PRIVATE,body={'side':'peer','include_private_key':True});self.error(c,'POST',self.path(m)+'/inspect',409,'BASELINE_NOT_VALID',body={})
    def test_24_fault_ids_never_accepted_by_normal_api(self):
        c=self.client();m=self.fixture(c);self.req(c,'POST','/certificate-sets/'+m['fault_run_id']+'/verify',400,actor=ADMIN,body={});self.error(c,'GET','/fault-runs/'+self.peer['certificate_set_id'],404,'NOT_FOUND')
    def test_25_inspector_failure_does_not_publish_or_echo(self):
        c=self.client();s=self.scenario(c);before=self.counts()
        with patch('x509_provisioning_lab.fault.service.inspect',side_effect=LabError('FAULT_INSPECTION_FAILED','PRIVATE-DIAGNOSTIC',409)):
            r=self.error(c,'POST','/fault-scenarios/'+s['scenario_id']+'/runs',500,'INTERNAL_ERROR',body={});self.assertNotIn('PRIVATE-DIAGNOSTIC',r.text)
        self.assertEqual(before,self.counts())
    def test_26_audit_admin_pagination(self):
        c=self.client();m=self.fixture(c);self.error(c,'GET','/labs/lab/fault-audit',403,'FORBIDDEN');a=self.req(c,'GET','/labs/lab/fault-audit?limit=1',actor=ADMIN).json();b=self.req(c,'GET','/labs/lab/fault-audit?limit=1&after='+str(a['next_after']),actor=ADMIN).json();self.assertEqual(len(a['items']),1);self.assertEqual(len(b['items']),1);self.assertIsNone(b['next_after']);self.assertNotIn(ADMIN,json.dumps(a)+json.dumps(b));self.error(c,'GET','/labs/lab/fault-audit?after=-1',422,'INVALID_REQUEST',actor=ADMIN)
    def test_27_cli_api_shared_store_and_safe_output(self):
        # Use an actual separate source launcher pointed at the same artifacts.
        root=self.artifacts.parent;repo=Path(__file__).resolve().parents[1]
        shutil.copytree(repo/'src',root/'src',ignore=shutil.ignore_patterns('__pycache__'));shutil.copy2(repo/'run_x509lab_v2.py',root/'run_x509lab_v2.py')
        c=self.client();recipe=root/'scenario.json';recipe.write_text(json.dumps(self.recipe('wrong_leaf_key')),encoding='utf-8');exp=root/'export.json';exp.write_text(json.dumps({'side':'peer','include_private_key':True}),encoding='utf-8')
        env=os.environ.copy();env.update(X509LAB_ENABLE_FAULTS='1',X509LAB_ROOT_CA_PASSPHRASE=PW.root.decode(),X509LAB_INTERMEDIATE_CA_PASSPHRASE=PW.intermediate.decode(),X509LAB_SUBJECT_PASSPHRASE=PW.leaf.decode());env.pop('X509LAB_API_TOKEN',None);env.pop('X509LAB_LAB_TOKENS_JSON',None)
        def cli(*args,ok=True,enabled='1'):
            proc=subprocess.run([sys.executable,str(root/'run_x509lab_v2.py'),*args],cwd=root,env={**env,'X509LAB_ENABLE_FAULTS':enabled},capture_output=True,text=True,timeout=20);self.assertEqual(proc.returncode,0 if ok else 2,proc.stderr+proc.stdout);return json.loads(proc.stdout)
        self.assertEqual(cli('fault-catalog',ok=False,enabled='0')['reason_code'],'FAULT_MODE_DISABLED');self.assertEqual(cli('fault-catalog',ok=False,enabled='true')['reason_code'],'INVALID_FAULT_CONFIG');self.assertEqual(len(cli('fault-catalog')['result']['entries']),24)
        s=cli('fault-create','--lab','lab','--json-file',str(recipe),'--idempotency-key','cli-s')['result'];m=self.run_fixture(c,s);id=m['fault_run_id'];self.assertEqual(cli('fault-info','--id',s['scenario_id'])['result'],s);self.assertEqual(cli('fault-inspect','--id',id)['result']['status'],'INTENDED_FAULT_CONFIRMED');self.assertEqual(cli('fault-run-info','--id',id)['result']['fault_run_id'],id)
        args=('fault-export','--id',id,'--json-file',str(exp),'--out');self.assertEqual(cli(*args,'../escape.zip',ok=False)['reason_code'],'UNSAFE_PATH');self.assertEqual(cli(*args,'CON.zip',ok=False)['reason_code'],'UNSAFE_PATH');result=cli(*args,'peer-fixture.zip')['result'];out=Path(result['archive']);self.assertTrue(out.exists());original=out.read_bytes();self.assertEqual(cli(*args,'peer-fixture.zip',ok=False)['reason_code'],'ALREADY_EXISTS');self.assertEqual(out.read_bytes(),original)
        with zipfile.ZipFile(out) as z:self.assertIn('leaf.key.pem',z.namelist());self.assertFalse(any('evidence' in n for n in z.namelist()))
        self.req(c,'GET','/fault-ready',actor=ADMIN);self.assertTrue(any(x['actor']=='local' and x['action'].startswith('export-private-') for x in self.req(c,'GET','/labs/lab/fault-audit',actor=ADMIN).json()['items']))
    def test_28_no_private_release_if_audit_fails(self):
        c=self.client();m=self.fixture(c);count=self.counts();self.db.parent.joinpath('unexpected').write_text('orphan')
        self.error(c,'POST',self.path(m)+'/export',503,'FAULT_NOT_READY',actor=PRIVATE,body={'side':'peer','include_private_key':True});self.assertEqual(self.counts(),count)
    def test_29_fixed_mode_from_environment_is_startup_only(self):
        c=self.client(False)
        with patch.dict(os.environ,{'X509LAB_ENABLE_FAULTS':'1'}):self.error(c,'GET','/fault-catalog',403,'FAULT_MODE_DISABLED')
        d=self.client(True)
        with patch.dict(os.environ,{'X509LAB_ENABLE_FAULTS':'0'}):self.req(d,'GET','/fault-catalog')
    def test_30_run_body_and_query_bounds(self):
        c=self.client();s=self.scenario(c);self.error(c,'POST','/fault-scenarios/'+s['scenario_id']+'/runs',422,'INVALID_REQUEST',body={'target':'dut'});self.error(c,'GET','/labs/lab/fault-scenarios?limit=101',422,'INVALID_REQUEST');self.error(c,'GET','/labs/lab/fault-scenarios?limit=0',422,'INVALID_REQUEST');self.assertEqual(self.counts()[:2],(1,0))

    def test_31_reject_ambiguous_json_query_and_headers(self):
        c=self.client();m=self.fixture(c);path=self.path(m);n=self.counts()
        r=c.post(PREFIX+path+'/export',content=b'{"side":"peer","include_private_key":false,"include_private_key":true}',headers={**token(PRIVATE),'Content-Type':'application/json'});self.assertEqual(r.status_code,422,r.text)
        self.error(c,'GET',path+'/bundle?side=dut&side=peer',422,'INVALID_REQUEST');self.error(c,'GET',path+'/bundle?side=peer&include_private_key=true',422,'INVALID_REQUEST')
        r=c.post(PREFIX+path+'/export',json={'side':'peer'},headers=[('Authorization','Bearer '+PRIVATE),('Authorization','Bearer '+OP)]);self.assertEqual(r.status_code,401)
        self.assertEqual(self.counts(),n)
    def test_32_real_fault_http_server(self):
        import socket,time,httpx
        root=self.artifacts.parent;repo=Path(__file__).resolve().parents[1]
        shutil.copytree(repo/'src',root/'src',ignore=shutil.ignore_patterns('__pycache__'))
        for name in ('run_x509lab_v2.py','run_server.py'):shutil.copy2(repo/name,root/name)
        env={**os.environ,'X509LAB_ENABLE_FAULTS':'1','X509LAB_API_TOKEN':ADMIN,'X509LAB_LAB_TOKENS_JSON':json.dumps([{'token':OP,'actor':'operator','labs':['lab'],'private_export':False,'fault_access':True}]),'X509LAB_ROOT_CA_PASSPHRASE':PW.root.decode(),'X509LAB_INTERMEDIATE_CA_PASSPHRASE':PW.intermediate.decode(),'X509LAB_SUBJECT_PASSPHRASE':PW.leaf.decode()}
        with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        proc=subprocess.Popen([sys.executable,str(root/'run_server.py'),'--port',str(port)],cwd=root,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            with httpx.Client(base_url=f'http://127.0.0.1:{port}',timeout=2,trust_env=False) as c:
                deadline=time.monotonic()+10
                while time.monotonic()<deadline:
                    if proc.poll() is not None:self.fail('Fault server exited')
                    try:
                        if c.get(PREFIX+'/health').status_code==200:break
                    except httpx.HTTPError:pass
                    time.sleep(.1)
                else:self.fail('Fault server startup timeout')
                self.assertEqual(c.get(PREFIX+'/fault-catalog').status_code,401)
                self.assertEqual(c.get(PREFIX+'/fault-ready',headers=token(ADMIN)).status_code,200)
                s=self.scenario(c);m=self.run_fixture(c,s,'real-http');self.archive(self.req(c,'GET',self.path(m)+'/bundle?side=peer'));self.error(c,'POST',self.path(m)+'/export',403,'FORBIDDEN',body={'side':'peer','include_private_key':True})
        finally:
            proc.terminate()
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
    def test_33_der_encrypted_and_pathlen_order_and_overlay(self):
        c=self.client();m=self.fixture(c,'pathlen_exceeded',fmt='der');meta,f=self.archive(self.req(c,'POST',self.path(m)+'/export',actor=PRIVATE,body={'side':'peer','include_private_key':True}));self.assertEqual(meta['presented_chain']['peer'],['leaf.cert.der','subca.cert.der','intermediate.cert.der']);self.assertEqual(pki.public_der(ser.load_der_private_key(f['leaf.key.der'],PW.leaf).public_key()),pki.public_der(x509.load_der_x509_certificate(f['leaf.cert.der']).public_key()));self.assertNotIn('certificate-chain.pem',f)
        m=self.fixture(c,'issuer_revoked_overlay');meta,f=self.archive(self.req(c,'GET',self.path(m)+'/bundle?side=peer'));self.assertEqual(json.loads(f['overlay.json'])['fingerprints_sha256'],[m['sources']['peer']['issuer_fingerprint_sha256']]);self.assertNotIn('overlay.json',self.archive(self.req(c,'GET',self.path(m)+'/bundle?side=dut'))[1])

if __name__=='__main__':unittest.main()
