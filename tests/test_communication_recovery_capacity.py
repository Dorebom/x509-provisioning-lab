"""FIX01: real SQLite page quota, durable recovery and competing processes.
Synthetic store fixtures deliberately bypass the gateway's source resolver; the
four-Lab end-to-end case uses actual encrypted Normal certificate material.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import test_communication_foundation as cf
from x509_provisioning_lab.communication import store as cm
from x509_provisioning_lab.communication.models import Abandon, Plan, Start
from x509_provisioning_lab.communication.scope import CommunicationScope
from x509_provisioning_lab.v2.errors import LabError

ROOT = Path(__file__).resolve().parents[1]
MIB = 1024 * 1024
PLAN = Plan.model_validate(dict(mode='tls', protocol='tls_echo', tls_version='1.3',
    client={'role':'dut'}, server={'role':'peer','source':{'kind':'normal_set','id':'cset-'+'a'*32}},
    client_root_id='ca-'+'b'*32, server_identity={'type':'DNS','value':'peer.lab.test'}))
PIN = 'c'*64
CLOSE = Abandon(expected_revision=1, quiesced=True, reason='OFFLINE_INSPECTION')
ACTOR = 'actor-'+'a'*42
ADMIN = 'admin-'+'a'*42

PROCESS = r'''
import json,sys,time
from pathlib import Path
from x509_provisioning_lab.communication.store import CommunicationStore, Limits
from x509_provisioning_lab.communication.models import Start
from x509_provisioning_lab.v2.errors import LabError
art=Path(sys.argv[1]); lab,run,marker,go,mode=sys.argv[2:]
s=CommunicationStore(art,Limits(max_db_bytes=1024*1024))
_,pin=s.plan(lab,run)
Path(marker).touch()
deadline=time.monotonic()+20
while not Path(go).exists():
    if time.monotonic()>deadline:raise RuntimeError('barrier timeout')
    time.sleep(.01)
try:r=s.begin('actor-'+'a'*42,lab,run,Start(expected_revision=0),'start',pin)
except LabError as e:r={'error':e.code}
print(json.dumps(r),flush=True)
Path(marker+'.done').touch()
if mode=='kill':time.sleep(30)
'''

class RecoveryCapacity(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.scratch = Path(tmp.name); self.art = self.scratch/'artifacts'; self.art.mkdir()
        self.children = []; self.addCleanup(self.stop_children)

    def stop_children(self):
        for child in self.children:
            if child.poll() is None: child.kill()
            child.communicate(timeout=10)

    def store(self, size=MIB):
        return cm.CommunicationStore(self.art, cm.Limits(max_db_bytes=size))

    def expect_code(self, code, action, *args, **kwargs):
        with self.assertRaises(LabError) as err: action(*args, **kwargs)
        self.assertEqual(err.exception.code, code)

    def create(self, s, lab='lab', key='create', payload=2048):
        return s.create(ACTOR,lab,PLAN,{'server':{'fixture':'x'*payload}},PIN,key)

    def begin(self, s, lab, r, key='start', rev=0, previous=None):
        return s.begin(ACTOR,lab,r['run_id'],Start(expected_revision=rev,previous_attempt=previous),key,PIN)

    def close(self, s, lab, r, key='close', rev=1):
        return s.abandon(ADMIN,lab,r['run_id'],Abandon(expected_revision=rev,quiesced=True,reason='OFFLINE_INSPECTION'),key)

    def fill(self, s, lab='lab', prefix='fill'):
        for i in range(999):
            try: self.create(s,lab,f'{prefix}-{i}',payload=4096)
            except LabError as err:
                self.assertEqual(err.code,'CM_LIMIT'); self.assertGreater(i,0); return i
        self.assertTrue(False,'quota not reached')

    def pages(self, s):
        with s.transaction() as c:
            return tuple(c.execute('PRAGMA '+p).fetchone()[0] for p in ('page_count','max_page_count','page_size'))

    def snapshot(self, s):
        with s.transaction() as c:
            return {name:[tuple(r) for r in c.execute('SELECT * FROM '+name+' ORDER BY rowid')]
                    for name in ('recipes','runs','source_refs','run_steps','attempts','calls','results','events')}

    def capacity(self,s):
        with s.transaction() as c:
            _,hard,res=s._capacity(c)
            return c.execute('PRAGMA page_count').fetchone()[0],hard,res

    def child(self, lab, r, marker, go, mode='race'):
        p=subprocess.Popen([sys.executable,'-c',PROCESS,str(self.art),lab,r['run_id'],str(marker),str(go),mode],
            env={**os.environ,'PYTHONPATH':str(ROOT/'src'),'PYTHONUTF8':'1'},stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        self.children.append(p);return p

    def wait(self,path,child):
        deadline=time.monotonic()+20
        while not path.exists():
            if child.poll() is not None:
                out,err=child.communicate();self.assertTrue(False, f'child exited: {out} {err}')
            self.assertLess(time.monotonic(),deadline,'process barrier timeout');time.sleep(.01)

    def test_four_attempts_recover_at_admission_limit(self):
        f=cf.Foundation();f.setUp();self.addCleanup(f.doCleanups)
        for lab in ('third','fourth'):f.n.create_lab(cf.LabCreate(lab_id=lab))
        g=f.g(limits=cm.Limits(max_db_bytes=MIB));runs=[]
        for i,lab in enumerate(('lab','other','third','fourth')):
            p=f.fixture(lab);scope=CommunicationScope(ACTOR,labs=frozenset({lab}),communication_access=True,private_export=True)
            r=g.create_run(scope,lab,p,'create');a=g.begin_intent(scope,lab,r['run_id'],Start(expected_revision=0),'start')
            if i<2:g.acquire_material(scope,lab,r['run_id'],a['attempt_id'],a['fence'])
            runs.append((lab,p,scope,r,a))
        lab,p,scope,r,_=runs[0]
        for i in range(999):
            try:g.create_run(scope,lab,p,f'fill-{i}')
            except LabError as e:self.assertEqual(e.code,'CM_LIMIT');self.assertGreater(i,0);break
        else:self.assertTrue(False,'quota not reached')
        pages,hard,_=self.pages(g._store)
        # Independent minimum headroom oracle: at least 9*4 pages per close,
        # even if no KEY_USE reservation remains. Old dev1 consumes it.
        self.assertGreaterEqual(hard-pages,4*36)
        self.assertEqual(g.create_run(scope,lab,p,'create'),r)
        # Exercise the two remaining stages after normal admission has stopped.
        lab,p,scope,r,a=runs[2]
        g.acquire_material(scope,lab,r['run_id'],a['attempt_id'],a['fence'])
        for lab,p,scope,r,a in runs:
            receipt=g.abandon(f.admin,lab,r['run_id'],CLOSE,'close')
            self.assertEqual(receipt['state'],'CLOSED');self.assertEqual(receipt['verdict'],'UNKNOWN')
            self.assertEqual(g.abandon(f.admin,lab,r['run_id'],CLOSE,'close'),receipt)
            self.assertEqual(g.status(scope,lab,r['run_id'])['state'],'CLOSED')
        g._store.check_integrity();self.assertLessEqual(self.pages(g._store)[0],hard)

    def test_normal_admission_and_replay_preserve_other_reservations(self):
        s=self.store();runs=[]
        for lab in ('lab','other','third','fourth'):
            r=self.create(s,lab);a=self.begin(s,lab,r);runs.append((lab,r,a))
        self.fill(s)
        pages,hard,res=self.capacity(s);self.assertEqual(len(res),4)
        self.assertLessEqual(pages+sum(sum(v) for v in res.values()),hard)
        self.assertGreaterEqual(hard-pages,4*44)
        snapshot=self.snapshot(s)
        self.assertEqual(self.create(s),runs[0][1]);self.assertEqual(self.snapshot(s),snapshot)
        self.expect_code('CM_UNKNOWN',self.begin,s,'lab',runs[0][1]);self.assertEqual(self.snapshot(s),snapshot)
        self.expect_code('CM_LIMIT',self.create,s,'lab','still-full',payload=65536)
        self.assertEqual(self.snapshot(s),snapshot)
        for lab,r,a in runs:self.assertEqual(self.close(s,lab,r)['state'],'CLOSED')
        self.assertEqual(self.capacity(s)[2],{})

    def test_two_processes_compete_for_last_reservation(self):
        s=self.store();r1=self.create(s,'lab');r2=self.create(s,'other')
        # Leave enough for either begin, but not both; fill in normal transactions.
        pages,hard,_=self.capacity(s)
        with s.transaction() as c:
            size=c.execute('PRAGMA page_size').fetchone()[0]
            ref=c.execute('SELECT length(CAST(public_refs AS BLOB)) FROM source_refs WHERE run_id=?',(r1['run_id'],)).fetchone()[0]
        budget=sum(cm._attempt_budget(size,hard,ref,False));target=hard-budget-16
        for i in range(999):
            if self.pages(s)[0]>=target:break
            self.create(s,'third',f'fill-{i}',payload=4096)
        else:self.assertTrue(False,'target page count not reached')
        free=hard-self.pages(s)[0];self.assertGreaterEqual(free,budget+4);self.assertLess(free,2*budget)
        go=self.scratch/'go';m1=self.scratch/'ready1';m2=self.scratch/'ready2'
        p1=self.child('lab',r1,m1,go);p2=self.child('other',r2,m2,go)
        self.wait(m1,p1);self.wait(m2,p2);go.touch()
        results=[]
        for p in (p1,p2):
            out,err=p.communicate(timeout=25);self.assertEqual(p.returncode,0,err);results.append(json.loads(out))
        self.assertEqual(sum(r.get('state')=='INTENT_RECORDED' for r in results),1)
        self.assertEqual(sum(r.get('error')=='CM_LIMIT' for r in results),1)
        pages,hard,res=self.capacity(s);self.assertEqual(len(res),1);self.assertLessEqual(pages+sum(sum(v) for v in res.values()),hard)
        for lab,r,result in zip(('lab','other'),(r1,r2),results):
            if result.get('state')=='INTENT_RECORDED':self.assertEqual(self.close(s,lab,r)['state'],'CLOSED')
            else:self.assertEqual(s.status(lab,r['run_id'])['state'],'PINNED')
        s.check_integrity()

    def test_reservation_survives_process_kill_and_reopen(self):
        s=self.store();r=self.create(s);go=self.scratch/'go';marker=self.scratch/'ready';go.touch()
        p=self.child('lab',r,marker,go,'kill');self.wait(Path(str(marker)+'.done'),p)
        before=self.capacity(s);self.assertEqual(len(before[2]),1)
        p.kill();out,err=p.communicate(timeout=10);a=json.loads(out);self.assertEqual(a['state'],'INTENT_RECORDED')
        reopened=self.store();self.assertEqual(before,self.capacity(reopened));self.assertEqual(reopened.status('lab',r['run_id'])['state'],'UNKNOWN')
        self.fill(reopened);self.expect_code('CM_UNKNOWN',self.begin,reopened,'lab',r)
        self.assertEqual(self.close(reopened,'lab',r)['state'],'CLOSED');self.assertEqual(self.capacity(reopened)[2],{})

    def test_key_use_and_failed_close_preserve_audit_and_capacity(self):
        s=self.store();r=self.create(s);a=self.begin(s,'lab',r);self.fill(s)
        before=self.capacity(s)[2][a['attempt_id']];self.assertGreater(before[0],0)
        s.record_material(ACTOR,'lab',r['run_id'],a['attempt_id'],a['fence'],PIN)
        after=self.capacity(s)[2][a['attempt_id']];self.assertEqual(after,(0,before[1]))
        self.expect_code('CM_UNKNOWN',s.record_material,ACTOR,'lab',r['run_id'],a['attempt_id'],a['fence'],PIN)
        snap=self.snapshot(s);capacity=self.capacity(s)
        # Fail after the receipt insertion to prove close, event, receipt and
        # reservation release are one transaction, not independent updates.
        original=s._save_call
        def fail_after(*args,**kw):
            original(*args,**kw);raise LabError('CM_NOT_READY','injected write failure',503)
        with patch.object(s,'_save_call',side_effect=fail_after):self.expect_code('CM_NOT_READY',self.close,s,'lab',r)
        self.assertEqual(self.snapshot(s),snap);self.assertEqual(self.capacity(s),capacity)
        self.assertEqual(s.status('lab',r['run_id'])['state'],'UNKNOWN')
        self.assertEqual(self.close(s,'lab',r)['state'],'CLOSED')

    def test_retry_reserves_again_and_fencing_is_unchanged(self):
        s=self.store();r=self.create(s);a=self.begin(s,'lab',r);old=self.close(s,'lab',r)
        self.assertEqual(self.capacity(s)[2],{})
        b=self.begin(s,'lab',r,'retry',2,a['attempt_id'])
        self.assertEqual(b['fence'],a['fence']+1);self.assertEqual(b['revision'],3)
        self.assertEqual(set(self.capacity(s)[2]),{b['attempt_id']})
        self.expect_code('CM_CONFLICT',s.record_material,ACTOR,'lab',r['run_id'],a['attempt_id'],a['fence'],PIN)
        self.assertEqual(self.close(s,'lab',r),old) # historical idempotent replay
        self.assertEqual(s.status('lab',r['run_id'])['state'],'UNKNOWN')
        self.assertEqual(self.close(s,'lab',r,'close2',3)['state'],'CLOSED');self.assertEqual(self.capacity(s)[2],{})

    def test_large_receipt_and_full_write_rollback(self):
        s=self.store(2*MIB);runs=[]
        for lab in ('lab','other','third','fourth'):
            r=self.create(s,lab,payload=24*1024);a=self.begin(s,lab,r);runs.append((lab,r,a))
        self.fill(s);pages,hard,res=self.capacity(s);self.assertEqual(len(res),4)
        self.assertLessEqual(pages+sum(sum(v) for v in res.values()),hard)
        self.assertTrue(all(close>36 for _,close in res.values()))
        snap=self.snapshot(s);cap=self.capacity(s)
        self.expect_code('CM_LIMIT',self.create,s,'lab','overflow',payload=3*MIB)
        self.assertEqual(self.snapshot(s),snap);self.assertEqual(self.capacity(s),cap)
        for lab,r,a in runs:
            s.record_material(ACTOR,lab,r['run_id'],a['attempt_id'],a['fence'],PIN)
            receipt=self.close(s,lab,r);self.assertEqual(receipt['source_refs'],r['source_refs'])
            self.assertEqual(receipt['state'],'CLOSED')
        s.check_integrity()

    def test_legacy_deficit_is_readable_and_blocks_new_admission(self):
        # Simulate pre-FIX01 insufficient headroom using a larger cap in a
        # disposable repository, then offline reopen at the lower cap. This is
        # not a supported concurrent mixed-configuration deployment.
        s=self.store(2*MIB);runs=[]
        for lab in ('lab','other','third','fourth'):
            r=self.create(s,lab);a=self.begin(s,lab,r);runs.append((lab,r,a))
        for i in range(999):
            if self.pages(s)[0]>=200:break
            self.create(s,'lab',f'legacy-{i}',payload=4096)
        else:self.assertTrue(False,'legacy fill target not reached')
        s=self.store();pages,hard,res=self.capacity(s);self.assertLess(pages,hard)
        self.assertGreater(pages+sum(sum(v) for v in res.values()),hard)
        snap=self.snapshot(s);self.expect_code('CM_LIMIT',self.create,s,'lab','new');self.assertEqual(self.snapshot(s),snap)
        for lab,r,a in runs:
            self.assertEqual(s.status(lab,r['run_id'])['state'],'UNKNOWN')
            self.assertEqual(self.close(s,lab,r)['state'],'CLOSED')
        self.assertEqual(self.capacity(s)[2],{});s.check_integrity()
