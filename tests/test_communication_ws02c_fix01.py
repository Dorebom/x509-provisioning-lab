"""R2-WS02-006/007: durable stop and bounded probe. Real loopback/SQLite.
Test-only scheduling hooks surround real transactions; no stop effect mocked.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import unittest
from unittest.mock import patch
from x509_provisioning_lab.communication.models import Start, PeerStop, Abandon
from x509_provisioning_lab.communication.store import Limits
from x509_provisioning_lab.communication import probe
from x509_provisioning_lab.v2.errors import LabError
import test_communication_ws02c as ct
from test_communication_ws02b import wait_for

ROOT=Path(__file__).resolve().parents[1]
CHILD_INIT=r'''
import json,sys,time,pathlib
from unittest.mock import patch
from x509_provisioning_lab.communication.gateway import CommunicationGateway
from x509_provisioning_lab.communication.models import Start,PeerStop
from x509_provisioning_lab.communication.scope import CommunicationScope
from x509_provisioning_lab.v2.service import Service
from x509_provisioning_lab.v2.store import Store
from x509_provisioning_lab.v2.errors import LabError
from test_communication_foundation import SECRETS
art,run,marker,mode=sys.argv[1:];marker=pathlib.Path(marker)
g=CommunicationGateway(Service(Store(pathlib.Path(art)/'v2-repository'),SECRETS),enabled=True)
s=g._store;scope=CommunicationScope('cm',labs=frozenset({'lab'}),communication_access=True,private_export=True)
'''
CHILD_RACE=CHILD_INIT+r'''
plan,_=s.plan('lab',run);marker.touch()
end=time.monotonic()+30
while not marker.with_suffix('.go').exists():
    if time.monotonic()>end:raise RuntimeError('barrier timeout')
    time.sleep(.01)
try: result=g.create_run(scope,'lab',plan,'shared-key')
except LabError as e:result={'error':e.code}
print(json.dumps(result),flush=True)
'''
CHILD_CRASH=CHILD_INIT+r'''
ready=g.peer_start(scope,'lab',run,Start(expected_revision=0),'start-crash')
req=PeerStop(expected_revision=ready['revision'],attempt_id=ready['attempt_id'])
original=s.reserve_peer_stop
def pause(*args,**kw):
    if mode=='after':original(*args,**kw)
    marker.write_text(json.dumps(ready),encoding='utf-8')
    time.sleep(30)
    raise RuntimeError('test barrier timed out')
with patch.object(s,'reserve_peer_stop',side_effect=pause):
    g.peer_stop(scope,'lab',run,req,'crash-stop')
'''

class PeerStopFix(unittest.TestCase):
    def setUp(self):
        self.fx=ct.WS02C('test_ct16_explicit_stop_and_replay');self.fx.setUp();self.addCleanup(self.fx.doCleanups)
        self.f=self.fx.f;self.g=self.fx.g;self.s=self.fx.s

    def child(self,code,r,marker,mode):
        env={**os.environ,'PYTHONPATH':os.pathsep.join(map(str,(ROOT/'src',ROOT/'tests'))),'PYTHONUTF8':'1'}
        p=subprocess.Popen([sys.executable,'-c',code,str(self.f.art),r['run_id'],str(marker),mode],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        def cleanup():
            if p.poll() is None:p.kill()
            p.communicate(timeout=10)
        self.addCleanup(cleanup);return p

    def req(self,ready):return PeerStop(expected_revision=ready['revision'],attempt_id=ready['attempt_id'])
    def stop(self,r,ready,key='stop'):
        return self.g.peer_stop(self.f.scope,'lab',r['run_id'],self.req(ready),key)
    def pending(self,attempt):
        with self.s.transaction() as c:
            return c.execute("SELECT count(*) FROM calls k LEFT JOIN results z USING(call_id) WHERE k.action='peer-stop' AND k.attempt_id=? AND z.call_id IS NULL",(attempt,)).fetchone()[0]
    def thread_stop(self,r,ready,key):
        out={}
        def target():
            try:out['receipt']=self.stop(r,ready,key)
            except LabError as e:out['error']=e.code
            except BaseException as e:out['exception']=repr(e)
        t=threading.Thread(target=target,daemon=True);t.start();return t,out

    def race(self,winner):
        p=self.fx.plan('mtls','1.3',port=0);r=self.fx.create(p);marker=self.f.scratch/'race-ready'
        child=self.child(CHILD_RACE,r,marker,'race')
        self.assertTrue(wait_for(lambda:marker.exists() or child.poll() is not None,20));self.assertTrue(marker.exists())
        ready=self.g.peer_start(self.f.scope,'lab',r['run_id'],Start(expected_revision=0),'start-race')
        reached=threading.Event();resume=threading.Event()
        def pause(*a,**kw):
            old=original(*a,**kw)
            if winner or (a[2]=='peer-stop' and a[4]=='shared-key'):
                reached.set();self.assertTrue(resume.wait(8))
            return old
        name='reserve_peer_stop' if winner else 'replay';original=getattr(self.s,name)
        with patch.object(self.s,name,side_effect=pause):
            t,out=self.thread_stop(r,ready,'shared-key')
            try:
                self.assertTrue(reached.wait(5),out)
                marker.with_suffix('.go').touch();stdout,stderr=child.communicate(timeout=8)
                self.assertEqual(child.returncode,0,stderr.decode(errors='replace'));other=json.loads(stdout)
                if winner:
                    self.assertEqual(other,{'error':'CM_CONFLICT'});self.assertEqual(self.pending(ready['attempt_id']),1)
                    self.s.check_integrity()
                else:self.assertEqual(other['state'],'PINNED')
            finally:resume.set();t.join(15)
        self.assertFalse(t.is_alive());self.assertNotIn('exception',out)
        if winner:self.assertEqual(out['receipt']['verdict'],'STOPPED')
        else:
            self.assertEqual(out,{'error':'CM_CONFLICT'})
            self.assertEqual(self.g.peer_status(self.f.scope,'lab',r['run_id'])['state'],'RUNNING')
            self.assertEqual(self.pending(ready['attempt_id']),0)
            self.assertEqual(self.stop(r,ready,'valid-stop')['verdict'],'STOPPED')
        self.fx._closed_port(ready['port']);self.s.check_integrity()

    def test_cross_process_key_conflict_no_worker_effect(self):self.race(False)
    def test_cross_process_reserved_key_wins(self):self.race(True)

    def test_stop_commit_failure_rolls_back_before_signal(self):
        r,ready=self.fx._start_peer(self.fx.plan('tls','1.3',port=0));original=self.s._save_call
        def fail_after_insert(c,identity,actor,lab,action,*args,**kw):
            original(c,identity,actor,lab,action,*args,**kw)
            if action=='peer-stop':raise LabError('CM_LIMIT','test rollback',429)
        with patch.object(self.s,'_save_call',side_effect=fail_after_insert):
            self.f.fail('CM_LIMIT',self.stop,r,ready)
        self.assertEqual(self.pending(ready['attempt_id']),0)
        self.assertEqual(self.g.peer_status(self.f.scope,'lab',r['run_id'])['state'],'RUNNING')
        receipt=self.stop(r,ready);self.assertEqual(receipt['verdict'],'STOPPED')
        self.assertEqual(self.stop(r,ready),receipt);self.fx._closed_port(ready['port']);self.s.check_integrity()

    def test_pending_stop_replay_and_second_key(self):
        r,ready=self.fx._start_peer(self.fx.plan('tls','1.2',port=0));original=self.s.reserve_peer_stop
        reached=threading.Event();resume=threading.Event()
        def pause(*args):
            out=original(*args);reached.set();self.assertTrue(resume.wait(6));return out
        with patch.object(self.s,'reserve_peer_stop',side_effect=pause):
            t,out=self.thread_stop(r,ready,'stop')
            try:
                self.assertTrue(reached.wait(5),out)
                self.f.fail('CM_UNKNOWN',self.s.replay,self.f.scope.actor,'lab','peer-stop',[r['run_id'],self.req(ready).model_dump(mode='json')],'stop')
                self.f.fail('CM_CONFLICT',original,self.f.scope.actor,'lab',r['run_id'],self.req(ready),'different',ready['fence'])
                self.s.check_integrity()
            finally:resume.set();t.join(15)
        self.assertFalse(t.is_alive());self.assertEqual(out['receipt'],self.stop(r,ready));self.s.check_integrity()

    def test_natural_completion_after_stop_reservation(self):
        import x509_provisioning_lab.communication.gateway as gateway
        original=gateway.run_native;reached=threading.Event();resume=threading.Event()
        def pause(*a,**kw):
            result=original(*a,**kw);self.assertEqual(result.verdict,'OBSERVED');reached.set();self.assertTrue(resume.wait(8));return result
        with patch.object(gateway,'run_native',side_effect=pause):
            p=self.fx.plan('tls','1.3',port=0);r,ready=self.fx._start_peer(p)
            proc,_=self.fx._dut(p,server=False,port=ready['port'],nonce=ready['nonce']);self.fx._finish_dut(proc)
            self.assertTrue(reached.wait(5));t,out=self.thread_stop(r,ready,'stop-natural')
            try:self.assertTrue(wait_for(lambda:self.pending(ready['attempt_id'])==1,5),out)
            finally:resume.set();t.join(15)
        self.assertFalse(t.is_alive());self.assertEqual(out['receipt']['verdict'],'OBSERVED');self.assertEqual(out['receipt'],self.stop(r,ready,'stop-natural'))
        self.fx._closed_port(ready['port']);self.s.check_integrity()

    def crash(self,mode):
        p=self.fx.plan('tls','1.3',port=0);r=self.fx.create(p);marker=self.f.scratch/('crash-'+mode)
        proc=self.child(CHILD_CRASH,r,marker,mode)
        self.assertTrue(wait_for(lambda:(marker.exists() and bool(marker.stat().st_size)) or proc.poll() is not None,20));self.assertTrue(marker.exists())
        ready=json.loads(marker.read_text(encoding='utf-8'));req=self.req(ready)
        self.assertEqual(self.pending(ready['attempt_id']),int(mode=='after'));self.s.check_integrity()
        proc.kill();proc.wait(timeout=5)
        from x509_provisioning_lab.communication import native_runtime as rt
        def idle():
            slots=[d for d in (self.s.base/rt.RUNTIME_NAME).iterdir() if (d/'owner.json').exists()]
            for d in slots:
                with rt.lease(d,'worker.lock') as unlocked:
                    if not unlocked:return False
            return True
        self.assertTrue(wait_for(idle,12));self.g=self.f.g();self.s=self.g._store
        self.assertEqual(self.g.status(self.f.scope,'lab',r['run_id'])['state'],'UNKNOWN')
        if mode=='after':self.f.fail('CM_UNKNOWN',self.g.peer_stop,self.f.scope,'lab',r['run_id'],req,'crash-stop')
        else:self.assertIsNone(self.s.replay(self.f.scope.actor,'lab','peer-stop',[r['run_id'],req.model_dump(mode='json')],'crash-stop'))
        self.g.abandon(self.f.admin,'lab',r['run_id'],Abandon(expected_revision=1,quiesced=True,reason='OFFLINE_INSPECTION'),'recover-crash')
        self.s.check_integrity();self.fx._closed_port(ready['port'])
        new=self.g.peer_start(self.f.scope,'lab',r['run_id'],Start(expected_revision=2,previous_attempt=req.attempt_id),'retry-crash')
        if mode=='after':self.f.fail('CM_UNKNOWN',self.g.peer_stop,self.f.scope,'lab',r['run_id'],req,'crash-stop')
        self.assertEqual(new['fence'],2);self.assertEqual(self.stop(r,new,'new-stop')['verdict'],'STOPPED');self.s.check_integrity()

    def test_parent_killed_before_stop_commit(self):self.crash('before')
    def test_parent_killed_after_stop_commit(self):self.crash('after')

    def test_stop_receipt_at_soft_limit(self):
        self.g=self.fx.g=self.f.g(limits=Limits(max_db_bytes=1024*1024));self.s=self.fx.s=self.g._store
        p=self.fx.plan('mtls','1.3',port=0);r,ready=self.fx._start_peer(p)
        _,pin=self.s.plan('lab',r['run_id'])
        for i in range(999):
            try:self.s.create(self.f.scope.actor,'lab',p,{'server':{'padding':'x'*8192}},pin,f'fill-{i}')
            except LabError as exc:self.assertEqual(exc.code,'CM_LIMIT');break
        else:self.fail('DB limit not reached')
        with self.s.transaction() as c:
            _,hard,res=self.s._capacity(c);self.assertGreater(sum(res[ready['attempt_id']]),0)
            self.assertLessEqual(c.execute('PRAGMA page_count').fetchone()[0]+self.s._reserved(res),hard)
        receipt=self.stop(r,ready);self.assertEqual(receipt['verdict'],'STOPPED');self.assertEqual(self.stop(r,ready),receipt)
        with self.s.transaction() as c:
            _,hard,res=self.s._capacity(c);self.assertFalse(res);self.assertLessEqual(c.execute('PRAGMA page_count').fetchone()[0],hard)
        self.s.check_integrity();self.fx._closed_port(ready['port'])

    def test_buffered_surplus_request_rejected_before_reply(self):
        for version in ('1.2','1.3'):
            for protocol in ('tls_echo','https'):
                p=self.fx.plan('tls',version,protocol,port=0);r,ready=self.fx._start_peer(p);nonce=ready['nonce']
                message=probe.request(nonce) if protocol=='https' else ('x509lab-probe:'+nonce+'\n').encode()
                proc,_=self.fx._dut(p,server=False,port=ready['port'],nonce=nonce,bad=message+b'X'*4097)
                reply=self.fx._finish_dut(proc);self.assertEqual(reply['received_bytes'],0)
                status=self.fx._finish_peer(r);self.assertEqual(status['verdict'],'OBSERVED',status)
                self.assertEqual(status['native_result']['server']['outcome'],'PROBE_REJECTED');self.fx._closed_port(ready['port'])
        self.s.check_integrity()

    def test_buffered_surplus_response_rejected(self):
        dut=ct.DUT.replace('s.sendall(data)\n                nonce=data','s.sendall(data+b"X"*4097)\n                nonce=data').replace('+nonce.encode())', '+nonce.encode()+b"X"*4097)')
        with patch.object(ct,'DUT',dut):
            for version in ('1.2','1.3'):
                for protocol in ('tls_echo','https'):
                    bare=self.fx.plan('tls',version,protocol,reverse=True);proc,d=self.fx._dut(bare,server=True)
                    self.assertTrue(wait_for(lambda:(d/'port').is_file() and bool((d/'port').read_text()),10))
                    p=self.fx.plan('tls',version,protocol,reverse=True,port=int((d/'port').read_text()));r,_=self.fx._start_peer(p)
                    proc.communicate(timeout=20);status=self.fx._finish_peer(r)
                    self.assertEqual(status['verdict'],'OBSERVED',status);self.assertEqual(status['native_result']['client']['outcome'],'PROBE_REJECTED')
        self.s.check_integrity()

    def test_late_surplus_at_tls_shutdown_is_probe_rejection(self):
        # Extra data is sent only AFTER the valid response. A response cannot
        # be retroactively withheld, but this cannot become a successful proof.
        dut=ct.DUT.replace('        with s.unwrap():pass','        s.sendall(b"X"*4097)\n        with s.unwrap():pass')
        with patch.object(ct,'DUT',dut):
            for version in ('1.2','1.3'):
                p=self.fx.plan('tls',version,port=0);r,ready=self.fx._start_peer(p)
                proc,_=self.fx._dut(p,server=False,port=ready['port'],nonce=ready['nonce'])
                proc.communicate(timeout=20);status=self.fx._finish_peer(r)
                self.assertEqual(status['verdict'],'OBSERVED',status)
                endpoint=status['native_result']['server'];self.assertEqual((endpoint['phase'],endpoint['outcome']),('SHUTDOWN','PROBE_REJECTED'))
                self.assertNotIn('probe_sha256',endpoint)
        self.s.check_integrity()
