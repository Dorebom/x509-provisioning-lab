"""WS-02B: real processes, leases, negative observations and resource limits."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import unittest
from unittest.mock import patch
from pydantic import ValidationError
from x509_provisioning_lab.communication import native, native_worker, native_runtime as rt
from x509_provisioning_lab.communication.models import Plan, Start, Abandon
from x509_provisioning_lab.communication.store import Limits
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.models import LabCreate
from x509_provisioning_lab.v2.store import canonical, write_file
import test_communication_foundation as cf

# Test-only instrumentation wraps the actual entry point. The worker obtains
# its actual OS lease and reads the real framed payload before signalling ready.
# No product fault-injection environment variable or CLI option is added.
HARNESS=r'''
import importlib.util, os, sys, pathlib, time, base64, threading
entry, directory, nonce, sync, mode = sys.argv[1:]
spec=importlib.util.spec_from_file_location('native_worker_fixture',entry)
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
sys.argv=[entry,directory,nonce]
sync=pathlib.Path(sync)
original=w.run
if mode=='error':
    peer=w._peer
    def fail(*a,**kw):
        peer(*a,**kw)
        if a[-1]:raise RuntimeError('test fixture internal exception')
    w._peer=fail
elif mode=='parallel':
    # Bound the fixture-only rendezvous separately from the real TLS deadline.
    def watchdog():
        threading.Event().wait(40);os._exit(2)
    w.watchdog=watchdog
    def hold(payload,d):
        (sync/(d.name+'.ready')).write_text('ready')
        until=time.monotonic()+30
        while not (sync/'go').exists():
            if time.monotonic()>until:raise TimeoutError()
            time.sleep(.02)
        return original(payload,d)
    w.run=hold
elif mode in ('parent-death','both-death'):
    def pause(payload,d):
        # Crash during actual credential setup (encrypted material only).
        (d/'server.encrypted').write_bytes(base64.b64decode(payload['material']['server']['leaf.key.pem']))
        (sync/'ready').write_text(d.name)
        while not (sync/'die').exists():time.sleep(.02)
        os._exit(17)
    w.run=pause
os._exit(w.main())
'''

SUPERVISOR=r'''
import sys,time,pathlib,os
from unittest.mock import patch
from x509_provisioning_lab.communication import native
from x509_provisioning_lab.communication.gateway import CommunicationGateway
from x509_provisioning_lab.communication.models import Start
from x509_provisioning_lab.communication.scope import CommunicationScope
from x509_provisioning_lab.v2.service import Service
from x509_provisioning_lab.v2.store import Store
from test_communication_foundation import SECRETS
art,run_id,sync,mode,script=sys.argv[1:]
sync=pathlib.Path(sync)
g=CommunicationGateway(Service(Store(pathlib.Path(art)/'v2-repository'),SECRETS),enabled=True)
real=native._bounded_process
def invoke(args,**kwargs):
    result=real([args[0],'-I','-c',script,*args[2:],str(sync),mode],**kwargs)
    if mode=='both-death':
        (sync/'child-exited').write_text(str(result.returncode))
        # Simulate parent loss before the finally cleanup/receipt transaction.
        time.sleep(30)
    return result
with patch.object(native,'_bounded_process',side_effect=invoke):
    g.execute_native(CommunicationScope('cm',labs=frozenset({'lab'}),communication_access=True,private_export=True),'lab',run_id,Start(expected_revision=0),'start')
'''


def wait_for(pred, timeout=20):
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        if pred():return True
        time.sleep(.025)
    return bool(pred())


class WS02B(unittest.TestCase):
    def setUp(self):
        self.f=cf.Foundation('test_strict_models_and_no_arbitrary_endpoints')
        self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.plan=self.f.fixture();self.g=self.f.g();self.s=self.g._store

    def create(self,lab='lab',plan=None,key='create'):
        return self.g.create_run(self.f.admin if lab!='lab' else self.f.scope,lab,plan or self.plan,key)

    def execute(self,r,lab='lab',key='start',rev=0,previous=None):
        return self.g.execute_native(self.f.admin if lab!='lab' else self.f.scope,lab,r['run_id'],Start(expected_revision=rev,previous_attempt=previous),key)

    def recover(self,r,lab='lab',revision=1):
        return self.g.abandon(self.f.admin,lab,r['run_id'],Abandon(expected_revision=revision,quiesced=True,reason='INTERRUPTED'),'recover')

    def _invoke(self,mode,sync=None):
        real=native._bounded_process
        def run(args,**kwargs):
            if mode=='parallel':kwargs['timeout']=40
            return real([args[0],'-I','-c',HARNESS,*args[2:],str(sync or self.f.scratch),mode],**kwargs)
        return run

    def test_internal_fault_is_unknown_not_closed_fail(self):
        r=self.create()
        with patch.object(native,'_bounded_process',side_effect=self._invoke('error')):
            self.f.fail('CM_UNKNOWN',self.execute,r)
        status=self.g.status(self.f.scope,'lab',r['run_id'])
        self.assertEqual((status['state'],status['verdict']),('UNKNOWN','UNKNOWN'))
        self.f.fail('CM_UNKNOWN',self.execute,r)
        with self.s.transaction() as c:
            self.assertEqual(c.execute("SELECT count(*) FROM results r JOIN calls c USING(call_id) WHERE c.action='begin'").fetchone()[0],0)
            self.assertEqual(c.execute("SELECT count(*) FROM events WHERE kind='KEY_USE'").fetchone()[0],1)
        self.recover(r)
        self.assertEqual(self.execute(r,key='retry',rev=2,previous=status['attempt']['attempt_id'])['verdict'],'PASS')

    def test_pre_certificate_eof_is_not_certificate_rejection(self):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0));listener.listen(1)
            with socket.create_connection(listener.getsockname(),timeout=2) as client:
                accepted,_=listener.accept();accepted.close()
                context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                result=native_worker._endpoint(client,context,self.plan.model_dump(mode='json'),{},False,time.monotonic()+3)
        self.assertEqual((result['phase'],result['outcome']),('HANDSHAKE','IO_FAILURE'))

    def test_result_oracle_rejects_ambiguous_and_legacy_new_receipt(self):
        r=self.create();intent=self.f.start(self.g,r)
        self.g.acquire_material(self.f.scope,'lab',r['run_id'],intent['attempt_id'],intent['fence'])
        fields=dict(mode=self.plan.mode,protocol=self.plan.protocol,tls_version=self.plan.tls_version,
                    client=dict(phase='POLICY',outcome='INTERNAL_ERROR',version='TLSv1.3'),
                    server=dict(phase='APPLICATION',outcome='IO_FAILURE',version='TLSv1.3'))
        with self.assertRaises(ValidationError):native.NativeResult.model_validate(dict(fields,classification='v2',verdict='FAIL'))
        for result in (native.NativeResult.model_validate(dict(fields,classification='v2',verdict='ERROR')),
                       native.NativeResult.model_validate(dict(fields,verdict='FAIL'))):
            self.f.fail('CM_UNKNOWN',self.s.complete_native,self.f.scope.actor,'lab',r['run_id'],intent['attempt_id'],intent['fence'],result)
        self.assertEqual(self.g.status(self.f.scope,'lab',r['run_id'])['state'],'UNKNOWN')

    def test_stdout_overflow_is_bounded_and_reaped(self):
        # Real child sends much more than the cap. Must terminate promptly,
        # even with stdout pipe backpressure and a parent input writer.
        program="import sys,struct,time; n=struct.unpack('!I',sys.stdin.buffer.read(4))[0];sys.stdin.buffer.read(n);sys.stdout.buffer.write(b'x'*1048576);sys.stdout.flush();time.sleep(30)"
        start=time.monotonic()
        self.f.fail('CM_UNKNOWN',native._bounded_process,[sys.executable,'-I','-c',program],input=b'x',env=os.environ.copy(),timeout=5)
        self.assertLess(time.monotonic()-start,10)

    def test_oversize_raw_input_rejected_before_encoding(self):
        p=self.plan;_,_,m=self.g._resolve(self.f.scope,'lab',p,material=True)
        m['client_trust']=b'x'*(rt.MAX_MATERIAL+1)
        with patch.object(native,'_encode',side_effect=AssertionError('allocated before checking')):
            self.f.fail('CM_LIMIT',native.run_native,p,m,cf.SECRETS.leaf)

    def test_four_real_workers_overlap_and_quotas(self):
        labs=['lab','other','lab3','lab4','lab5'];plans={'lab':self.plan}
        for lab in labs[1:]:
            if lab!='other':self.f.n.create_lab(LabCreate(lab_id=lab))
            plans[lab]=self.f.fixture(lab)
        runs={lab:self.create(lab,plans[lab]) for lab in labs}
        extra=self.create('lab',key='extra')
        sync=self.f.scratch/'parallel';sync.mkdir()
        with patch.object(native,'_bounded_process',side_effect=self._invoke('parallel',sync)),ThreadPoolExecutor(max_workers=4) as pool:
            futures=[pool.submit(self.execute,runs[lab],lab) for lab in labs[:4]]
            try:
                self.assertTrue(wait_for(lambda:len(list(sync.glob('*.ready')))==4,25),[x.done() for x in futures])
                self.f.fail('CM_LIMIT',self.execute,runs['lab5'],'lab5')
                self.f.fail('CM_LIMIT',self.execute,extra,key='start-extra')
                self.f.fail('CM_UNKNOWN',self.recover,runs['lab'])
                # A second real repository open must not reap live slots.
                fresh=self.f.g();self.assertIsNotNone(fresh._store)
                with self.s.transaction() as c:
                    self.assertEqual(c.execute("SELECT count(*) FROM attempts WHERE state='INTENT_RECORDED'").fetchone()[0],4)
            finally:(sync/'go').write_text('go')
            receipts=[f.result(timeout=30) for f in futures]
        self.assertTrue(all(x['verdict']=='PASS' for x in receipts))
        self.assertEqual(self.execute(runs['lab5'],'lab5')['verdict'],'PASS')
        self.s.check_integrity()

    def _crash(self,mode):
        r=self.create();sync=self.f.scratch/'crash';sync.mkdir()
        root=Path(__file__).resolve().parents[1]
        env=os.environ.copy();env['PYTHONPATH']=os.pathsep.join(map(str,(root/'src',root/'tests')))
        p=subprocess.Popen([sys.executable,'-c',SUPERVISOR,str(self.f.art),r['run_id'],str(sync),mode,HARNESS],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            self.assertTrue(wait_for(lambda:(sync/'ready').is_file() or p.poll() is not None,20))
            self.assertTrue((sync/'ready').is_file(),p.poll())
            directory=self.s.base/rt.RUNTIME_NAME/(sync/'ready').read_text()
            self.assertTrue((directory/'server.encrypted').is_file())
            self.f.fail('CM_UNKNOWN',self.recover,r)
            if mode=='both-death':
                (sync/'die').write_text('die')
                self.assertTrue(wait_for(lambda:(sync/'child-exited').exists(),10))
                self.assertEqual((sync/'child-exited').read_text(),'17')
            p.kill();p.wait(timeout=5)
            def idle():
                with rt.lease(directory,'worker.lock') as ok:return ok
            self.assertTrue(wait_for(idle,8),'worker retained lease after supervisor death')
            self.assertTrue((directory/'server.encrypted').exists(),'test did not leave material')
            self.g=self.f.g();self.assertIsNotNone(self.g._store)
            self.assertFalse((directory/'server.encrypted').exists())
            self.assertFalse((directory/'owner.json').exists())
            status=self.g.status(self.f.scope,'lab',r['run_id'])
            self.assertEqual(status['state'],'UNKNOWN');self.f.fail('CM_UNKNOWN',self.execute,r)
            self.recover(r)
            self.assertEqual(self.execute(r,key='retry',rev=2,previous=status['attempt']['attempt_id'])['verdict'],'PASS')
        finally:
            if p.poll() is None:p.kill();p.wait(timeout=5)

    def test_real_parent_death_reaps_on_restart(self):self._crash('parent-death')
    def test_real_parent_and_worker_loss_reaps_on_restart(self):self._crash('both-death')

    def test_stale_nonce_cannot_read_payload_or_connect(self):
        r=self.create();intent=self.f.start(self.g,r)
        with ExitStack() as lifetime:
            directory,nonce=rt.claim(self.s.base,'lab',r['run_id'],intent,lifetime)
        # Reap before stale process gets its worker lock. New slot assignment
        # changes nonce and old invocation must fail before reading credentials.
        rt.recover_idle(self.s.base)
        with ExitStack() as lifetime:
            new,nonce2=rt.claim(self.s.base,'lab',r['run_id'],intent,lifetime)
            self.assertEqual(new,directory);self.assertNotEqual(nonce,nonce2)
            args=[sys.executable,'-I',str(Path(native_worker.__file__)),str(directory),nonce]
            p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            try:
                self.assertEqual(p.wait(timeout=6),2)
                self.assertEqual(p.stdout.read(),b'')
            finally:
                if p.poll() is None:p.kill();p.wait(timeout=5)
                p.stdin.close();p.stdout.close()
        self.assertFalse(any((directory/n).exists() for n in rt.MATERIAL_NAMES))
        rt.recover_idle(self.s.base);self.recover(r)

    def test_recovery_refuses_hardlink_and_unknown_member(self):
        r=self.create();intent=self.f.start(self.g,r)
        with ExitStack() as lifetime:
            directory,nonce=rt.claim(self.s.base,'lab',r['run_id'],intent,lifetime)
        outside=self.f.scratch/'outside';outside.write_bytes(b'preserve')
        bad=directory/'server.encrypted';os.link(outside,bad)
        with self.assertRaises(LabError):rt.recover_idle(self.s.base)
        self.assertEqual(outside.read_bytes(),b'preserve');self.assertTrue(bad.exists())
        bad.unlink();unknown=directory/'unknown';unknown.write_bytes(b'preserve')
        with self.assertRaises(LabError):rt.recover_idle(self.s.base)
        self.assertTrue(unknown.exists());unknown.unlink()
        rt.recover_idle(self.s.base);self.recover(r)

    def test_four_attempts_complete_at_soft_limit(self):
        self.g=self.f.g(limits=Limits(max_db_bytes=1024*1024));self.s=self.g._store
        labs=['lab','other','lab3','lab4'];plans={'lab':self.plan};runs={}
        for lab in labs[1:]:
            if lab!='other':self.f.n.create_lab(LabCreate(lab_id=lab))
            plans[lab]=self.f.fixture(lab)
        for lab in labs:runs[lab]=self.create(lab,plans[lab])
        sync=self.f.scratch/'capacity';sync.mkdir()
        with patch.object(native,'_bounded_process',side_effect=self._invoke('parallel',sync)),ThreadPoolExecutor(max_workers=4) as pool:
            futures=[pool.submit(self.execute,runs[lab],lab) for lab in labs]
            try:
                self.assertTrue(wait_for(lambda:len(list(sync.glob('*.ready')))==4,25))
                _,pin=self.s.plan('lab',runs['lab']['run_id'])
                for i in range(999):
                    try:self.s.create('cm','lab',self.plan,{'server':{'padding':'x'*8192}},pin,f'fill-{i}')
                    except LabError as e:self.assertEqual(e.code,'CM_LIMIT');break
                else:self.fail('soft limit not reached')
            finally:(sync/'go').write_text('go')
            self.assertTrue(all(f.result(timeout=30)['verdict']=='PASS' for f in futures))
        with self.s.transaction() as c:
            _,hard,remaining=self.s._capacity(c)
            self.assertFalse(remaining);self.assertLessEqual(c.execute('PRAGMA page_count').fetchone()[0],hard)

    def test_legacy_receipt_is_readable_but_not_reclassified(self):
        # Construct the exact old immutable shape through the historical store
        # transaction; no new worker may create an unversioned observation.
        r=self.create();intent=self.f.start(self.g,r)
        self.g.acquire_material(self.f.scope,'lab',r['run_id'],intent['attempt_id'],intent['fence'])
        fields=dict(mode=self.plan.mode,protocol=self.plan.protocol,tls_version=self.plan.tls_version,
                    client=dict(phase='HANDSHAKE',outcome='TLS_REJECTED',version=None),
                    server=dict(phase='HANDSHAKE',outcome='IO_FAILURE',version=None),verdict='FAIL')
        with self.s.transaction(True,recovery=True) as c:
            self.s._admit(c,recovery_attempt=intent['attempt_id'])
            c.execute("UPDATE attempts SET state='CLOSED' WHERE attempt_id=?",(intent['attempt_id'],))
            c.execute("UPDATE runs SET state='CLOSED',revision=revision+1 WHERE run_id=?",(r['run_id'],))
            call=c.execute("SELECT call_id FROM calls WHERE attempt_id=?",(intent['attempt_id'],)).fetchone()[0]
            receipt=dict(run_id=r['run_id'],attempt_id=intent['attempt_id'],fence=1,revision=2,state='CLOSED',worker_started=True,verdict='FAIL',native_result=fields,test_only=True)
            c.execute('INSERT INTO results VALUES(?,?)',(call,canonical(receipt).decode()))
        self.g=self.f.g();self.assertEqual(self.execute(r,key='begin'),receipt)
        self.assertNotIn('classification',self.g.status(self.f.scope,'lab',r['run_id'])['native_result'])
        self.g._store.check_integrity()

    def test_owner_binding_corruption_blocks_recovery(self):
        r=self.create();intent=self.f.start(self.g,r)
        with ExitStack() as lifetime:
            directory,nonce=rt.claim(self.s.base,'lab',r['run_id'],intent,lifetime)
        record=rt.owner(directory);bad=dict(record,fence=2)
        (directory/'owner.json').write_bytes(canonical(bad))
        self.f.fail('CM_NOT_READY',self.recover,r)
        self.assertEqual(self.g.status(self.f.scope,'lab',r['run_id'])['state'],'UNKNOWN')
        self.assertIsNone(self.f.g()._store)
        self.assertEqual(rt.owner(directory),bad)
        (directory/'owner.json').write_bytes(canonical(record))
        self.recover(r)
