"""Review CR-01/02: real subtest outcomes and real cross-process startup races."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import io
import errno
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

from ci_diagnostics import run_with_progress
from x509_provisioning_lab.lifecycle import store as lc
from x509_provisioning_lab.lifecycle.gateway import LifecycleGateway
from x509_provisioning_lab.lifecycle.models import Target
from x509_provisioning_lab.lifecycle.scope import LifecycleScope
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.models import LabCreate
from x509_provisioning_lab.v2.service import Service
from x509_provisioning_lab.v2.store import Store
from x509_provisioning_lab.fault.store import FaultStore
from x509_provisioning_lab.cli import resolve_lab_root
from x509_provisioning_lab.core import LabCAError
from link_test_support import redirected_file

ROOT = Path(__file__).resolve().parents[1]
LOCK_NAME = 'lifecycle-repository.init.lock'


class OutcomeTests(unittest.TestCase):
    def outcome(self, events, teardown=None):
        class Example(unittest.TestCase):
            def test_mixed(self):
                for i, event in enumerate(events):
                    with self.subTest(index=i):
                        if event == 'FAIL': self.fail('fixture only')
                        if event == 'ERROR': raise RuntimeError('fixture only')
                        if event == 'SKIP': self.skipTest('fixture only')
            def tearDown(self):
                if teardown == 'ERROR': raise RuntimeError('fixture only')
                if teardown == 'SKIP': self.skipTest('fixture only')
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'trace.txt'
            r = run_with_progress(unittest.defaultTestLoader.loadTestsFromTestCase(Example), p, stream=io.StringIO())
            rows = [json.loads(line) for line in p.read_text(encoding='utf-8').splitlines()]
            self.assertEqual([row['event'] for row in rows], ['START','FINISH'])
            self.assertNotIn('fixture only', p.read_text(encoding='utf-8'))
            return r.wasSuccessful(), rows[-1]['outcome']

    def test_failure_followed_by_skip(self):
        self.assertEqual(self.outcome(['FAIL','SKIP']), (False,'FAIL'))
        self.assertEqual(self.outcome(['SKIP','FAIL']), (False,'FAIL'))

    def test_error_followed_by_skip_or_failure(self):
        for events in (['ERROR','SKIP'],['ERROR','FAIL'],['FAIL','ERROR'],['SKIP','ERROR']):
            with self.subTest(events=events): self.assertEqual(self.outcome(events), (False,'ERROR'))

    def test_teardown_does_not_erase_failure(self):
        self.assertEqual(self.outcome(['FAIL'], 'SKIP'), (False,'FAIL'))
        self.assertEqual(self.outcome(['FAIL'], 'ERROR'), (False,'ERROR'))

    def test_success_and_partial_skip(self):
        self.assertEqual(self.outcome(['PASS','PASS']), (True,'PASS'))
        self.assertEqual(self.outcome(['PASS','SKIP','PASS']), (True,'SKIP'))

    def test_expected_failure_and_unexpected_success(self):
        class Example(unittest.TestCase):
            @unittest.expectedFailure
            def test_xfail(self): self.fail('fixture only')
            @unittest.expectedFailure
            def test_xpass(self): pass
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'trace.txt'
            r=run_with_progress(unittest.defaultTestLoader.loadTestsFromTestCase(Example),p,stream=io.StringIO())
            self.assertFalse(r.wasSuccessful())
            self.assertEqual([x['outcome'] for x in map(json.loads,p.read_text().splitlines()) if x['event']=='FINISH'], ['EXPECTED_FAILURE','UNEXPECTED_SUCCESS'])


# The first process pauses after mkdir, before exclusive creation of the DB.
# The second reports an actual OS-lock contention event, not a guessed sleep.
# The fallback for an unpatched baseline lets it complete (incorrectly) early.
WORKER = r'''
import json,os,sys,time
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from x509_provisioning_lab.lifecycle import store as lc
from x509_provisioning_lab.lifecycle.gateway import LifecycleGateway
from x509_provisioning_lab.lifecycle.scope import LifecycleScope
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.service import Service
from x509_provisioning_lab.v2.store import Store
art=Path(sys.argv[1]); signals=Path(sys.argv[2]); mode=sys.argv[3]
normal=Service(Store(art/'v2-repository'))
scope=LifecycleScope('admin',admin=True)

def gateway():
    g=LifecycleGateway(normal,enabled=True)
    try: result=g.readiness(scope,'lab')['status']
    except LabError as exc: result=exc.code
    print(json.dumps({'status':result,'has_store':g._store is not None}),flush=True)

def pause(*args,**kwargs):
    (signals/'paused').touch()
    until=time.monotonic()+45
    while not (signals/'release').exists():
        if time.monotonic()>until: raise RuntimeError('Test barrier timeout')
        time.sleep(.02)
    return original(*args,**kwargs)

if mode=='before_db':
    original=lc.write_file
    with patch.object(lc,'write_file',side_effect=pause): gateway()
elif mode=='before_mkdir':
    original=Path.mkdir
    def mkdir(path,*args,**kwargs):
        if path==art/'lifecycle-repository': return pause(path,*args,**kwargs)
        return original(path,*args,**kwargs)
    with patch.object(Path,'mkdir',mkdir): gateway()
elif mode=='during_schema':
    original=lc.LifecycleStore._connect
    from contextlib import contextmanager
    @contextmanager
    def connect(self,*args,**kwargs):
        with original(self,*args,**kwargs) as conn:
            if kwargs.get('create') and conn.execute('PRAGMA user_version').fetchone()[0]==0:
                # A real SQLite write transaction exists at the crash point.
                conn.execute('BEGIN IMMEDIATE');conn.execute('CREATE TABLE crash_marker(x)')
                (signals/'paused').touch()
                until=time.monotonic()+45
                while not (signals/'release').exists():
                    if time.monotonic()>until: raise RuntimeError('Test barrier timeout')
                    time.sleep(.02)
                conn.rollback()
            yield conn
    with patch.object(lc.LifecycleStore,'_connect',connect): gateway()
elif mode=='during_migration':
    original=lc.LifecycleStore._migrate
    def migrate(self):
        return pause(self)
    with patch.object(lc.LifecycleStore,'_migrate',migrate): gateway()
elif mode=='opener':
    attempt=getattr(lc,'_try_init_lock',None)
    if attempt is None: gateway()
    else:
        def observe(fd):
            acquired=attempt(fd)
            if not acquired: (signals/'contended').touch()
            return acquired
        with patch.object(lc,'_try_init_lock',side_effect=observe): gateway()
else: raise RuntimeError('Unknown test mode')
'''


class InitializationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name);self.art=self.root/'artifacts';self.art.mkdir()
        self.signals=self.root/'signals';self.signals.mkdir()
        self.base=self.art/'lifecycle-repository';self.db=self.base/'lifecycle.sqlite3';self.lock=self.art/LOCK_NAME
        self.normal=Service(Store(self.art/'v2-repository'));self.normal.create_lab(LabCreate(lab_id='lab'))
        self.scope=LifecycleScope('admin',admin=True)
        self.children=[];self.addCleanup(self.cleanup_children)
    def cleanup_children(self):
        (self.signals/'release').touch()
        for p in self.children:
            if p.poll() is None:p.kill()
            p.communicate(timeout=20)
    def child(self,mode):
        env={**os.environ,'PYTHONPATH':str(ROOT/'src'),'PYTHONUTF8':'1'}
        p=subprocess.Popen([sys.executable,'-u','-c',WORKER,str(self.art),str(self.signals),mode],cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding='utf-8')
        self.children.append(p);return p
    def wait_for(self,name,p,allow_exit=False):
        until=time.monotonic()+30
        while not (self.signals/name).exists():
            if p.poll() is not None:
                if allow_exit:return False
                self.fail('Child exited before barrier: '+p.communicate()[1][-2000:])
            self.assertLess(time.monotonic(),until,'Child barrier timed out: '+name)
            time.sleep(.02)
        return True
    def result(self,p):
        out,err=p.communicate(timeout=35)
        self.assertEqual(p.returncode,0,err[-2000:]);return json.loads(out)
    def gateway(self):return LifecycleGateway(self.normal,enabled=True)
    def assert_unready(self):
        g=self.gateway();self.assertIsNone(g._store)
        with self.assertRaises(LabError) as cm:g.readiness(self.scope,'lab')
        self.assertEqual(cm.exception.code,'LC_NOT_READY')
    def test_two_processes_first_initialization(self):
        a=self.child('before_db');self.wait_for('paused',a)
        self.assertTrue(self.base.is_dir());self.assertFalse(self.db.exists())
        b=self.child('opener');contended=self.wait_for('contended',b,allow_exit=True)
        (self.signals/'release').touch()
        self.assertEqual(self.result(a),{'status':'OK','has_store':True})
        self.assertEqual(self.result(b),{'status':'OK','has_store':True})
        self.assertTrue(contended,'Second process did not wait on actual OS lock')
        self.assertEqual(self.lock.stat().st_size,0)
    def test_crash_after_mkdir_releases_lock_but_preserves_incomplete(self):
        a=self.child('before_db');self.wait_for('paused',a)
        b=self.child('opener');self.assertTrue(self.wait_for('contended',b,allow_exit=True))
        a.kill();a.communicate(timeout=20)
        self.assertEqual(self.result(b),{'status':'LC_NOT_READY','has_store':False})
        self.assertTrue(self.base.is_dir());self.assertFalse(self.db.exists())
        self.assert_unready()
    def test_crash_before_mkdir_allows_fresh_initialization(self):
        a=self.child('before_mkdir');self.wait_for('paused',a)
        self.assertFalse(self.base.exists())
        b=self.child('opener');self.assertTrue(self.wait_for('contended',b,allow_exit=True))
        a.kill();a.communicate(timeout=20)
        self.assertEqual(self.result(b),{'status':'OK','has_store':True})
        self.assertEqual(self.gateway().readiness(self.scope,'lab')['schema'],5)
    def test_crash_during_schema_does_not_recreate_db(self):
        a=self.child('during_schema');self.wait_for('paused',a)
        b=self.child('opener');self.assertTrue(self.wait_for('contended',b,allow_exit=True))
        a.kill();a.communicate(timeout=20)
        self.assertEqual(self.result(b),{'status':'LC_NOT_READY','has_store':False})
        self.assertTrue(self.db.is_file())
        with closing(sqlite3.connect(self.db)) as c:
            self.assertEqual(c.execute('PRAGMA user_version').fetchone()[0],0)
            self.assertEqual(c.execute("SELECT count(*) FROM sqlite_master WHERE name='deployments'").fetchone()[0],0)
        self.assert_unready()
    def test_existing_healthy_repository_concurrent_open_and_retention(self):
        s=self.gateway()._store;target=Target(lab='lab',kind='leaf',logical='dut');saved=s.create_target(target,'admin')
        p=[self.child('opener') for _ in range(3)]
        for child in p:self.assertEqual(self.result(child),{'status':'OK','has_store':True})
        self.assertEqual(s.get_target(target),saved)
        with ThreadPoolExecutor(max_workers=4) as ex:
            results=list(ex.map(lambda _:self.gateway().readiness(self.scope,'lab')['status'], range(4)))
        self.assertEqual(results,['OK']*4)
    def test_lock_timeout_is_bounded_and_does_not_modify_db(self):
        a=self.child('before_db');self.wait_for('paused',a)
        with patch.object(lc,'_INIT_TIMEOUT_SECONDS',0.1):self.assert_unready()
        self.assertFalse(self.db.exists())
        (self.signals/'release').touch();self.assertEqual(self.result(a)['status'],'OK')
        self.assertEqual(self.gateway().readiness(self.scope,'lab')['status'],'OK')
    def test_existing_missing_db_is_never_recreated(self):
        self.gateway();self.db.unlink();self.assert_unready();self.assertFalse(self.db.exists())
    def test_disabled_does_not_create_lock(self):
        g=LifecycleGateway(self.normal,enabled=False)
        self.assertIsNone(g._store);self.assertFalse(self.base.exists());self.assertFalse(self.lock.exists())
    def test_unsafe_lock_hardlink_directory_nonempty_refused(self):
        self.lock.mkdir();self.assert_unready();self.lock.rmdir()
        self.lock.write_bytes(b'preserve');self.assert_unready();self.assertEqual(self.lock.read_bytes(),b'preserve');self.lock.unlink()
        other=self.root/'other';other.touch();os.link(other,self.lock)
        try:self.assert_unready();self.assertFalse(self.base.exists())
        finally:self.lock.unlink()
    def test_unsafe_lock_real_link_refused(self):
        self.lock.touch()
        with redirected_file(self.lock,self.root,'test_lifecycle_init_lock_real_link') as mode:
            self.assert_unready();self.assertFalse(self.base.exists())
            if mode=='file_symlink':
                target=self.lock.resolve(strict=True);moved=target.with_name('temporarily-absent')
                target.rename(moved)
                try:self.assert_unready();self.assertFalse(self.base.exists())
                finally:moved.rename(target)
    def test_lock_namespace_reserved(self):
        for name in (LOCK_NAME,LOCK_NAME.upper(),LOCK_NAME+'.',LOCK_NAME+' ',LOCK_NAME+'/sub'):
            with self.assertRaises(LabCAError):resolve_lab_root(Path(name))
        nested=self.lock/'sub';nested.mkdir(parents=True)
        try:
            for cls in (Store,FaultStore,lc.LifecycleStore):
                with self.assertRaises(LabError) as cm:cls(nested)
                self.assertEqual(cm.exception.code,'UNSAFE_PATH')
            self.assertEqual(list(nested.iterdir()),[])
        finally:nested.rmdir();self.lock.rmdir()
        self.assertFalse(self.lock.exists())

    def test_existing_legacy_migration_is_serialized(self):
        self.base.mkdir()
        with closing(sqlite3.connect(self.db)) as c, c:
            for sql in lc.LEGACY_DDL:c.execute(sql)
            c.execute('PRAGMA user_version=1')
        a=self.child('during_migration');self.wait_for('paused',a)
        b=self.child('opener');self.assertTrue(self.wait_for('contended',b,allow_exit=True))
        (self.signals/'release').touch()
        for p in (a,b):self.assertEqual(self.result(p),{'status':'OK','has_store':True})
        with closing(sqlite3.connect(self.db)) as c:
            self.assertEqual(c.execute('PRAGMA user_version').fetchone()[0],5)
            self.assertEqual(c.execute('PRAGMA quick_check').fetchone()[0],'ok')

    def test_lock_reparse_permission_and_io_errors_fail_closed(self):
        self.lock.touch();original=Path.lstat;info=original(self.lock)
        for error in (PermissionError(errno.EACCES,'fixture'), OSError(errno.EIO,'fixture')):
            def broken(path,*args,**kwargs):
                if path==self.lock:raise error
                return original(path,*args,**kwargs)
            with patch.object(Path,'lstat',broken):self.assert_unready()
        def marked(path,*args,**kwargs):
            if path==self.lock:return SimpleNamespace(st_mode=info.st_mode,st_nlink=info.st_nlink,st_file_attributes=0x400)
            return original(path,*args,**kwargs)
        with patch.object(Path,'lstat',marked):self.assert_unready()
        self.assertFalse(self.base.exists());self.assertEqual(self.lock.read_bytes(),b'')
