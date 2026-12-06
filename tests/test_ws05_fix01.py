"""Regression checks for Windows TLS close handling and source cache isolation."""
import errno
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_fault_integration import assess_exchange, receive_exact, tls_endpoint
from link_test_support import redirected_file


class WS05Fix01Tests(unittest.TestCase):
    def test_tls_reset_with_actual_expected_verifier_error(self):
        # Simulate Windows client reset after the server rejects the DUT chain.
        def reset():
            e=ConnectionResetError(errno.ECONNRESET, 'reset')
            e.winerror=10054
            raise e
        def reject():
            e=ssl.SSLCertVerificationError(1, 'verification failed')
            e.verify_code=20
            raise e
        self.assertFalse(assess_exchange(tls_endpoint(reset),tls_endpoint(reject),False,'peer',(20,21)))
        self.assertFalse(assess_exchange(('tls_error','TLSV1_ALERT_UNKNOWN_CA'),('verify_error',20),False,'peer',(20,21)))

    def test_tls_reset_alone_wrong_side_wrong_reason_and_success_not_accepted(self):
        for client, server, success, side, codes in [
            (('transport_closed',10054),('incomplete',None),False,'peer',(20,21)),
            (('verify_error',20),('transport_closed',10054),False,'peer',(20,21)),
            (('transport_closed',10054),('verify_error',10),False,'peer',(20,21)),
            (('transport_closed',10054),('verify_error',20),True,None,()),
            (('ok',None),('ok',None),False,'peer',(20,21)),
            (('ok',None),('verify_error',20),False,'peer',(20,21)),
        ]:
            with self.subTest(client=client,server=server,success=success), self.assertRaises(AssertionError):
                assess_exchange(client,server,success,side,codes)
        self.assertTrue(assess_exchange(('ok',None),('ok',None),True))
        with self.assertRaises(TimeoutError):
            tls_endpoint(lambda: (_ for _ in ()).throw(TimeoutError('not a certificate rejection')))

    def test_tls_receive_exact_with_partial_reads(self):
        class Socket:
            def __init__(self,chunks):self.chunks=iter(chunks)
            def recv(self,n):return next(self.chunks)
        self.assertEqual(receive_exact(Socket([b'p',b'on',b'g']),4),b'pong')
        self.assertEqual(receive_exact(Socket([b'po',b'']),4),b'po')

    def test_same_size_same_mtime_stale_pyc_isolated(self):
        # Reproduce exactly the timestamp/length ambiguity of v0.2.0 vs WS-05.
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as cache:
            root=Path(d);src=root/'cache_probe.py'
            src.write_text('VERSION = "0.2.0"\n',encoding='utf-8');os.utime(src,(1764892800,1764892800))
            env=os.environ.copy();env.pop('PYTHONPYCACHEPREFIX',None);env.pop('PYTHONDONTWRITEBYTECODE',None)
            # Compile the old source with the ordinary cache location explicitly.
            code='import py_compile; py_compile.compile("cache_probe.py", doraise=True)'
            subprocess.run([sys.executable,'-c',code],cwd=root,env=env,check=True,capture_output=True)
            src.write_text('VERSION = "0.2.2"\n',encoding='utf-8');os.utime(src,(1764892800,1764892800))
            cmd=[sys.executable,'-c','import cache_probe;print(cache_probe.VERSION)']
            old=subprocess.run(cmd,cwd=root,env=env,check=True,capture_output=True,text=True)
            self.assertEqual(old.stdout.strip(),'0.2.0')
            isolated=env|{'PYTHONPYCACHEPREFIX':cache,'PYTHONDONTWRITEBYTECODE':'1'}
            fixed=subprocess.run(cmd,cwd=root,env=isolated,check=True,capture_output=True,text=True)
            self.assertEqual(fixed.stdout.strip(),'0.2.2')

    def test_link_fixture_restores_original_on_assertion_failure(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);private=root/'private';private.mkdir();p=private/'probe.bin';p.write_bytes(b'test-only data');(private/'sibling').write_bytes(b'sibling')
            with self.assertRaisesRegex(RuntimeError,'deliberate'):
                with redirected_file(p,root,'fix01_restore_probe'):
                    self.assertEqual(p.read_bytes(),b'test-only data')
                    raise RuntimeError('deliberate')
            self.assertFalse(p.is_symlink());self.assertEqual(p.read_bytes(),b'test-only data');self.assertEqual((private/'sibling').read_bytes(),b'sibling')
            if os.name == 'nt':
                # Force the permission-denied branch on Windows, even when
                # the runner has symlink privilege. The Junction is real.
                from x509_provisioning_lab.paths import is_link_or_reparse
                denied=OSError('test: no file symlink privilege');denied.winerror=1314
                with patch.object(Path,'symlink_to',side_effect=denied), patch.dict(os.environ,{'X509LAB_TEST_REQUIRE_REAL_SYMLINKS':'0'}):
                    with self.assertRaisesRegex(RuntimeError,'deliberate'):
                        with redirected_file(p,root,'fix01_forced_windows_junction') as mode:
                            self.assertEqual(mode,'directory_junction')
                            self.assertTrue(is_link_or_reparse(private));self.assertEqual(p.read_bytes(),b'test-only data')
                            raise RuntimeError('deliberate')
                self.assertFalse(is_link_or_reparse(private));self.assertEqual(p.read_bytes(),b'test-only data');self.assertEqual((private/'sibling').read_bytes(),b'sibling')
