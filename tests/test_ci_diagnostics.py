"""Regression tests for WS-04 FIX01's bounded CI execution and progress trace."""
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from ci_diagnostics import run_logged, run_with_progress, summarize_progress, test_timeout_seconds


class DiagnosticsTests(unittest.TestCase):
    def test_platform_timeout_policy(self):
        self.assertEqual(test_timeout_seconds('nt'), 1200)
        self.assertEqual(test_timeout_seconds('posix'), 600)

    def test_successful_child_records_elapsed_and_status(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'run.txt'
            r = run_logged([sys.executable, '-u', '-c', 'print("ok")'], cwd=ROOT, env=os.environ.copy(), path=p, timeout=20)
            self.assertEqual(r['exit_code'], 0)
            self.assertFalse(r['timed_out'])
            self.assertEqual(r['timeout_seconds'], 20)
            self.assertGreaterEqual(r['elapsed_seconds'], 0)
            self.assertEqual(p.read_text().strip(), 'ok')

    def test_real_child_timeout_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'run.txt'
            r = run_logged([sys.executable, '-u', '-c', 'import time; time.sleep(60)'], cwd=ROOT, env=os.environ.copy(), path=p, timeout=1)
            self.assertEqual(r['exit_code'], 124)
            self.assertTrue(r['timed_out'])
            self.assertIn('no success inferred', p.read_text())

    def test_progress_counts_pass_fail_skip(self):
        class Example(unittest.TestCase):
            def test_ok(self): pass
            def test_bad(self): self.fail('fixture only')
            @unittest.skip('fixture only')
            def test_skip(self): pass
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'progress.txt'
            r = run_with_progress(unittest.defaultTestLoader.loadTestsFromTestCase(Example), p, stream=io.StringIO())
            self.assertFalse(r.wasSuccessful())
            self.assertEqual(r.testsRun, 3)
            s = summarize_progress(p)
            self.assertTrue(s['valid'])
            self.assertEqual((s['started'], s['finished'], s['in_flight']), (3, 3, None))
            self.assertEqual(len(s['slowest']), 3)
            self.assertNotIn('fixture only', p.read_text())

    def test_progress_interrupted_identifies_in_flight(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'progress.txt'
            rows = [{'event':'START','test':'a'}, {'event':'FINISH','test':'a','seconds':1.5}, {'event':'START','test':'b'}]
            p.write_text(''.join(json.dumps(r)+'\n' for r in rows), encoding='utf-8')
            s = summarize_progress(p)
            self.assertTrue(s['valid'])
            self.assertEqual((s['started'],s['finished'],s['in_flight']), (2,1,'b'))
            self.assertEqual(s['last_finished'], 'a')
            self.assertEqual(s['slowest'], [{'test':'a','seconds':1.5}])

    def test_progress_missing_duplicate_and_malformed_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'progress.txt'
            self.assertFalse(summarize_progress(p)['valid'])
            for rows in ([{'event':'FINISH','test':'a','seconds':0}], [{'event':'START','test':'a'}]*2, [{'event':'START','test':'a'},{'event':'FINISH','test':'a','seconds':-1}], [{'event':'START','test':'a'},{'event':'FINISH','test':'a','seconds':float('inf')}], [{'event':'INVALID','test':'a'}]):
                p.write_text(''.join(json.dumps(r)+'\n' for r in rows),encoding='utf-8')
                self.assertFalse(summarize_progress(p)['valid'])
            p.write_text('{', encoding='utf-8')
            self.assertFalse(summarize_progress(p)['valid'])
