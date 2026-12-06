"""Regression tests for native Windows command output under Python UTF-8 mode.

The subprocess is real, but the Windows command is replaced by a portable child
that writes CP932 bytes to reproduce the encoding mismatch on every OS.
Actual Junction creation and guard rejection remain mandatory on Windows.
"""
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from link_test_support import create_directory_junction


class WS05Fix02Tests(unittest.TestCase):
    def _native_output(self, rc):
        run = subprocess.run
        output = 'ジャンクションが作成されました。'.encode('cp932')
        error = 'エラー'.encode('cp932') if rc else b''
        self.assertRaises(UnicodeDecodeError, output.decode, 'utf-8')

        def native_command(args, **kwargs):
            self.assertEqual(args, ['cmd.exe', '/d', '/c', 'mklink', '/J', 'link', 'target'])
            self.assertEqual(kwargs, {'capture_output': True, 'text': False, 'timeout': 15})
            code = (f'import sys; assert sys.flags.utf8_mode == 1; '
                    f'sys.stdout.buffer.write({output!r}); '
                    f'sys.stderr.buffer.write({error!r}); sys.exit({rc})')
            return run([sys.executable, '-c', code], env={**os.environ, 'PYTHONUTF8': '1'}, **kwargs)

        with patch('link_test_support.subprocess.run', side_effect=native_command) as call:
            if rc == 0:
                result = create_directory_junction(Path('link'), Path('target'))
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout, output)
                self.assertEqual(result.stderr, b'')
            else:
                with self.assertRaisesRegex(AssertionError, 'mklink /J failed \\(exit 7\\)') as caught:
                    create_directory_junction(Path('link'), Path('target'))
                self.assertIn(repr(output), str(caught.exception))
                self.assertIn(repr(error), str(caught.exception))
            call.assert_called_once()

    def test_native_cp932_success_is_not_decoded(self):
        self._native_output(0)

    def test_native_cp932_failure_retains_exit_status_and_raw_diagnostics(self):
        self._native_output(7)

    def test_native_command_timeout_is_not_accepted(self):
        with patch('link_test_support.subprocess.run', side_effect=subprocess.TimeoutExpired('mklink', 15)):
            with self.assertRaises(subprocess.TimeoutExpired):
                create_directory_junction(Path('link'), Path('target'))
