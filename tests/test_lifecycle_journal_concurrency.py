"""WS-06 FIX01: deterministic sidecar races, without relaxing path guards."""
import errno
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from link_test_support import redirected_file
from x509_provisioning_lab.lifecycle import store
from x509_provisioning_lab.lifecycle.models import Target
from x509_provisioning_lab.v2.errors import LabError


class JournalConcurrencyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.art = Path(tmp.name)
        self.s = store.LifecycleStore(self.art)
        self.target = Target(lab='lab', kind='leaf', logical='dut')
        self.s.create_target(self.target, 'operator')
        self.sidecars = [Path(str(self.s.db) + suffix) for suffix in ('-journal', '-wal', '-shm')]

    def assert_unavailable(self, code='LC_NOT_READY'):
        with self.assertRaises(LabError) as cm:
            with self.s._connect():
                self.fail('Unsafe repository must not open')
        self.assertEqual(cm.exception.code, code)

    def test_optional_sidecars_absent_but_main_database_required(self):
        self.assertTrue(all(not p.exists() for p in self.sidecars))
        self.s.check_integrity()
        self.s.db.unlink()
        self.assert_unavailable()
        self.assertFalse(self.s.db.exists())

    def test_real_journal_disappears_at_validation_boundary(self):
        # Rollback and commit really remove a SQLite rollback journal. The hook
        # only chooses the interleaving; no simulated FileNotFoundError is used.
        journal = self.sidecars[0]
        original = store._regular
        for commit in (False, True):
            with self.subTest(commit=commit), closing(sqlite3.connect(self.s.db, isolation_level=None, timeout=30)) as writer:
                self.assertEqual(writer.execute('PRAGMA journal_mode=DELETE').fetchone()[0].lower(), 'delete')
                writer.execute('BEGIN IMMEDIATE')
                writer.execute('UPDATE policies SET revision=revision+1')
                self.assertTrue(journal.is_file())
                seen = []
                def finish(path, *args, **kwargs):
                    if path == journal and not seen:
                        self.assertTrue(journal.is_file())
                        (writer.commit if commit else writer.rollback)()
                        self.assertFalse(journal.exists())
                        seen.append(True)
                    return original(path, *args, **kwargs)
                with patch.object(store, '_regular', finish):
                    self.s._layout()
                self.assertEqual(seen, [True])
            self.s.check_integrity()

    def test_sidecar_real_links_and_dangling_links_refused(self):
        for p in self.sidecars:
            with self.subTest(sidecar=p.name):
                p.write_bytes(b'test-only-sidecar')
                try:
                    with redirected_file(p, self.art, 'test_lifecycle_sidecar_' + p.name.rsplit('-', 1)[-1]) as mode:
                        self.assert_unavailable('UNSAFE_PATH')
                        if mode == 'file_symlink':
                            target = p.resolve(strict=True)
                            spare = target.with_name('temporarily-absent')
                            target.rename(spare)
                            try:
                                self.assertFalse(p.exists())
                                self.assertTrue(p.is_symlink())
                                self.assert_unavailable('UNSAFE_PATH')
                            finally:
                                spare.rename(target)
                finally:
                    p.unlink()
        self.s.check_integrity()

    def test_sidecar_hardlinks_and_directories_refused(self):
        target = self.art/'sidecar-target'
        target.write_bytes(b'test-only-sidecar')
        for p in self.sidecars:
            with self.subTest(sidecar=p.name):
                os.link(target, p)
                try:
                    self.assert_unavailable()
                    self.assertEqual(target.read_bytes(), b'test-only-sidecar')
                finally:
                    p.unlink()
                p.mkdir()
                try:
                    self.assert_unavailable()
                finally:
                    p.rmdir()
        self.s.check_integrity()

    def test_sidecar_reparse_attribute_refused_from_same_stat(self):
        # Exercise Windows's attribute branch on all platforms. Real ancestor
        # Junction and real leaf symlink tests are independently mandatory in CI.
        p = self.sidecars[0]
        p.write_bytes(b'test-only-sidecar')
        original = Path.lstat
        info = original(p)
        def marked(path, *args, **kwargs):
            if path == p:
                return SimpleNamespace(st_mode=info.st_mode, st_nlink=info.st_nlink, st_file_attributes=0x400)
            return original(path, *args, **kwargs)
        try:
            with patch.object(Path, 'lstat', marked):
                self.assert_unavailable('UNSAFE_PATH')
        finally:
            p.unlink()
        self.s.check_integrity()

    def test_sidecar_permission_and_io_errors_fail_closed(self):
        original = Path.lstat
        for p in self.sidecars:
            for error in (PermissionError(errno.EACCES, 'access denied'), OSError(errno.EIO, 'I/O failure')):
                with self.subTest(sidecar=p.name, error=type(error).__name__):
                    def broken(path, *args, **kwargs):
                        if path == p:
                            raise error
                        return original(path, *args, **kwargs)
                    with patch.object(Path, 'lstat', broken):
                        self.assert_unavailable()
        self.s.check_integrity()
