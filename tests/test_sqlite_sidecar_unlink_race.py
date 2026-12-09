"""Deterministic last-link unlink observations and strict rejection controls.

The OS race is represented by a real SQLite commit/rollback with the old
inode's fstat on POSIX, and the same zero-link stat snapshot on Windows.
"""
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import errno
import os
import sqlite3
import stat
import tempfile
import unittest

from x509_provisioning_lab.fault.store import FaultStore, _regular as fault_regular
from x509_provisioning_lab.lifecycle.store import LifecycleStore, _regular as lifecycle_regular
from x509_provisioning_lab.communication.store import CommunicationStore
from x509_provisioning_lab.v2.errors import LabError


class SidecarUnlinkRaceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='sqlite-unlink-race-')
        self.addCleanup(tmp.cleanup)
        self.art = Path(tmp.name)
        self.repositories = [FaultStore(self.art), LifecycleStore(self.art),
                             CommunicationStore(self.art)]

    def assert_connect_rejected(self, repo, code):
        with self.assertRaises(LabError) as cm:
            with repo._connect():
                self.fail('Unsafe repository opened')
        self.assertEqual(cm.exception.code, code)

    def code(self, repo):
        if isinstance(repo, FaultStore):
            return 'FAULT_ARTIFACT_CORRUPT'
        return 'CM_NOT_READY' if isinstance(repo, CommunicationStore) else 'LC_NOT_READY'

    def test_real_commit_rollback_zero_link_then_absent(self):
        original = Path.lstat
        for repo in self.repositories:
            journal = Path(str(repo.db) + '-journal')
            for commit in (True, False):
                with self.subTest(repo=type(repo).__name__, commit=commit), closing(sqlite3.connect(repo.db, isolation_level=None)) as writer:
                    version = writer.execute('PRAGMA user_version').fetchone()[0]
                    writer.execute('PRAGMA journal_mode=DELETE')
                    writer.execute('BEGIN IMMEDIATE')
                    writer.execute(f'PRAGMA user_version={version}')
                    self.assertTrue(journal.is_file())
                    observed = []
                    def race(path, *args, **kwargs):
                        if path != journal:
                            return original(path, *args, **kwargs)
                        if not observed:
                            before = original(path, *args, **kwargs)
                            self.assertEqual(before.st_nlink, 1)
                            if os.name != 'nt':
                                with path.open('rb') as old_inode:
                                    (writer.commit if commit else writer.rollback)()
                                    zero = os.fstat(old_inode.fileno())
                            else:
                                (writer.commit if commit else writer.rollback)()
                                zero = SimpleNamespace(st_mode=before.st_mode, st_nlink=0, st_file_attributes=0)
                            self.assertFalse(path.exists())
                            self.assertEqual(zero.st_nlink, 0)
                            observed.append('zero')
                            return zero
                        observed.append('recheck')
                        return original(path, *args, **kwargs)
                    with patch.object(Path, 'lstat', race):
                        with repo._connect() as c:
                            self.assertEqual(c.execute('PRAGMA user_version').fetchone()[0], version)
                    self.assertEqual(observed, ['zero', 'recheck'])
            repo.check_integrity()

    def test_zero_link_then_recreated_regular(self):
        original = Path.lstat
        for guard in (fault_regular, lifecycle_regular):
            for suffix in ('-journal', '-wal', '-shm'):
                path = self.art / ('test.sqlite3' + suffix)
                path.write_bytes(b'test-only-sidecar')
                calls = []
                def race(p, *args, **kwargs):
                    if p == path:
                        calls.append(p)
                        if len(calls) == 1:
                            return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_nlink=0, st_file_attributes=0)
                    return original(p, *args, **kwargs)
                try:
                    with patch.object(Path, 'lstat', race):
                        result = guard(path, optional=True)
                    self.assertEqual(result.st_nlink, 1)
                    self.assertEqual(len(calls), 2)
                finally:
                    path.unlink()

    def test_zero_link_replacement_unsafe_objects_rejected(self):
        original = Path.lstat
        target = self.art / 'hardlink-target'
        target.write_bytes(b'test-only-sidecar')
        for repo in self.repositories:
            for suffix in ('-journal', '-wal', '-shm'):
                path = Path(str(repo.db) + suffix)
                for kind in ('hardlink', 'directory', 'symlink', 'reparse'):
                    with self.subTest(repo=type(repo).__name__, suffix=suffix, kind=kind):
                        if kind == 'hardlink':
                            os.link(target, path)
                        elif kind == 'directory':
                            path.mkdir()
                        else:
                            path.touch()
                        calls = []
                        def race(p, *args, **kwargs):
                            if p == path:
                                calls.append(p)
                                if len(calls) == 1:
                                    return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_nlink=0, st_file_attributes=0)
                                if kind == 'symlink':
                                    return SimpleNamespace(st_mode=stat.S_IFLNK, st_nlink=1, st_file_attributes=0)
                                if kind == 'reparse':
                                    return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_nlink=1, st_file_attributes=0x400)
                            return original(p, *args, **kwargs)
                        try:
                            with patch.object(Path, 'lstat', race):
                                self.assert_connect_rejected(repo, 'UNSAFE_PATH' if kind in ('symlink', 'reparse') else self.code(repo))
                            self.assertEqual(len(calls), 2)
                        finally:
                            if kind == 'directory':
                                path.rmdir()
                            else:
                                path.unlink()
            repo.check_integrity()
        self.assertEqual(target.read_bytes(), b'test-only-sidecar')

    def test_zero_link_repeated_or_io_error_fails_closed(self):
        original = Path.lstat
        for repo in self.repositories:
            path = Path(str(repo.db) + '-journal')
            for error in (None, PermissionError(errno.EACCES, 'denied'), OSError(errno.EIO, 'io failure')):
                with self.subTest(repo=type(repo).__name__, error=error):
                    calls = []
                    def race(p, *args, **kwargs):
                        if p == path:
                            calls.append(p)
                            if error is not None and len(calls) > 1:
                                raise error
                            return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_nlink=0, st_file_attributes=0)
                        return original(p, *args, **kwargs)
                    code = ('FAULT_NOT_READY' if isinstance(repo, FaultStore) else self.code(repo)) if error else self.code(repo)
                    with patch.object(Path, 'lstat', race):
                        self.assert_connect_rejected(repo, code)
                    self.assertEqual(len(calls), 8 if error is None else 2)
            repo.check_integrity()

    def test_required_members_never_treat_zero_link_as_absent(self):
        original = Path.lstat
        # Test required DB / initialization lock / immutable artifact alike,
        # independently of the optional sidecar call sites.
        for guard, code in ((fault_regular, 'FAULT_ARTIFACT_CORRUPT'), (lifecycle_regular, 'LC_NOT_READY')):
            for name in ('lab.sqlite3', 'repository.init.lock', 'manifest.json'):
                path = self.art / name
                path.touch()
                calls = []
                def race(p, *args, **kwargs):
                    if p == path:
                        calls.append(p)
                        return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_nlink=0, st_file_attributes=0)
                    return original(p, *args, **kwargs)
                with patch.object(Path, 'lstat', race):
                    with self.assertRaises(LabError) as cm:
                        guard(path)
                self.assertEqual(cm.exception.code, code)
                self.assertEqual(len(calls), 1)
                path.unlink()
