"""Exercise the real link guard without requiring Windows elevation for local CI.
A denied file symlink may be replaced by a real directory Junction on Windows.
Formal CI can require a real file symlink. Never mock or skip a link check.
All operations concern disposable test directories only.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


def _privilege_denied(exc):
    return os.name == 'nt' and getattr(exc, 'winerror', None) in (5, 1314)


def create_directory_junction(link, target):
    """Create a real Windows Junction without decoding native cmd.exe output.

    PYTHONUTF8 controls Python, not the active Windows console code page.
    mklink output is diagnostic only: success requires exit code zero; callers
    independently verify the real Junction and exercise the product guard.
    Bytes repr preserves non-UTF-8 diagnostics without another decoding error.
    """
    result = subprocess.run(
        ['cmd.exe', '/d', '/c', 'mklink', '/J', str(link), str(target)],
        capture_output=True, text=False, timeout=15,
    )
    if result.returncode != 0:
        raise AssertionError(
            f'mklink /J failed (exit {result.returncode}): '
            f'stdout={result.stdout!r}; stderr={result.stderr!r}'
        )
    return result


@contextmanager
def redirected_file(path, scratch, test_name):
    path = Path(path)
    with tempfile.TemporaryDirectory(dir=scratch, prefix='link-probe-') as temp:
        temp = Path(temp)
        target = temp / path.name
        path.rename(target)
        try:
            path.symlink_to(target)
        except OSError as exc:
            if path.exists() or path.is_symlink():
                path.unlink()
            target.rename(path)
            if not _privilege_denied(exc):
                raise
            if os.environ.get('X509LAB_TEST_REQUIRE_REAL_SYMLINKS') == '1':
                raise AssertionError('Real file symlink unavailable: enable Windows Developer Mode or run in a symlink-capable session') from exc
            parent = path.parent
            moved = temp / 'redirected-parent'
            parent.rename(moved)
            try:
                create_directory_junction(parent, moved)
                assert getattr(parent.lstat(), 'st_file_attributes', 0) & 0x400, 'Expected a real reparse point'
                assert path.is_file(), 'Junction must actually redirect the original file path'
                print(f'\nWS05 LINK TEST: {test_name} mode=directory_junction', file=sys.stderr, flush=True)
                yield 'directory_junction'
            finally:
                try:
                    attributes = getattr(parent.lstat(), 'st_file_attributes', 0)
                except FileNotFoundError:
                    attributes = 0
                if attributes & 0x400:
                    os.rmdir(parent)  # Remove the Junction itself, not its target.
                moved.rename(parent)
        else:
            try:
                assert stat.S_ISLNK(path.lstat().st_mode), 'Expected a real file symlink'
                assert path.is_file(), 'Symlink must actually redirect the original file path'
                print(f'\nWS05 LINK TEST: {test_name} mode=file_symlink', file=sys.stderr, flush=True)
                yield 'file_symlink'
            finally:
                path.unlink()
                target.rename(path)
