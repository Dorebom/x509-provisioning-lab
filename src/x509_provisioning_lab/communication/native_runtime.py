"""Bounded, local-filesystem worker leases. No PID-based signalling.

All slot assignment/reaping is serialized by the existing repository init lock.
The supervisor holds owner.lock; the child independently holds worker.lock.
An old/delayed child must acquire worker.lock AND match the current nonce before
reading any input or creating a socket/file. Never replace/delete lock files.
"""
from contextlib import contextmanager, ExitStack
import json
import os
import re
import uuid
from ..v2.errors import LabError, require
from ..v2.store import check_path, write_file, sync_dir, canonical
from ..lifecycle.store import _regular, _check_init_lock, _try_init_lock, _unlock_init
from .workspace import secure_workspace

RUNTIME_NAME = 'native-runtime'
MAX_SLOTS = 4
MATERIAL_NAMES = {'client.chain', 'client.encrypted', 'server.chain', 'server.encrypted'}
LOCKS = {'owner.lock', 'worker.lock'}
META = {'owner.json', 'owner.pending'}
MAX_MATERIAL = 16 * 1024 * 1024


def _directory(path, create=False):
    path = check_path(path)
    if create:
        try:
            path.mkdir(mode=0o700)
            sync_dir(path.parent)
        except FileExistsError:
            pass
    require(path.is_dir(), 'CM_NOT_READY', 'Invalid native runtime directory', 503)
    return path


@contextmanager
def lease(directory, name):
    """Nonblocking checked persistent OS lease. Only contention returns False."""
    path = check_path(directory / name)
    fd = None
    locked = False
    try:
        flags = os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
        try:
            fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            _regular(path)
            fd = os.open(path, flags)
        _check_init_lock(path, fd)
        locked = _try_init_lock(fd)
        if locked:
            _check_init_lock(path, fd)
        yield locked
    finally:
        if fd is not None:
            try:
                if locked:
                    _unlock_init(fd)
            finally:
                os.close(fd)


def owner(directory):
    p = directory / 'owner.json'
    try:
        info = _regular(p)
    except FileNotFoundError:
        return None
    require(info.st_size <= 1024, 'CM_NOT_READY', 'Invalid native owner record', 503)
    try:
        r = json.loads(p.read_bytes())
        valid = (type(r) is dict and set(r) == {'lab','run_id','attempt_id','fence','nonce'}
                 and re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,47}', r['lab'])
                 and re.fullmatch(r'crun-[a-f0-9]{32}', r['run_id'])
                 and re.fullmatch(r'catt-[a-f0-9]{32}', r['attempt_id'])
                 and type(r['fence']) is int and r['fence'] > 0
                 and re.fullmatch(r'[a-f0-9]{32}', r['nonce']))
    except (ValueError, TypeError, KeyError):
        valid = False
    require(valid, 'CM_NOT_READY', 'Invalid native owner record', 503)
    return r


def _members(directory):
    names = {p.name for p in directory.iterdir()}
    require(names <= LOCKS | META | MATERIAL_NAMES, 'CM_NOT_READY', 'Unexpected native workspace member', 503)
    return names


def clean(directory, *, metadata=False):
    """Both leases required by caller. No recursive deletion, no following links.

    Validate the complete set before unlinking any file. Partial files following
    a crash are permitted only in the reserved slot and under known names.
    """
    names = _members(directory)
    for name in names:
        info = _regular(directory / name)
        require(info.st_size <= (0 if name in LOCKS else 1024 if name in META else MAX_MATERIAL),
                'CM_NOT_READY', 'Invalid native workspace member', 503)
    if 'owner.json' in names:
        owner(directory)
    require('owner.json' in names or not names & MATERIAL_NAMES,
            'CM_NOT_READY', 'Native material without owner record', 503)
    for name in sorted(names & MATERIAL_NAMES):
        (directory / name).unlink()
    if metadata:
        for name in ('owner.pending','owner.json'):
            if name in names:
                (directory / name).unlink()
    sync_dir(directory)


def _slots(base, create=False):
    root = check_path(base / RUNTIME_NAME)
    if not create and not root.exists():
        return []
    root = _directory(root, create)
    expected = {f'slot-{i}' for i in range(MAX_SLOTS)}
    actual = {p.name for p in root.iterdir()}
    require(actual <= expected, 'CM_NOT_READY', 'Unexpected native slot', 503)
    return [_directory(root / name, create) for name in sorted(expected if create else actual)]


def recover_idle(base, *, target=None, validate_owner=None):
    """Under repository coordination lock; never clean a live supervisor/child.

    Startup reaps idle slots; abandon also refuses a matching live lease. A
    delayed child with an old nonce cannot act after the marker is removed.
    UNKNOWN database attempts are never closed by this function.
    """
    def read_record(directory):
        r=owner(directory)
        if r is not None and validate_owner is not None:validate_owner(r)
        return r
    for directory in _slots(base):
        with lease(directory, 'owner.lock') as own:
            if not own:
                r = read_record(directory)
                if target is not None and (r is None or (r['lab'],r['run_id'],r['attempt_id']) == target):
                    raise LabError('CM_UNKNOWN','Native supervisor still active; recovery refused',409)
                continue
            with lease(directory, 'worker.lock') as worker:
                r = read_record(directory)
                if not worker:
                    if target is not None and (r is None or (r['lab'],r['run_id'],r['attempt_id']) == target):
                        raise LabError('CM_UNKNOWN','Native worker still active; recovery refused',409)
                    continue
                clean(directory, metadata=True)


def claim(base, lab, run_id, intent, stack: ExitStack, *, validate_owner=None):
    """Under repository coordination lock, keep the selected owner lease until
    result commit or failure. Slot count is fixed; DB enforces Lab/global quota.
    """
    for directory in _slots(base, create=True):
        trial = ExitStack()
        try:
            if not trial.enter_context(lease(directory, 'owner.lock')):
                continue
            with lease(directory, 'worker.lock') as worker:
                if not worker:
                    continue
                prior=owner(directory)
                if prior is not None and validate_owner is not None:validate_owner(prior)
                secure_workspace(directory,apply=True)
                clean(directory, metadata=True)
                r = {'lab':lab,'run_id':run_id,'attempt_id':intent['attempt_id'],
                     'fence':intent['fence'],'nonce':uuid.uuid4().hex}
                write_file(directory/'owner.pending', canonical(r))
                os.replace(directory/'owner.pending', directory/'owner.json')
                sync_dir(directory)
                verified=owner(directory)
                if validate_owner is not None:validate_owner(verified)
            stack.enter_context(trial.pop_all())
            return directory, r['nonce']
        finally:
            trial.close()
    raise LabError('CM_LIMIT','No quiescent native worker slot',429)
