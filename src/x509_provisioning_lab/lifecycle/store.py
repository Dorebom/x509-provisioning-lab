"""WS-03 independent metadata repository. Trusted internal callers only.

No certificate signing, device activation or rollback occurs in this store.
No Normal/Fault transaction is held while a Lifecycle transaction runs.
An existing incomplete repository is never recreated. OS user is the boundary.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
import sqlite3
import errno
import os
import time
import json
import stat
from ..v2.errors import LabError, require
from ..v2.store import canonical, digest, safe_id, check_path, write_file, sync_dir, uid, lstat_sqlite_member
from ..v2.pki import now, iso
from . import SCHEMA
from .models import Target, Intent, Transition, Attempt, FOUNDATION_EDGES

REPOSITORY_NAME = 'lifecycle-repository'
DB_NAME = 'lifecycle.sqlite3'
INIT_LOCK_NAME = 'lifecycle-repository.init.lock'
_INIT_TIMEOUT_SECONDS = 60
RESERVED = {'v2-repository','fault-repository','lifecycle-repository',INIT_LOCK_NAME,'communication-repository','communication-repository.init.lock','exports'}
MEMBERS = {DB_NAME, DB_NAME+'-journal', DB_NAME+'-wal', DB_NAME+'-shm'}
# A scenario step attributes only target events committed by its own synchronous
# execution context. Other threads/processes have no access to this collector.
# A crash before result persistence still leaves the existing UNKNOWN journal.
_STEP_EVENTS = ContextVar('lifecycle_step_events', default=None)

# Declared once for creation and exact schema validation (including indexes and
# immutability triggers). Keep the exact WS-01 schema for a checked migration.
LEGACY_DDL = (
    """CREATE TABLE deployments(lab TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN ('leaf','issuer')),logical TEXT NOT NULL,
        desired_id TEXT,confirmed_id TEXT,candidate_id TEXT,health TEXT NOT NULL CHECK(health IN ('UNINITIALIZED','CONFIRMED','UNKNOWN','BLOCKED')),
        revision INTEGER NOT NULL CHECK(revision>=0),fence INTEGER NOT NULL CHECK(fence>=0),observed_fp TEXT,observed_at TEXT,
        PRIMARY KEY(lab,kind,logical))""",
    """CREATE TABLE policies(lab TEXT NOT NULL,kind TEXT NOT NULL,logical TEXT NOT NULL,threshold_seconds INTEGER CHECK(threshold_seconds BETWEEN 0 AND 315360000),
        retry_max INTEGER NOT NULL CHECK(retry_max BETWEEN 0 AND 10),retry_delay_seconds INTEGER NOT NULL CHECK(retry_delay_seconds BETWEEN 1 AND 3600),
        auto_rollback INTEGER NOT NULL CHECK(auto_rollback IN (0,1)),revision INTEGER NOT NULL CHECK(revision>=0),PRIMARY KEY(lab,kind,logical),
        FOREIGN KEY(lab,kind,logical) REFERENCES deployments(lab,kind,logical))""",
    """CREATE TABLE operations(op_id TEXT PRIMARY KEY,lab TEXT NOT NULL,kind TEXT NOT NULL,logical TEXT NOT NULL,action TEXT NOT NULL CHECK(action IN ('renew','activate','rollback')),
        state TEXT NOT NULL CHECK(state IN ('REQUESTING','RETRY_WAIT','STAGED','VALIDATING','APPLYING','CONFIRMING','UNKNOWN','ROLLING_BACK','RECOVERY_REQUIRED','FAILED','SUCCEEDED','ROLLED_BACK')),
        expected_revision INTEGER NOT NULL CHECK(expected_revision>=0),revision INTEGER NOT NULL CHECK(revision>=0),request_hash TEXT NOT NULL,
        predecessor_id TEXT,key_source_id TEXT,issuer_object_id TEXT,result_id TEXT,normal_actor TEXT NOT NULL,normal_operation TEXT NOT NULL,normal_idem TEXT NOT NULL UNIQUE,
        clock_id TEXT,reason TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,
        FOREIGN KEY(lab,kind,logical) REFERENCES deployments(lab,kind,logical),UNIQUE(op_id,lab))""",
    """CREATE UNIQUE INDEX one_open_operation ON operations(lab,kind,logical) WHERE state NOT IN ('FAILED','SUCCEEDED','ROLLED_BACK')""",
    """CREATE TABLE idempotency(actor TEXT NOT NULL,lab TEXT NOT NULL,action TEXT NOT NULL,key_hash TEXT NOT NULL,request_hash TEXT NOT NULL,op_id TEXT NOT NULL,
        PRIMARY KEY(actor,lab,action,key_hash),FOREIGN KEY(op_id,lab) REFERENCES operations(op_id,lab))""",
    """CREATE TABLE attempts(op_id TEXT NOT NULL REFERENCES operations(op_id),attempt_no INTEGER NOT NULL CHECK(attempt_no>0),stage TEXT NOT NULL,result TEXT NOT NULL,reason TEXT NOT NULL,
        real_at TEXT NOT NULL,evaluation_at TEXT,public_evidence_sha256 TEXT,PRIMARY KEY(op_id,attempt_no))""",
    """CREATE TABLE events(seq INTEGER PRIMARY KEY,op_id TEXT,lab TEXT NOT NULL,kind TEXT NOT NULL,logical TEXT NOT NULL,actor TEXT NOT NULL,from_state TEXT,to_state TEXT NOT NULL,reason TEXT NOT NULL,
        real_at TEXT NOT NULL,evaluation_at TEXT,public_evidence_sha256 TEXT,
        FOREIGN KEY(lab,kind,logical) REFERENCES deployments(lab,kind,logical),FOREIGN KEY(op_id,lab) REFERENCES operations(op_id,lab))""",
    "CREATE INDEX events_target ON events(lab,kind,logical,seq)",
    "CREATE INDEX events_operation ON events(op_id,seq)",
    "CREATE TRIGGER events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT,'immutable event'); END",
    "CREATE TRIGGER events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'immutable event'); END",
    "CREATE TRIGGER attempts_no_update BEFORE UPDATE ON attempts BEGIN SELECT RAISE(ABORT,'immutable attempt'); END",
    "CREATE TRIGGER attempts_no_delete BEFORE DELETE ON attempts BEGIN SELECT RAISE(ABORT,'immutable attempt'); END",
    "CREATE TRIGGER idem_no_update BEFORE UPDATE ON idempotency BEGIN SELECT RAISE(ABORT,'immutable idempotency'); END",
    "CREATE TRIGGER idem_no_delete BEFORE DELETE ON idempotency BEGIN SELECT RAISE(ABORT,'immutable idempotency'); END",
    "CREATE TRIGGER operations_no_delete BEFORE DELETE ON operations BEGIN SELECT RAISE(ABORT,'immutable operation'); END",
    "CREATE TRIGGER terminal_no_update BEFORE UPDATE ON operations WHEN OLD.state IN ('FAILED','SUCCEEDED','ROLLED_BACK') BEGIN SELECT RAISE(ABORT,'terminal operation'); END",
)

# WS-02 additions are isolated from Normal/Fault DBs. No historical rows are rewritten.
ADDITIONAL_DDL = (
    """CREATE TABLE generation_snapshots(lab TEXT NOT NULL,kind TEXT NOT NULL,logical TEXT NOT NULL,
        latest_id TEXT NOT NULL,snapshot_hash TEXT NOT NULL,observation_mode TEXT NOT NULL CHECK(observation_mode IN ('SIMULATED','ISSUER_SELECTION')),
        PRIMARY KEY(lab,kind,logical),FOREIGN KEY(lab,kind,logical) REFERENCES deployments(lab,kind,logical))""",
    """CREATE TABLE clocks(lab TEXT NOT NULL,run_id TEXT NOT NULL,evaluation_at TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>=0),
        trusted INTEGER NOT NULL CHECK(trusted IN (0,1)),PRIMARY KEY(lab,run_id))""",
    """CREATE TABLE clock_events(seq INTEGER PRIMARY KEY,lab TEXT NOT NULL,run_id TEXT NOT NULL,actor TEXT NOT NULL,
        revision INTEGER NOT NULL,real_at TEXT NOT NULL,evaluation_at TEXT NOT NULL,trusted INTEGER NOT NULL CHECK(trusted IN (0,1)),
        FOREIGN KEY(lab,run_id) REFERENCES clocks(lab,run_id),UNIQUE(lab,run_id,revision))""",
    """CREATE TABLE generation_receipts(actor TEXT NOT NULL,lab TEXT NOT NULL,action TEXT NOT NULL,key_hash TEXT NOT NULL,request_hash TEXT NOT NULL,
        response TEXT NOT NULL,PRIMARY KEY(actor,lab,action,key_hash))""",
    "CREATE TRIGGER clock_events_no_update BEFORE UPDATE ON clock_events BEGIN SELECT RAISE(ABORT,'immutable clock event'); END",
    "CREATE TRIGGER clock_events_no_delete BEFORE DELETE ON clock_events BEGIN SELECT RAISE(ABORT,'immutable clock event'); END",
    "CREATE TRIGGER generation_receipts_no_update BEFORE UPDATE ON generation_receipts BEGIN SELECT RAISE(ABORT,'immutable generation receipt'); END",
    "CREATE TRIGGER generation_receipts_no_delete BEFORE DELETE ON generation_receipts BEGIN SELECT RAISE(ABORT,'immutable generation receipt'); END",
)
RENEWAL_DDL = (
    """CREATE TABLE renewal_jobs(op_id TEXT PRIMARY KEY REFERENCES operations(op_id),plan TEXT NOT NULL,
        phase TEXT NOT NULL CHECK(phase IN ('READY','RUNNING','DONE','UNKNOWN')),
        dispatches INTEGER NOT NULL CHECK(dispatches>=0),retry_at TEXT,error_code TEXT)""",
    "CREATE TRIGGER renewal_plan_immutable BEFORE UPDATE OF plan,op_id ON renewal_jobs BEGIN SELECT RAISE(ABORT,'immutable renewal plan'); END",
    "CREATE TRIGGER renewal_job_no_delete BEFORE DELETE ON renewal_jobs BEGIN SELECT RAISE(ABORT,'immutable renewal job'); END",
)
EFFECT_DDL = (
    """CREATE TABLE confirmed_history(lab TEXT NOT NULL,kind TEXT NOT NULL,logical TEXT NOT NULL,object_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL,proof TEXT NOT NULL CHECK(proof IN ('SIMULATED','ISSUER_SELECTION','POP_VERIFIED')),
        PRIMARY KEY(lab,kind,logical,object_id),FOREIGN KEY(lab,kind,logical) REFERENCES deployments(lab,kind,logical))""",
    """CREATE TABLE effect_steps(op_id TEXT NOT NULL REFERENCES operations(op_id),step INTEGER NOT NULL CHECK(step IN (1,2)),
        mode TEXT NOT NULL CHECK(mode IN ('APPLY','ROLLBACK','ISSUER_ROLLBACK')),from_id TEXT NOT NULL,to_id TEXT NOT NULL,
        fence INTEGER NOT NULL CHECK(fence>0),snapshot_hash TEXT NOT NULL,clock TEXT NOT NULL,actor TEXT NOT NULL,
        request_hash TEXT NOT NULL,PRIMARY KEY(op_id,step))""",
    """CREATE TABLE simulated_devices(lab TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind='leaf'),logical TEXT NOT NULL,
        object_id TEXT NOT NULL,fence INTEGER NOT NULL CHECK(fence>=0),op_id TEXT REFERENCES operations(op_id),
        PRIMARY KEY(lab,kind,logical),FOREIGN KEY(lab,kind,logical) REFERENCES deployments(lab,kind,logical))""",
    "CREATE TRIGGER confirmed_history_no_update BEFORE UPDATE ON confirmed_history BEGIN SELECT RAISE(ABORT,'immutable confirmation'); END",
    "CREATE TRIGGER confirmed_history_no_delete BEFORE DELETE ON confirmed_history BEGIN SELECT RAISE(ABORT,'immutable confirmation'); END",
    "CREATE TRIGGER effect_steps_no_update BEFORE UPDATE ON effect_steps BEGIN SELECT RAISE(ABORT,'immutable effect intent'); END",
    "CREATE TRIGGER effect_steps_no_delete BEFORE DELETE ON effect_steps BEGIN SELECT RAISE(ABORT,'immutable effect intent'); END",
    "CREATE TRIGGER simulated_devices_no_delete BEFORE DELETE ON simulated_devices BEGIN SELECT RAISE(ABORT,'preserve simulated device'); END",
)
from .scenario_schema import DDL as SCENARIO_DDL
DDL = LEGACY_DDL + ADDITIONAL_DDL + RENEWAL_DDL + EFFECT_DDL + SCENARIO_DDL

def _schema(c):
    return {tuple(row) for row in c.execute("SELECT type,name,sql FROM sqlite_master WHERE sql IS NOT NULL")}

from contextlib import closing
with closing(sqlite3.connect(':memory:')) as _reference:
    for _sql in LEGACY_DDL: _reference.execute(_sql)
    EXPECTED_LEGACY_SCHEMA = _schema(_reference)
    for _sql in ADDITIONAL_DDL: _reference.execute(_sql)
    EXPECTED_WS02_SCHEMA = _schema(_reference)
    for _sql in RENEWAL_DDL: _reference.execute(_sql)
    EXPECTED_WS03_SCHEMA = _schema(_reference)
    for _sql in EFFECT_DDL: _reference.execute(_sql)
    EXPECTED_WS04_SCHEMA = _schema(_reference)
    for _sql in SCENARIO_DDL: _reference.execute(_sql)
    EXPECTED_SCHEMA = _schema(_reference)

@dataclass(frozen=True)
class LifecycleLimits:
    targets_per_lab: int = 1000
    operations_per_lab: int = 10000
    attempts_per_operation: int = 32
    transitions_per_operation: int = 64
    def __post_init__(self):
        require(all(type(v) is int and v>0 for v in vars(self).values()),'INVALID_LIFECYCLE_CONFIG','Positive integer limits required')


def _guard(path):
    return check_path(path)


def _regular(path, *, optional=False):
    # Validate ancestors independently; never follow the leaf. SQLite may unlink
    # a sidecar on another connection's COMMIT/ROLLBACK (including nlink=0).
    # Absence is permitted only for the three caller-selected sidecars, not DB.
    path = Path(path).absolute()
    _guard(path.parent)
    try:
        s = lstat_sqlite_member(path, optional=optional)
    except FileNotFoundError:
        if optional:
            return
        raise
    require(not (stat.S_ISLNK(s.st_mode) or getattr(s,'st_file_attributes',0) & 0x400),
            'UNSAFE_PATH','Symbolic links or junctions are not allowed')
    require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1,'LC_NOT_READY','Expected independent regular file',503)

    return s


def _try_init_lock(fd):
    """Nonblocking OS lock; only contention is retryable. No PID/stale-file heuristic."""
    try:
        if os.name == 'nt':
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            # Windows byte-range locks may extend past EOF. Keep the file empty.
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK) or (os.name == 'nt' and exc.errno == errno.EDEADLK):
            return False
        raise
    return True


def _unlock_init(fd):
    if os.name == 'nt':
        import msvcrt
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_UN)


def _check_init_lock(path, fd):
    s = _regular(path)
    opened = os.fstat(fd)
    require(stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1
            and not (getattr(opened, 'st_file_attributes', 0) & 0x400)
            and s.st_size == opened.st_size == 0 and os.path.samestat(s, opened),
            'LC_NOT_READY', 'Invalid lifecycle initialization lock; preserve for inspection', 503)


@contextmanager
def _initialization_lock(artifacts, *, lock_name=INIT_LOCK_NAME):
    """Serialize fresh creation, migration and startup verification per repository.

    Persistent empty sibling, never unlinked by a participating process. The OS
    releases its lock on process exit; a leftover file is not proof of a crash.
    An existing incomplete repository is still rejected, never recreated.
    Only cooperating v0.4.1+ processes on local filesystems are supported.
    """
    path = artifacts / lock_name
    fd = None
    locked = False
    try:
        _guard(path)
        flags = os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
        try:
            fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            _regular(path)
            fd = os.open(path, flags)
        _check_init_lock(path, fd)
        deadline = time.monotonic() + _INIT_TIMEOUT_SECONDS
        while not _try_init_lock(fd):
            remaining = deadline - time.monotonic()
            require(remaining > 0, 'LC_NOT_READY', 'Lifecycle initialization lock timed out; restart after inspection', 503)
            time.sleep(min(0.05, remaining))
        locked = True
        _check_init_lock(path, fd)
        yield
    except OSError as exc:
        raise LabError('LC_NOT_READY', 'Lifecycle initialization unavailable; preserve for inspection', 503) from exc
    finally:
        if fd is not None:
            try:
                if locked:
                    _unlock_init(fd)
            finally:
                os.close(fd)


def _key_hash(key):
    require(type(key) is str and 1<=len(key)<=128 and key.isascii() and all(33<=ord(c)<=126 for c in key),
            'INVALID_IDEMPOTENCY_KEY','Expected 1..128 printable non-space ASCII characters',422)
    return digest(key.encode('ascii'))


def _dict(row):
    require(row is not None,'NOT_FOUND','Lifecycle object not found',404)
    return dict(row)


class LifecycleStore:
    def __init__(self, artifacts, limits=None):
        self.artifacts = _guard(artifacts)
        require(self.artifacts.is_dir(),'LC_NOT_READY','Expected real artifacts directory',503)
        require(not any(p.name.casefold().rstrip(' .') in RESERVED for p in (self.artifacts,*self.artifacts.parents)),
                'UNSAFE_PATH','Lifecycle repository cannot be nested in a reserved repository')
        self.base = _guard(self.artifacts / REPOSITORY_NAME)
        self.db = self.base / DB_NAME
        self.limits = limits if limits is not None else LifecycleLimits()
        require(isinstance(self.limits,LifecycleLimits),'INVALID_LIFECYCLE_CONFIG','Invalid lifecycle limits')
        # Acquire before mkdir: a second initializer waits for the first to
        # finish instead of mistaking a directory-in-progress for corruption.
        with _initialization_lock(self.artifacts):
            _guard(self.base)
            try:
                self.base.mkdir(mode=0o700)
            except FileExistsError:
                pass
            else:
                write_file(self.db,b'')
                with self._connect(create=True) as c:
                    c.execute('BEGIN IMMEDIATE')
                    for sql in DDL: c.execute(sql)
                    c.execute(f'PRAGMA user_version={SCHEMA}')
                    c.commit()
                sync_dir(self.base); sync_dir(self.artifacts)
            self._migrate()
            self.check_integrity()

    def _migrate(self):
        # Only exact, healthy WS-01/02 schemas are eligible. BEGIN IMMEDIATE
        # serializes simultaneous openers; failure rolls back the whole migration.
        with self._connect(create=True) as c:
            c.execute('BEGIN IMMEDIATE')
            try:
                version=c.execute('PRAGMA user_version').fetchone()[0]
                if version in (1,2,3,4):
                    require(_schema(c)=={1:EXPECTED_LEGACY_SCHEMA,2:EXPECTED_WS02_SCHEMA,3:EXPECTED_WS03_SCHEMA,4:EXPECTED_WS04_SCHEMA}[version],'LC_NOT_READY','Unknown legacy lifecycle schema',503)
                    self._check_journal(c,legacy=version==1,ws02=version<3,ws04=version>=4,ws05=False)
                    if version==1:
                        for sql in ADDITIONAL_DDL:c.execute(sql)
                    if version<3:
                        for sql in RENEWAL_DDL:c.execute(sql)
                    if version<4:
                        for sql in EFFECT_DDL:c.execute(sql)
                    # Only the currently confirmed pointer is conservatively imported;
                    # legacy historical receipt data does not prove past device application.
                    if version<4:c.execute("""INSERT INTO confirmed_history SELECT d.lab,d.kind,d.logical,d.confirmed_id,d.observed_fp,s.observation_mode
                        FROM deployments d JOIN generation_snapshots s USING(lab,kind,logical) WHERE d.confirmed_id IS NOT NULL""")
                    for sql in SCENARIO_DDL:c.execute(sql)
                    c.execute(f'PRAGMA user_version={SCHEMA}')
                    self._check_journal(c,legacy=False)
                else:
                    require(version==SCHEMA and _schema(c)==EXPECTED_SCHEMA,'LC_NOT_READY','Lifecycle schema mismatch',503)
                c.commit()
            except BaseException:
                if c.in_transaction:c.rollback()
                raise

    def _layout(self):
        _guard(self.base)
        require(self.base.is_dir(),'LC_NOT_READY','Lifecycle repository missing',503)
        require({p.name for p in self.base.iterdir()}<=MEMBERS,'LC_NOT_READY','Unexpected lifecycle repository member; preserve for inspection',503)
        _regular(self.db)
        for suffix in ('-journal','-wal','-shm'):
            _regular(Path(str(self.db)+suffix), optional=True)

    @contextmanager
    def _connect(self,create=False):
        c=None
        try:
            self._layout()
            c=sqlite3.connect(self.db.as_uri()+'?mode=rw',uri=True,timeout=30,isolation_level=None)
            c.row_factory=sqlite3.Row
            c.execute('PRAGMA foreign_keys=ON');c.execute('PRAGMA synchronous=FULL');c.execute('PRAGMA busy_timeout=30000')
            # Never allow schema or attached databases supplied by a caller.
            c.execute('PRAGMA trusted_schema=OFF')
            if not create:
                require(c.execute('PRAGMA user_version').fetchone()[0]==SCHEMA and _schema(c)==EXPECTED_SCHEMA,
                        'LC_NOT_READY','Lifecycle schema mismatch',503)
            yield c
        except (OSError,sqlite3.Error) as exc:
            raise LabError('LC_NOT_READY','Lifecycle repository unavailable; preserve for inspection',503) from exc
        finally:
            if c is not None: c.close()

    @contextmanager
    def capture_step_events(self,target):
        committed=set()
        token=_STEP_EVENTS.set((self.db,target.key(),committed))
        try:yield committed
        finally:_STEP_EVENTS.reset(token)

    @contextmanager
    def _transaction(self,write=False):
        with self._connect() as c:
            c.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            capture=_STEP_EVENTS.get() if write else None
            try:
                if capture and capture[0]==self.db:
                    key=capture[1]
                    cursor=c.execute('SELECT coalesce(max(seq),0) FROM events WHERE lab=? AND kind=? AND logical=?',key).fetchone()[0]
                else:capture=None
                yield c
                # Collect under the same write lock, and attribute only after
                # the commit succeeds. Rolled-back rowids can be reused.
                if capture:
                    ids={r[0] for r in c.execute('SELECT seq FROM events WHERE lab=? AND kind=? AND logical=? AND seq>?',(*key,cursor))}
                c.commit()
                if capture:capture[2].update(ids)
            except BaseException:
                if c.in_transaction:c.rollback()
                raise

    def check_integrity(self):
        with self._transaction(write=True) as c:
            self._check_journal(c,legacy=False)
        return {'status':'OK','schema':SCHEMA,'test_only':True,'stage':'WS07','execution_available':True}

    def _check_journal(self,c,*,legacy,ws02=False,ws04=True,ws05=True):
        require([r[0] for r in c.execute('PRAGMA quick_check')]==['ok'] and not c.execute('PRAGMA foreign_key_check').fetchone(),
                'LC_NOT_READY','Lifecycle SQLite integrity failure',503)
        # WS-01 never assigns an applied certificate or issues one. Validate
        # basic journal invariants so incomplete metadata fails closed.
        missing=c.execute("""SELECT 1 FROM operations o WHERE NOT EXISTS(SELECT 1 FROM idempotency i WHERE i.op_id=o.op_id AND i.lab=o.lab)
            OR NOT EXISTS(SELECT 1 FROM events e WHERE e.op_id=o.op_id AND e.lab=o.lab AND e.kind=o.kind AND e.logical=o.logical AND e.to_state=o.state AND e.seq=(SELECT max(seq) FROM events WHERE op_id=o.op_id))""").fetchone()
        require(missing is None,'LC_NOT_READY','Incomplete operation journal',503)
        missing=c.execute("""SELECT 1 FROM deployments d WHERE NOT EXISTS(SELECT 1 FROM policies p WHERE p.lab=d.lab AND p.kind=d.kind AND p.logical=d.logical)
            OR NOT EXISTS(SELECT 1 FROM events e WHERE e.lab=d.lab AND e.kind=d.kind AND e.logical=d.logical AND e.op_id IS NULL AND e.reason='CREATED')""").fetchone()
        require(missing is None,'LC_NOT_READY','Incomplete target journal',503)
        if legacy:
            require(not c.execute("SELECT 1 FROM deployments WHERE desired_id IS NOT NULL OR confirmed_id IS NOT NULL OR candidate_id IS NOT NULL OR observed_fp IS NOT NULL OR observed_at IS NOT NULL OR health='CONFIRMED' OR fence<>0").fetchone(),
                    'LC_NOT_READY','WS-01 cannot contain applied certificates',503)
        else:
            require(not c.execute("""SELECT 1 FROM deployments d LEFT JOIN generation_snapshots s USING(lab,kind,logical)
                WHERE """+('d.fence<>0 OR ' if not ws04 else '')+"""(s.lab IS NULL AND (d.desired_id IS NOT NULL OR d.confirmed_id IS NOT NULL OR d.candidate_id IS NOT NULL OR d.observed_fp IS NOT NULL OR d.observed_at IS NOT NULL OR d.health='CONFIRMED'))
                OR (s.lab IS NOT NULL AND (d.confirmed_id IS NULL OR d.desired_id IS NULL OR (d.desired_id<>d.confirmed_id AND """+('1' if not ws04 else "d.health NOT IN ('UNKNOWN','BLOCKED')")+""") OR d.observed_fp IS NULL OR d.observed_at IS NULL OR d.health='UNINITIALIZED' OR (d.kind='leaf' AND (s.observation_mode<>'SIMULATED')) OR (d.kind='issuer' AND s.observation_mode<>'ISSUER_SELECTION')))""").fetchone(),
                'LC_NOT_READY','Invalid generation journal',503)
            require(not c.execute("""SELECT 1 FROM generation_snapshots s WHERE NOT EXISTS(SELECT 1 FROM events e WHERE e.lab=s.lab AND e.kind=s.kind AND e.logical=s.logical AND e.reason='REGISTERED')""").fetchone(),
                'LC_NOT_READY','Missing registration journal',503)
            require(not c.execute("""SELECT 1 FROM clocks k WHERE NOT EXISTS(SELECT 1 FROM clock_events e WHERE e.lab=k.lab AND e.run_id=k.run_id AND e.revision=k.revision AND e.evaluation_at=k.evaluation_at AND e.trusted=k.trusted)""").fetchone(),
                'LC_NOT_READY','Incomplete clock journal',503)
        if legacy or ws02:
            require(not c.execute("SELECT 1 FROM deployments WHERE kind='leaf' AND candidate_id IS NOT NULL").fetchone(), 'LC_NOT_READY','Unexpected legacy leaf candidate',503)
            require(not c.execute("SELECT 1 FROM operations WHERE result_id IS NOT NULL OR state NOT IN ('REQUESTING','RETRY_WAIT','UNKNOWN','RECOVERY_REQUIRED','FAILED')").fetchone(),
                    'LC_NOT_READY','Unexpected legacy execution state',503)
        else:
            require(not c.execute("""SELECT 1 FROM operations o LEFT JOIN renewal_jobs j USING(op_id)
                WHERE """+("NOT EXISTS(SELECT 1 FROM effect_steps e WHERE e.op_id=o.op_id) AND " if ws04 else "")+"""((j.op_id IS NULL AND (o.result_id IS NOT NULL OR o.state NOT IN ('REQUESTING','RETRY_WAIT','UNKNOWN','RECOVERY_REQUIRED','FAILED')))
                OR (j.op_id IS NOT NULL AND (o.action<>'renew' OR o.normal_operation<>'lifecycle-renew' OR o.normal_idem<>o.op_id
                OR (o.state='STAGED' AND (o.result_id IS NULL OR j.phase<>'DONE'))
                OR (o.state NOT IN ('STAGED','SUCCEEDED') AND o.result_id IS NOT NULL AND NOT (o.state='FAILED' AND o.reason='CANDIDATE_DISCARDED'"""+('' if ws04 else ' AND 0')+"""))
                OR (o.state='SUCCEEDED' AND (o.kind<>'issuer' OR o.result_id IS NULL OR j.phase<>'DONE'))
                OR NOT ((o.state='REQUESTING' AND j.phase IN ('READY','RUNNING')) OR (o.state='RETRY_WAIT' AND j.phase='READY' AND j.retry_at IS NOT NULL)
                OR (o.state='UNKNOWN' AND j.phase='UNKNOWN') OR (o.state='FAILED' AND j.phase='DONE') OR (o.state IN ('STAGED','SUCCEEDED') AND j.phase='DONE')))))""").fetchone(),
                'LC_NOT_READY','Invalid renewal journal',503)
            require(not c.execute("""SELECT 1 FROM renewal_jobs j JOIN operations o USING(op_id)
                WHERE """+("NOT EXISTS(SELECT 1 FROM effect_steps e WHERE e.op_id=o.op_id) AND " if ws04 else "")+"""((j.phase='RUNNING' AND j.dispatches<>(SELECT count(*)+1 FROM attempts WHERE op_id=j.op_id))
                OR (j.phase<>'RUNNING' AND j.dispatches<>(SELECT count(*) FROM attempts WHERE op_id=j.op_id))
                OR (j.phase<>'READY' AND j.retry_at IS NOT NULL)
                OR (o.state='UNKNOWN' AND NOT EXISTS(SELECT 1 FROM deployments d WHERE d.lab=o.lab AND d.kind=o.kind AND d.logical=o.logical AND d.health='UNKNOWN')))""").fetchone(),
                'LC_NOT_READY','Incomplete renewal dispatch journal',503)
            for j in c.execute('SELECT j.plan,o.predecessor_id,o.key_source_id,o.issuer_object_id FROM renewal_jobs j JOIN operations o USING(op_id)'):
                try:
                    plan=json.loads(j['plan'])
                    valid=(type(plan) is dict and set(plan)-{'recovery'}=={'target_refs','target_snapshot','active_id','issuer_target','issuer_refs','issuer_snapshot','issuer_revision','clock','retry_max','retry_delay_seconds'}
                           and ('recovery' not in plan or plan['recovery'] is True) and plan['active_id'] in plan['target_refs'] and j['predecessor_id'] is not None and j['issuer_object_id'] is not None
                           and j['key_source_id'] in (None,plan['active_id']) and type(plan['retry_max']) is int and 0<=plan['retry_max']<=10
                           and type(plan['retry_delay_seconds']) is int and 1<=plan['retry_delay_seconds']<=3600 and canonical(plan).decode()==j['plan'])
                except (ValueError,TypeError,KeyError):valid=False
                require(valid,'LC_NOT_READY','Invalid immutable renewal plan',503)
            require(not c.execute("""SELECT 1 FROM deployments d WHERE d.kind='leaf' AND d.candidate_id IS NOT NULL AND NOT EXISTS
                (SELECT 1 FROM operations o JOIN renewal_jobs j USING(op_id) WHERE o.lab=d.lab AND o.kind=d.kind AND o.logical=d.logical AND (o.state='STAGED'"""+(" OR EXISTS(SELECT 1 FROM effect_steps e WHERE e.op_id=o.op_id) AND o.state NOT IN ('FAILED','SUCCEEDED','ROLLED_BACK')" if ws04 else "")+""") AND o.result_id=d.candidate_id)""").fetchone(), 'LC_NOT_READY','Leaf candidate has no staged operation',503)
            require(not c.execute("""SELECT 1 FROM operations o JOIN renewal_jobs j USING(op_id) JOIN deployments d USING(lab,kind,logical)
                WHERE o.state='STAGED' AND (d.candidate_id IS NULL OR d.candidate_id<>o.result_id OR d.confirmed_id=o.result_id)""").fetchone(), 'LC_NOT_READY','Staged candidate mismatch',503)
        if ws04 and not legacy and not ws02:
            require(not c.execute("""SELECT 1 FROM deployments d WHERE d.confirmed_id IS NOT NULL AND NOT EXISTS
                (SELECT 1 FROM confirmed_history h WHERE h.lab=d.lab AND h.kind=d.kind AND h.logical=d.logical AND h.object_id=d.confirmed_id AND h.fingerprint=d.observed_fp)""").fetchone(),'LC_NOT_READY','Missing confirmed history',503)
            require(not c.execute("""SELECT 1 FROM effect_steps e JOIN operations o USING(op_id) JOIN deployments d USING(lab,kind,logical)
                WHERE (e.mode='ISSUER_ROLLBACK')<>(o.kind='issuer') OR (e.mode='APPLY' AND (o.action<>'renew' OR e.to_id<>o.result_id))
                OR e.fence>d.fence OR NOT EXISTS(SELECT 1 FROM confirmed_history h WHERE h.lab=o.lab AND h.kind=o.kind AND h.logical=o.logical
                    AND h.object_id=CASE WHEN e.mode='APPLY' THEN e.from_id ELSE e.to_id END)
                OR (o.state NOT IN ('FAILED','SUCCEEDED','ROLLED_BACK') AND e.step=(SELECT max(step) FROM effect_steps WHERE op_id=o.op_id)
                    AND (d.fence<>e.fence OR d.desired_id<>e.to_id OR d.health NOT IN ('UNKNOWN','BLOCKED') OR o.state NOT IN ('APPLYING','CONFIRMING','UNKNOWN','ROLLING_BACK','RECOVERY_REQUIRED')))""").fetchone(),'LC_NOT_READY','Invalid effect journal',503)
            require(not c.execute("""SELECT 1 FROM simulated_devices s JOIN deployments d USING(lab,kind,logical)
                WHERE s.fence>d.fence OR (d.health='CONFIRMED' AND s.object_id<>d.confirmed_id)
                OR (s.fence>0 AND NOT EXISTS(SELECT 1 FROM effect_steps e JOIN operations o USING(op_id) WHERE e.op_id=s.op_id AND e.fence=s.fence AND o.lab=s.lab AND o.kind=s.kind AND o.logical=s.logical AND s.object_id IN (e.from_id,e.to_id)))""").fetchone(),'LC_NOT_READY','Invalid simulated device journal',503)
        if ws05:
            from .scenario import check_journal
            check_journal(c)
        require(not c.execute("SELECT 1 FROM events e JOIN operations o ON e.op_id=o.op_id WHERE e.lab<>o.lab OR e.kind<>o.kind OR e.logical<>o.logical").fetchone(),
                'LC_NOT_READY','Event target mismatch',503)
        require(not c.execute("SELECT 1 FROM idempotency i JOIN operations o ON i.op_id=o.op_id WHERE i.lab<>o.lab OR i.actor<>o.normal_actor OR i.action<>o.action").fetchone(),
                'LC_NOT_READY','Idempotency target mismatch',503)
    def _event(self,c,target,actor,to_state,reason,*,op_id=None,from_state=None,evaluation_at=None,evidence=None):
        c.execute('INSERT INTO events(op_id,lab,kind,logical,actor,from_state,to_state,reason,real_at,evaluation_at,public_evidence_sha256) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                  (op_id,*target.key(),actor,from_state,to_state,reason,iso(now()),evaluation_at,evidence))

    def _target(self,c,target):
        return _dict(c.execute('SELECT * FROM deployments WHERE lab=? AND kind=? AND logical=?',target.key()).fetchone())

    def _op(self,c,lab,op_id):
        return _dict(c.execute('SELECT * FROM operations WHERE lab=? AND op_id=?',(lab,op_id)).fetchone())

    def create_target(self,target:Target,actor):
        require(isinstance(target,Target),'INVALID_REQUEST','Expected Target',422);safe_id(actor)
        with self._transaction(write=True) as c:
            require(not c.execute('SELECT 1 FROM deployments WHERE lab=? AND kind=? AND logical=?',target.key()).fetchone(),'LC_CONFLICT','Target exists',409)
            require(c.execute('SELECT count(*) FROM deployments WHERE lab=?',(target.lab,)).fetchone()[0]<self.limits.targets_per_lab,'LC_QUOTA','Target limit reached',409)
            c.execute("INSERT INTO deployments(lab,kind,logical,health,revision,fence) VALUES(?,?,?,'UNINITIALIZED',0,0)",target.key())
            c.execute('INSERT INTO policies VALUES(?,?,?,NULL,3,5,0,0)',target.key())
            self._event(c,target,actor,'UNINITIALIZED','CREATED')
            return self._target(c,target)

    def get_target(self,target:Target):
        with self._transaction() as c:return self._target(c,target)

    def begin_intent(self,target:Target,actor,intent:Intent,idem):
        """Journal primitive for future orchestration, not a public renewal API.

        Caller must validate real Normal references and pinned request hash in
        later WS. Does not perform or authorize external side effects.
        """
        require(isinstance(target,Target) and isinstance(intent,Intent),'INVALID_REQUEST','Expected typed intent',422);safe_id(actor)
        with self._transaction(write=True) as c:
            return self._begin_intent(c,target,actor,intent,idem)

    def _begin_intent(self,c,target,actor,intent,idem):
        kh=_key_hash(idem)
        bound=digest(canonical({'target':target.model_dump(),'intent':intent.model_dump()}))
        old=c.execute('SELECT * FROM idempotency WHERE actor=? AND lab=? AND action=? AND key_hash=?',(actor,target.lab,intent.action,kh)).fetchone()
        if old:
            require(not c.execute('SELECT 1 FROM renewal_jobs WHERE op_id=? UNION SELECT 1 FROM effect_steps WHERE op_id=?',(old['op_id'],old['op_id'])).fetchone(),'LC_CONFLICT','Managed renewal requires its orchestrator',409)
            require(old['request_hash']==bound,'LC_CONFLICT','Idempotency request differs',409)
            return self._op(c,target.lab,old['op_id'])
        d=self._target(c,target)
        require(d['revision']==intent.expected_revision and d['health'] not in ('UNKNOWN','BLOCKED'),'LC_CONFLICT','Target revision or state conflict',409)
        require(not c.execute("SELECT 1 FROM operations WHERE lab=? AND kind=? AND logical=? AND state NOT IN ('FAILED','SUCCEEDED','ROLLED_BACK')",target.key()).fetchone(),'LC_CONFLICT','Target has open operation',409)
        require(c.execute('SELECT count(*) FROM operations WHERE lab=?',(target.lab,)).fetchone()[0]<self.limits.operations_per_lab,'LC_QUOTA','Operation limit reached',409)
        op=uid('lcop');at=iso(now())
        c.execute("""INSERT INTO operations(op_id,lab,kind,logical,action,state,expected_revision,revision,request_hash,predecessor_id,key_source_id,issuer_object_id,normal_actor,normal_operation,normal_idem,clock_id,reason,created_at,updated_at)
            VALUES(?,?,?,?,?,'REQUESTING',?,0,?,?,?,?,?,?,?,?, 'REQUESTED',?,?)""",(op,*target.key(),intent.action,intent.expected_revision,intent.request_hash,intent.predecessor_id,intent.key_source_id,intent.issuer_object_id,actor,'lifecycle-'+intent.action,op,intent.clock_id,at,at))
        c.execute('INSERT INTO idempotency VALUES(?,?,?,?,?,?)',(actor,target.lab,intent.action,kh,bound,op))
        c.execute('UPDATE deployments SET revision=revision+1 WHERE lab=? AND kind=? AND logical=? AND revision=?',(*target.key(),intent.expected_revision))
        self._event(c,target,actor,'REQUESTING','REQUESTED',op_id=op)
        return self._op(c,target.lab,op)

    def operation(self,lab,op_id):
        safe_id(lab)
        with self._transaction() as c:return self._op(c,lab,op_id)

    def transition(self,lab,op_id,actor,change:Transition):
        """Only pre-effect failure/retry/unknown edges are enabled in WS-01."""
        safe_id(lab);safe_id(actor);require(isinstance(change,Transition),'INVALID_REQUEST','Expected typed transition',422)
        with self._transaction(write=True) as c:
            op=self._op(c,lab,op_id);target=Target(lab=lab,kind=op['kind'],logical=op['logical'])
            require(not c.execute('SELECT 1 FROM renewal_jobs WHERE op_id=? UNION SELECT 1 FROM effect_steps WHERE op_id=?',(op_id,op_id)).fetchone(),'LC_CONFLICT','Managed renewal requires its orchestrator',409)
            require(op['revision']==change.expected_op_revision,'LC_CONFLICT','Operation revision conflict',409)
            require(op['revision']<self.limits.transitions_per_operation,'LC_QUOTA','Transition limit reached',409)
            require(FOUNDATION_EDGES.get((op['state'],change.state))==change.reason,'LC_CONFLICT','Transition not enabled in foundation',409)
            if change.state in ('UNKNOWN','RECOVERY_REQUIRED'):
                c.execute('UPDATE deployments SET health=?,revision=revision+1 WHERE lab=? AND kind=? AND logical=?',('UNKNOWN' if change.state=='UNKNOWN' else 'BLOCKED',*target.key()))
            c.execute('UPDATE operations SET state=?,reason=?,revision=revision+1,updated_at=? WHERE op_id=? AND revision=?',(change.state,change.reason,iso(now()),op_id,change.expected_op_revision))
            self._event(c,target,actor,change.state,change.reason,op_id=op_id,from_state=op['state'])
            return self._op(c,lab,op_id)

    def append_attempt(self,lab,op_id,actor,attempt:Attempt):
        safe_id(lab);safe_id(actor);require(isinstance(attempt,Attempt),'INVALID_REQUEST','Expected typed attempt',422)
        with self._transaction(write=True) as c:
            op=self._op(c,lab,op_id);target=Target(lab=lab,kind=op['kind'],logical=op['logical'])
            require(not c.execute('SELECT 1 FROM renewal_jobs WHERE op_id=? UNION SELECT 1 FROM effect_steps WHERE op_id=?',(op_id,op_id)).fetchone(),'LC_CONFLICT','Managed renewal requires its orchestrator',409)
            require(op['state']=='REQUESTING' and attempt.stage=='REQUESTING' and attempt.result in ('TEMPORARY_FAILURE','FAILED','UNKNOWN'),
                    'LC_CONFLICT','Attempt stage not enabled in foundation',409)
            require({'TEMPORARY_FAILURE':'TEMPORARY_FAILURE','FAILED':'FAILED_BEFORE_EFFECT','UNKNOWN':'OUTCOME_UNKNOWN'}[attempt.result]==attempt.reason,'LC_CONFLICT','Attempt result and reason differ',409)
            n=c.execute('SELECT count(*) FROM attempts WHERE op_id=?',(op_id,)).fetchone()[0]+1
            require(n<=self.limits.attempts_per_operation,'LC_QUOTA','Attempt limit reached',409)
            c.execute('INSERT INTO attempts VALUES(?,?,?,?,?,?,?,?)',(op_id,n,attempt.stage,attempt.result,attempt.reason,iso(now()),attempt.evaluation_at,attempt.public_evidence_sha256))
            self._event(c,target,actor,op['state'],attempt.reason,op_id=op_id,from_state=op['state'],evaluation_at=attempt.evaluation_at,evidence=attempt.public_evidence_sha256)
            return n

    def events(self,lab,op_id,*,after=0,limit=50):
        safe_id(lab)
        require(type(after) is int and after>=0 and type(limit) is int and 1<=limit<=100,'INVALID_REQUEST','Invalid event page',422)
        with self._transaction() as c:
            self._op(c,lab,op_id)
            rows=[dict(r) for r in c.execute('SELECT * FROM events WHERE lab=? AND op_id=? AND seq>? ORDER BY seq LIMIT ?',(lab,op_id,after,limit+1))]
            return {'items':rows[:limit],'next_after':rows[limit-1]['seq'] if len(rows)>limit else None,'test_only':True}
