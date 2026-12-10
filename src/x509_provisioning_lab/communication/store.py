"""Durable, bounded foundation. No socket, worker or certificate issuance here.
An outstanding intent is ambiguous until an administrator confirms quiescence.
Never infer a successful effect from an intent, a key use, or a restart.
"""
from contextlib import contextmanager, closing
from dataclasses import dataclass
from pathlib import Path
import json
import sqlite3
from ..v2.errors import LabError, require
from ..v2.store import canonical, digest, check_path, uid, write_file, sync_dir
from ..v2.pki import now, iso
from ..lifecycle.store import _initialization_lock, _regular, _key_hash, RESERVED
from .models import Plan, Start, Abandon, PeerStop
from .native import NativeResult, validate_result
from .native_runtime import RUNTIME_NAME
from . import SCHEMA

REPOSITORY_NAME='communication-repository'
DB_NAME='communication.sqlite3'
LOCK_NAME=REPOSITORY_NAME+'.init.lock'
MEMBERS={DB_NAME,*(DB_NAME+s for s in ('-journal','-wal','-shm'))}
DDL=(
    "CREATE TABLE recipes(recipe_id TEXT PRIMARY KEY,lab TEXT NOT NULL,plan TEXT NOT NULL,plan_hash TEXT NOT NULL,UNIQUE(recipe_id,lab))",
    """CREATE TABLE runs(run_id TEXT PRIMARY KEY,lab TEXT NOT NULL,recipe_id TEXT NOT NULL,actor TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('PINNED','INTENT_RECORDED','CLOSED')),revision INTEGER NOT NULL CHECK(revision>=0),
        created_at TEXT NOT NULL,UNIQUE(run_id,lab),FOREIGN KEY(recipe_id,lab) REFERENCES recipes(recipe_id,lab))""",
    """CREATE TABLE source_refs(run_id TEXT PRIMARY KEY REFERENCES runs(run_id),public_refs TEXT NOT NULL,
        private_pin TEXT NOT NULL)""",
    """CREATE TABLE run_steps(run_id TEXT NOT NULL REFERENCES runs(run_id),step_no INTEGER NOT NULL CHECK(step_no=1),
        verdict TEXT NOT NULL CHECK(verdict IN ('NOT_RUN','UNKNOWN')),PRIMARY KEY(run_id,step_no))""",
    """CREATE TABLE attempts(attempt_id TEXT PRIMARY KEY,run_id TEXT NOT NULL,lab TEXT NOT NULL,actor TEXT NOT NULL,
        fence INTEGER NOT NULL CHECK(fence>0),previous_attempt TEXT REFERENCES attempts(attempt_id),
        state TEXT NOT NULL CHECK(state IN ('INTENT_RECORDED','CLOSED')),created_at TEXT NOT NULL,
        UNIQUE(run_id,fence),UNIQUE(attempt_id,run_id),FOREIGN KEY(run_id,lab) REFERENCES runs(run_id,lab))""",
    "CREATE UNIQUE INDEX active_lab ON attempts(lab) WHERE state='INTENT_RECORDED'",
    """CREATE TABLE calls(call_id TEXT PRIMARY KEY,actor TEXT NOT NULL,lab TEXT NOT NULL,key_hash TEXT NOT NULL,
        action TEXT NOT NULL,request_hash TEXT NOT NULL,run_id TEXT NOT NULL,attempt_id TEXT,
        UNIQUE(actor,lab,key_hash),FOREIGN KEY(run_id,lab) REFERENCES runs(run_id,lab),FOREIGN KEY(attempt_id,run_id) REFERENCES attempts(attempt_id,run_id))""",
    "CREATE TABLE results(call_id TEXT PRIMARY KEY REFERENCES calls(call_id),response TEXT NOT NULL)",
    """CREATE TABLE events(seq INTEGER PRIMARY KEY,run_id TEXT NOT NULL,lab TEXT NOT NULL,actor TEXT NOT NULL,
        attempt_id TEXT,kind TEXT NOT NULL CHECK(kind IN ('PINNED','INTENT_RECORDED','KEY_USE','ABANDONED')),
        at TEXT NOT NULL,reason TEXT,FOREIGN KEY(run_id,lab) REFERENCES runs(run_id,lab),FOREIGN KEY(attempt_id,run_id) REFERENCES attempts(attempt_id,run_id))""",
    "CREATE UNIQUE INDEX one_key_use ON events(attempt_id) WHERE kind='KEY_USE'",
    *(f"CREATE TRIGGER {table}_no_update BEFORE UPDATE ON {table} BEGIN SELECT RAISE(ABORT,'immutable record'); END" for table in ('recipes','source_refs','calls','results','events')),
    *(f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table} BEGIN SELECT RAISE(ABORT,'preserve record'); END" for table in ('recipes','source_refs','calls','results','events','runs','run_steps','attempts')),
    "CREATE TRIGGER attempts_identity BEFORE UPDATE OF attempt_id,run_id,lab,actor,fence,previous_attempt,created_at ON attempts BEGIN SELECT RAISE(ABORT,'immutable attempt identity'); END",
    "CREATE TRIGGER attempts_closed BEFORE UPDATE ON attempts WHEN OLD.state='CLOSED' BEGIN SELECT RAISE(ABORT,'closed attempt'); END",
    "CREATE TRIGGER runs_identity BEFORE UPDATE OF run_id,lab,recipe_id,actor,created_at ON runs BEGIN SELECT RAISE(ABORT,'immutable run identity'); END",
)

def _schema(c):return dict(c.execute("SELECT name,sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'"))
with closing(sqlite3.connect(':memory:')) as _ref:
    for _sql in DDL:_ref.execute(_sql)
    EXPECTED_SCHEMA=_schema(_ref)

@dataclass(frozen=True)
class Limits:
    active_global:int=4
    runs_per_lab:int=1000
    events_per_run:int=1000
    max_db_bytes:int=512*1024*1024
    def __post_init__(self):
        bounds=(('active_global',4),('runs_per_lab',1000),('events_per_run',1000),('max_db_bytes',512*1024*1024))
        require(all(type(getattr(self,k)) is int and 0<getattr(self,k)<=n for k,n in bounds),'INVALID_COMMUNICATION_CONFIG','Invalid communication limits')
        require(self.events_per_run>=4 and self.max_db_bytes>=1024*1024,'INVALID_COMMUNICATION_CONFIG','Limits too small for recovery')

def _fail(exc):
    if isinstance(exc,LabError) and exc.code=='UNSAFE_PATH':return exc
    return LabError('CM_NOT_READY','Communication repository unavailable; preserve for inspection',503)

def _safe_row(row):
    require(row is not None,'NOT_FOUND','Communication object not found',404);return dict(row)

def _json(value):return canonical(value).decode('utf-8')

def _request_hash(action,body):return digest(canonical([action,body]))

# FIX01: page headroom is reconstructed from durable INTENT/KEY_USE records,
# never from process memory. Use the actual stored reference size for the
# (potentially overflowing) abandonment receipt. This is intentionally a
# conservative engineering budget, not a proof of every SQLite B-tree layout.
# Budget for the current schema: KEY_USE touches two trees; abandon may touch
# nine (attempts, active_lab, runs, events, calls+2 indexes, results+index).
# Four pages/tree cover ordinary split/root overhead in small DBs; increase
# with the size of the hard cap, and budget twice the variable receipt payload
# (including 1 KiB for the bounded IDs/state/revision and record overhead).
# Revisit these bounds before adding worker effects or changing the schema.
def _is_peer_plan(value):
    try:return Plan.model_validate_json(value).single_peer is not None
    except (ValueError,TypeError) as exc:raise LabError('CM_NOT_READY','Invalid stored plan; preserve for inspection',503) from exc


def _page_growth(hard_pages):
    return 4 + max(0, (hard_pages.bit_length() - 9 + 2) // 3)


def _stop_intent_budget(hard_pages):
    # calls table + two indexes; the request is a fixed hash, not raw JSON.
    return 3 * _page_growth(hard_pages)


def _attempt_budget(page_size, hard_pages, refs_bytes, key_used, peer=False, stop_pending=False):
    growth = _page_growth(hard_pages)
    receipt_pages = (refs_bytes + 1024 + (page_size - 64) - 1) // (page_size - 64)
    # Single-peer attempts reserve the additional durable Stop call and a
    # second bounded (<=1 KiB) result, even at the normal admission cap.
    stop_receipt_pages = (1024 + (page_size - 64) - 1) // (page_size - 64)
    extra = (2 * growth + 2 * stop_receipt_pages + (0 if stop_pending else _stop_intent_budget(hard_pages))) if peer else 0
    return (0 if key_used else 2 * growth, 9 * growth + 2 * receipt_pages + extra)


def _page_count(c):
    return c.execute('PRAGMA page_count').fetchone()[0]


def _set_page_cap(c, cap):
    # SQLite silently raises max_page_count to the existing page_count if a
    # smaller limit is requested. Check its return rather than assume success.
    actual = c.execute(f'PRAGMA max_page_count={cap}').fetchone()[0]
    require(actual == cap, 'CM_LIMIT', 'Communication repository byte quota reached', 429)


class CommunicationStore:
    def __init__(self,artifacts,limits=None):
        self.artifacts=check_path(artifacts)
        require(self.artifacts.is_dir(),'CM_NOT_READY','Expected existing artifacts directory',503)
        require(not any(p.name.casefold().rstrip(' .') in RESERVED for p in (self.artifacts,*self.artifacts.parents)), 'UNSAFE_PATH','Reserved storage namespace')
        self.base=check_path(self.artifacts/REPOSITORY_NAME);self.db=self.base/DB_NAME
        self.limits=Limits() if limits is None else limits
        require(isinstance(self.limits,Limits),'INVALID_COMMUNICATION_CONFIG','Expected typed limits')
        try:
            with _initialization_lock(self.artifacts,lock_name=LOCK_NAME):
                check_path(self.base)
                try:self.base.mkdir(mode=0o700)
                except FileExistsError:pass
                else:
                    write_file(self.db,b'')
                    with self._connect(create=True) as c:
                        c.execute('BEGIN IMMEDIATE')
                        _set_page_cap(c, self.limits.max_db_bytes // c.execute('PRAGMA page_size').fetchone()[0])
                        for sql in DDL:c.execute(sql)
                        c.execute(f'PRAGMA user_version={SCHEMA}');c.commit()
                    sync_dir(self.base);sync_dir(self.artifacts)
                self.check_integrity()
        except (OSError,sqlite3.Error,LabError) as exc:raise _fail(exc) from exc
    def _layout(self):
        check_path(self.base)
        require(self.base.is_dir() and {p.name for p in self.base.iterdir()}<=MEMBERS|{RUNTIME_NAME},'CM_NOT_READY','Unexpected communication repository layout',503)
        runtime=check_path(self.base/RUNTIME_NAME)
        require(not runtime.exists() or runtime.is_dir(),'CM_NOT_READY','Invalid native runtime directory',503)
        _regular(self.db)
        for s in ('-journal','-wal','-shm'):_regular(Path(str(self.db)+s),optional=True)
    @contextmanager
    def _connect(self,create=False):
        c=None
        try:
            self._layout()
            c=sqlite3.connect(self.db.as_uri()+'?mode=rw',uri=True,timeout=30,isolation_level=None)
            c.row_factory=sqlite3.Row
            c.execute('PRAGMA foreign_keys=ON');c.execute('PRAGMA synchronous=FULL');c.execute('PRAGMA busy_timeout=30000');c.execute('PRAGMA trusted_schema=OFF')
            if not create:
                require(c.execute('PRAGMA user_version').fetchone()[0]==SCHEMA and _schema(c)==EXPECTED_SCHEMA,'CM_NOT_READY','Communication schema mismatch',503)
            yield c
        except sqlite3.Error as exc:
            if getattr(exc,'sqlite_errorcode',None)==sqlite3.SQLITE_FULL:raise LabError('CM_LIMIT','Communication repository byte quota reached',429) from exc
            raise _fail(exc) from exc
        except LabError as exc:
            if exc.code=='LC_NOT_READY':raise _fail(exc) from exc
            raise
        except OSError as exc:raise _fail(exc) from exc
        finally:
            if c is not None:c.close()
    def _capacity(self, c):
        page_size = c.execute('PRAGMA page_size').fetchone()[0]
        hard = self.limits.max_db_bytes // page_size
        require(_page_count(c) <= hard, 'CM_LIMIT', 'Communication repository byte quota reached', 429)
        reservations = {
            r['attempt_id']: _attempt_budget(page_size, hard, r['refs_bytes'], r['key_used'],
                                             _is_peer_plan(r['plan']), r['stop_pending'])
            for r in c.execute("""SELECT a.attempt_id, length(CAST(s.public_refs AS BLOB)) AS refs_bytes,
                EXISTS(SELECT 1 FROM events e WHERE e.attempt_id=a.attempt_id AND e.kind='KEY_USE') AS key_used,
                EXISTS(SELECT 1 FROM calls k WHERE k.attempt_id=a.attempt_id AND k.action='peer-stop') AS stop_pending,p.plan
                FROM attempts a JOIN source_refs s USING(run_id) JOIN runs u USING(run_id)
                JOIN recipes p ON p.recipe_id=u.recipe_id WHERE a.state='INTENT_RECORDED'""")
        }
        return page_size, hard, reservations

    @staticmethod
    def _reserved(reservations):
        return sum(key + close for key, close in reservations.values())

    def _admit(self, c, *, new_run=None, recovery_attempt=None, key_use=False, stop_intent=False):
        # Called only after BEGIN IMMEDIATE, after replay/authorization and
        # before any mutation. Other cooperating writers cannot race this
        # calculation. Normal writes may never consume outstanding reserves.
        page_size, hard, reservations = self._capacity(c)
        reserved = self._reserved(reservations)
        pages = _page_count(c)
        if new_run is not None:
            row = c.execute('SELECT length(CAST(s.public_refs AS BLOB)),p.plan FROM source_refs s JOIN runs u USING(run_id) JOIN recipes p USING(recipe_id) WHERE s.run_id=?', (new_run,)).fetchone()
            reserved += sum(_attempt_budget(page_size, hard, row[0], False, _is_peer_plan(row[1])))
        if recovery_attempt is not None:
            key, close = reservations[recovery_attempt]
            released = _stop_intent_budget(hard) if stop_intent else key if key_use else key + close
            # A pre-FIX01 repository may already lack headroom. Permit a
            # best-effort protected recovery within the hard cap, but do not
            # admit normal work or worsen its reservation deficit (post-check).
            if pages + reserved > hard:
                require(not stop_intent, 'CM_LIMIT', 'Insufficient stop reservation; no worker effect', 429)
                _set_page_cap(c, hard)
                return
            reserved -= released
        cap = hard - reserved
        require(pages <= cap, 'CM_LIMIT', 'Communication recovery capacity reserved', 429)
        _set_page_cap(c, cap)

    @contextmanager
    def transaction(self,write=False, *, recovery=False):
        with self._connect() as c:
            c.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            try:
                _, hard, reservations = self._capacity(c)
                pages = _page_count(c)
                reserved = self._reserved(reservations)
                deficit = max(0, pages + reserved - hard)
                # Read/replay remains possible at the soft limit. The default
                # writer cap also protects trusted internal raw transactions.
                _set_page_cap(c, max(pages, hard-reserved) if write else hard)
                changes = c.total_changes
                yield c
                if write and c.total_changes != changes:
                    _, _, remaining = self._capacity(c)
                    after = max(0, _page_count(c) + self._reserved(remaining) - hard)
                    require(after == 0 or (recovery and deficit > 0 and after < deficit),
                            'CM_LIMIT', 'Communication recovery capacity reserved', 429)
                c.commit()
            except BaseException:
                if c.in_transaction:c.rollback()
                raise
    def check_integrity(self):
        with self.transaction() as c:
            require(c.execute('PRAGMA quick_check').fetchone()[0]=='ok' and not c.execute('PRAGMA foreign_key_check').fetchone(),'CM_NOT_READY','Communication DB integrity failure',503)
            require(not c.execute("""SELECT 1 FROM runs r WHERE (r.state='INTENT_RECORDED') != EXISTS(SELECT 1 FROM attempts a WHERE a.run_id=r.run_id AND a.state='INTENT_RECORDED')
                OR NOT EXISTS(SELECT 1 FROM source_refs s WHERE s.run_id=r.run_id) OR NOT EXISTS(SELECT 1 FROM run_steps s WHERE s.run_id=r.run_id)""").fetchone(),'CM_NOT_READY','Communication journal inconsistency',503)
            require(not c.execute("""SELECT 1 FROM calls c LEFT JOIN results r USING(call_id) WHERE (c.action='begin' AND c.attempt_id IS NULL) OR (c.action NOT IN ('begin','peer-stop') AND r.call_id IS NULL)""").fetchone(),'CM_NOT_READY','Incomplete communication receipt',503)
            # A stop call is now a durable intent. It may remain unresolved
            # after a crash and even after explicit abandonment. Never create
            # a result or retry the effect based solely on that intent.
            for row in c.execute("""SELECT k.call_id,k.attempt_id,k.actor,k.lab,k.run_id,a.state,a.actor AS attempt_actor,a.lab AS attempt_lab,
                p.plan,z.response FROM calls k LEFT JOIN attempts a ON a.attempt_id=k.attempt_id
                JOIN runs u ON u.run_id=k.run_id JOIN recipes p ON p.recipe_id=u.recipe_id
                LEFT JOIN results z ON z.call_id=k.call_id WHERE k.action='peer-stop'"""):
                require(row['attempt_id'] is not None and row['actor']==row['attempt_actor'] and row['lab']==row['attempt_lab']
                        and _is_peer_plan(row['plan'])
                        and c.execute("SELECT count(*) FROM calls WHERE attempt_id=? AND action='peer-stop'",(row['attempt_id'],)).fetchone()[0]==1
                        and c.execute("SELECT 1 FROM events WHERE attempt_id=? AND kind='KEY_USE'",(row['attempt_id'],)).fetchone() is not None,
                        'CM_NOT_READY','Invalid peer stop intent binding',503)
                begin=c.execute("SELECT z.response FROM calls b LEFT JOIN results z USING(call_id) WHERE b.attempt_id=? AND b.action='begin'",(row['attempt_id'],)).fetchone()
                require(begin is not None and ((row['response'] is not None and row['state']=='CLOSED' and row['response']==begin[0])
                        or (row['response'] is None and begin[0] is None and (row['state']=='INTENT_RECORDED' or
                            c.execute("SELECT 1 FROM events WHERE attempt_id=? AND kind='ABANDONED'",(row['attempt_id'],)).fetchone() is not None))),
                        'CM_NOT_READY','Invalid peer stop receipt or unresolved intent',503)
            # A completed begin receipt is new in WS-02; validate its bound
            # attempt and immutable recipe. Old unresolved/abandoned intents
            # still have no begin result. Never treat an intent as a verdict.
            for row in c.execute("""SELECT c.run_id,c.lab,c.attempt_id,c.actor,a.state,a.fence,a.actor AS attempt_actor,r.response,p.plan,s.public_refs
                FROM calls c JOIN results r USING(call_id) JOIN attempts a ON a.attempt_id=c.attempt_id
                JOIN runs u ON u.run_id=c.run_id JOIN recipes p ON p.recipe_id=u.recipe_id JOIN source_refs s ON s.run_id=u.run_id WHERE c.action='begin'"""):
                try:
                    receipt=json.loads(row['response'])
                    result=NativeResult.model_validate(receipt['native_result'])
                    require(row['state']=='CLOSED' and row['actor']==row['attempt_actor'] and receipt['run_id']==row['run_id'] and receipt['attempt_id']==row['attempt_id'] and receipt['fence']==row['fence'] and receipt['state']=='CLOSED' and receipt['worker_started'] is True and receipt['verdict']==result.verdict,'CM_NOT_READY','Invalid native receipt binding',503)
                    validate_result(Plan.model_validate_json(row['plan']),result,pins=json.loads(row['public_refs']))
                    require(result.verdict!='ERROR','CM_NOT_READY','Inconclusive native receipt',503)
                    stops=c.execute("SELECT c.actor,c.lab,c.run_id,r.response FROM calls c JOIN results r USING(call_id) WHERE c.attempt_id=? AND c.action='peer-stop'",(row['attempt_id'],)).fetchall()
                    require(len(stops)<=1 and (result.verdict!='STOPPED' or len(stops)==1)
                            and all(result.observed_side and st['actor']==row['actor'] and st['lab']==row['lab'] and st['run_id']==row['run_id'] and st['response']==row['response'] for st in stops),
                            'CM_NOT_READY','Invalid peer stop receipt',503)
                    require(c.execute("SELECT 1 FROM events WHERE attempt_id=? AND kind='KEY_USE'",(row['attempt_id'],)).fetchone() is not None and not c.execute("SELECT 1 FROM events WHERE attempt_id=? AND kind='ABANDONED'",(row['attempt_id'],)).fetchone(),'CM_NOT_READY','Invalid native receipt audit',503)
                except (KeyError,TypeError,ValueError,LabError) as exc:
                    raise LabError('CM_NOT_READY','Invalid native receipt; preserve for inspection',503) from exc
        return {'status':'OK','schema':SCHEMA,'stage':'WS01','network_enabled':False,'test_only':True}
    def validate_native_owner(self,record):
        """Lease metadata must bind to a real immutable attempt/fence in this DB.
        Never infer that a live worker belongs to another Lab from bad metadata.
        """
        with self.transaction() as c:
            require(c.execute("SELECT 1 FROM attempts WHERE attempt_id=? AND run_id=? AND lab=? AND fence=?",
                              (record['attempt_id'],record['run_id'],record['lab'],record['fence'])).fetchone() is not None,
                    'CM_NOT_READY','Native owner record does not match durable attempt',503)
    def _run(self,c,lab,run_id):
        return _safe_row(c.execute('SELECT * FROM runs WHERE lab=? AND run_id=?',(lab,run_id)).fetchone())
    def _view(self,c,lab,run_id):
        r=self._run(c,lab,run_id);refs=c.execute('SELECT public_refs FROM source_refs WHERE run_id=?',(run_id,)).fetchone()
        a=c.execute('SELECT attempt_id,fence,state FROM attempts WHERE run_id=? ORDER BY fence DESC LIMIT 1',(run_id,)).fetchone()
        # An intent without a result is ambiguous even if a caller saw the initial response.
        result={'run_id':run_id,'lab':lab,'state':'UNKNOWN' if r['state']=='INTENT_RECORDED' else r['state'],'revision':r['revision'],
                'verdict':'UNKNOWN' if r['state'] in ('INTENT_RECORDED','CLOSED') else 'NOT_RUN','source_refs':json.loads(refs[0]),
                'attempt':dict(a) if a else None,'worker_started':False,'test_only':True}
        if a and a['state']=='CLOSED':
            receipt=c.execute("SELECT r.response FROM calls c JOIN results r USING(call_id) WHERE c.attempt_id=? AND c.action='begin'",(a['attempt_id'],)).fetchone()
            if receipt:
                native=NativeResult.model_validate(json.loads(receipt[0])['native_result'])
                result.update(verdict=native.verdict,worker_started=True,native_result=json.loads(receipt[0])['native_result'])
        return result
    def status(self,lab,run_id):
        with self.transaction() as c:return self._view(c,lab,run_id)
    def plan(self,lab,run_id):
        with self.transaction() as c:
            r=self._run(c,lab,run_id);p=c.execute('SELECT plan,plan_hash FROM recipes WHERE recipe_id=?',(r['recipe_id'],)).fetchone();s=c.execute('SELECT private_pin FROM source_refs WHERE run_id=?',(run_id,)).fetchone()
            require(digest(p[0].encode())==p[1],'CM_NOT_READY','Plan hash mismatch',503)
            return Plan.model_validate_json(p[0]),s[0]
    def _call(self,c,actor,lab,action,body,key):
        h=_key_hash(key);call=digest(canonical([actor,lab,h]));request=_request_hash(action,body)
        row=c.execute('SELECT * FROM calls WHERE call_id=?',(call,)).fetchone()
        if row:
            require(row['request_hash']==request,'CM_CONFLICT','Idempotency key reused with different request',409)
            result=c.execute('SELECT response FROM results WHERE call_id=?',(call,)).fetchone()
            require(result is not None,'CM_UNKNOWN','Prior intent has no result; explicit recovery required',409)
            return call,h,request,json.loads(result[0])
        return call,h,request,None
    def replay(self,actor,lab,action,body,key):
        with self.transaction() as c:return self._call(c,actor,lab,action,body,key)[3]
    def _save_call(self,c,identity,actor,lab,action,run_id,attempt_id,response=None):
        call,h,request,_=identity;c.execute('INSERT INTO calls VALUES(?,?,?,?,?,?,?,?)',(call,actor,lab,h,action,request,run_id,attempt_id))
        if response is not None:c.execute('INSERT INTO results VALUES(?,?)',(call,_json(response)))
    def _event(self,c,lab,run_id,actor,kind,attempt=None,reason=None,*,reserve=0):
        n=c.execute('SELECT count(*) FROM events WHERE run_id=?',(run_id,)).fetchone()[0]
        require(n+1+reserve<=self.limits.events_per_run,'CM_LIMIT','Communication event quota reached',429)
        c.execute('INSERT INTO events(run_id,lab,actor,attempt_id,kind,at,reason) VALUES(?,?,?,?,?,?,?)',(run_id,lab,actor,attempt,kind,iso(now()),reason))
    def create(self,actor,lab,plan,pins,private_pin,key):
        data=plan.model_dump(mode='json');require(len(canonical(data))<=256*1024,'CM_LIMIT','Request byte limit',413)
        with self.transaction(True) as c:
            call=self._call(c,actor,lab,'create',data,key)
            if call[3] is not None:return call[3]
            require(c.execute('SELECT count(*) FROM runs WHERE lab=?',(lab,)).fetchone()[0]<self.limits.runs_per_lab,'CM_LIMIT','Communication run quota reached',429)
            self._admit(c)
            run_id,recipe=uid('crun'),uid('crec')
            c.execute('INSERT INTO recipes VALUES(?,?,?,?)',(recipe,lab,_json(data),digest(canonical(data))))
            c.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?)',(run_id,lab,recipe,actor,'PINNED',0,iso(now())))
            c.execute('INSERT INTO source_refs VALUES(?,?,?)',(run_id,_json(pins),private_pin));c.execute("INSERT INTO run_steps VALUES(?,1,'NOT_RUN')",(run_id,))
            self._event(c,lab,run_id,actor,'PINNED');result=self._view(c,lab,run_id);self._save_call(c,call,actor,lab,'create',run_id,None,result);return result
    def begin(self,actor,lab,run_id,req,key,private_pin):
        body=[run_id,req.model_dump(mode='json')]
        with self.transaction(True) as c:
            call=self._call(c,actor,lab,'begin',body,key)
            require(call[3] is None,'CM_CONFLICT','Unexpected begin receipt',409)
            r=self._run(c,lab,run_id)
            require(r['revision']==req.expected_revision,'CM_CONFLICT','Stale run revision',409)
            require(r['state'] in ('PINNED','CLOSED'),'CM_UNKNOWN','Outstanding intent; recovery required',409)
            old=c.execute('SELECT attempt_id,fence FROM attempts WHERE run_id=? ORDER BY fence DESC LIMIT 1',(run_id,)).fetchone()
            require(req.previous_attempt==(old['attempt_id'] if old else None),'CM_CONFLICT','Retry must identify previous attempt',409)
            require(c.execute('SELECT private_pin FROM source_refs WHERE run_id=?',(run_id,)).fetchone()[0]==private_pin,'CM_SOURCE_DRIFT','Pinned source changed',409)
            require(c.execute("SELECT count(*) FROM attempts WHERE state='INTENT_RECORDED'").fetchone()[0]<self.limits.active_global and not c.execute("SELECT 1 FROM attempts WHERE lab=? AND state='INTENT_RECORDED'",(lab,)).fetchone(),'CM_LIMIT','Communication reservation quota reached',429)
            self._admit(c, new_run=run_id)
            attempt=uid('catt');fence=1 if not old else old['fence']+1
            c.execute('INSERT INTO attempts VALUES(?,?,?,?,?,?,?,?)',(attempt,run_id,lab,actor,fence,req.previous_attempt,'INTENT_RECORDED',iso(now())))
            c.execute("UPDATE runs SET state='INTENT_RECORDED',revision=revision+1 WHERE run_id=?",(run_id,));c.execute("UPDATE run_steps SET verdict='UNKNOWN' WHERE run_id=?",(run_id,))
            # Reserve capacity for the key-use record and an explicit recovery event.
            self._event(c,lab,run_id,actor,'INTENT_RECORDED',attempt,reserve=2)
            self._save_call(c,call,actor,lab,'begin',run_id,attempt)
            return {'run_id':run_id,'attempt_id':attempt,'fence':fence,'revision':r['revision']+1,'state':'INTENT_RECORDED','worker_started':False}
    def _active(self,c,actor,lab,run_id,attempt_id,fence):
        r=self._run(c,lab,run_id);a=c.execute('SELECT * FROM attempts WHERE run_id=? AND lab=? AND attempt_id=?',(run_id,lab,attempt_id)).fetchone()
        require(a is not None and a['actor']==actor and a['fence']==fence and a['state']=='INTENT_RECORDED' and r['state']=='INTENT_RECORDED','CM_CONFLICT','Stale or unauthorized attempt fence',409)
        return a
    def authorize_material(self,actor,lab,run_id,attempt_id,fence):
        with self.transaction() as c:
            self._active(c,actor,lab,run_id,attempt_id,fence)
            require(not c.execute("SELECT 1 FROM events WHERE attempt_id=? AND kind='KEY_USE'",(attempt_id,)).fetchone(),'CM_UNKNOWN','Key use already recorded; recovery required',409)
    def record_material(self,actor,lab,run_id,attempt_id,fence,private_pin):
        with self.transaction(True, recovery=True) as c:
            self._active(c,actor,lab,run_id,attempt_id,fence)
            require(c.execute('SELECT private_pin FROM source_refs WHERE run_id=?',(run_id,)).fetchone()[0]==private_pin,'CM_SOURCE_DRIFT','Pinned source changed',409)
            require(not c.execute("SELECT 1 FROM events WHERE attempt_id=? AND kind='KEY_USE'",(attempt_id,)).fetchone(),'CM_UNKNOWN','Key use already recorded; recovery required',409)
            self._admit(c, recovery_attempt=attempt_id, key_use=True)
            self._event(c,lab,run_id,actor,'KEY_USE',attempt_id,'MATERIAL_ACCESS_AUTHORIZED',reserve=1)
    def confirm_material(self,actor,lab,run_id,attempt_id,fence,private_pin):
        with self.transaction() as c:
            self._active(c,actor,lab,run_id,attempt_id,fence)
            require(c.execute('SELECT private_pin FROM source_refs WHERE run_id=?',(run_id,)).fetchone()[0]==private_pin,'CM_SOURCE_DRIFT','Pinned source changed',409)
            require(c.execute("SELECT 1 FROM events WHERE attempt_id=? AND kind='KEY_USE'",(attempt_id,)).fetchone(),'CM_UNKNOWN','Key-use authorization missing',409)
    def abandon(self,actor,lab,run_id,req,key):
        body=[run_id,req.model_dump(mode='json')]
        with self.transaction(True, recovery=True) as c:
            call=self._call(c,actor,lab,'abandon',body,key)
            if call[3] is not None:return call[3]
            r=self._run(c,lab,run_id)
            require(req.quiesced is True and r['revision']==req.expected_revision and r['state']=='INTENT_RECORDED','CM_CONFLICT','Quiescence and current unresolved revision required',409)
            a=_safe_row(c.execute("SELECT * FROM attempts WHERE run_id=? AND state='INTENT_RECORDED'",(run_id,)).fetchone())
            self._admit(c, recovery_attempt=a['attempt_id'])
            c.execute("UPDATE attempts SET state='CLOSED' WHERE attempt_id=?",(a['attempt_id'],));c.execute("UPDATE runs SET state='CLOSED',revision=revision+1 WHERE run_id=?",(run_id,))
            self._event(c,lab,run_id,actor,'ABANDONED',a['attempt_id'],req.reason)
            result=self._view(c,lab,run_id);self._save_call(c,call,actor,lab,'abandon',run_id,a['attempt_id'],result);return result

    def reserve_peer_stop(self,actor,lab,run_id,req,key,fence):
        """Claim the idempotency key before any stop notification/effect.

        All competing calls share the unique actor/lab/key index. The stop
        call itself is the durable intent; no schema or historical rewrite.
        On loss of the owner, an unresolved call replays UNKNOWN, never stops
        a new worker. Recovery uses explicit quiescence and a new key/fence.
        """
        require(isinstance(req,PeerStop),'INVALID_REQUEST','Expected PeerStop',422)
        req=PeerStop.model_validate(req)
        body=[run_id,req.model_dump(mode='json')]
        with self.transaction(True,recovery=True) as c:
            call=self._call(c,actor,lab,'peer-stop',body,key)
            if call[3] is not None:return call[3]
            self._active(c,actor,lab,run_id,req.attempt_id,fence)
            require(self._run(c,lab,run_id)['revision']==req.expected_revision,'CM_CONFLICT','Stale peer revision',409)
            plan=c.execute('SELECT p.plan FROM recipes p JOIN runs r USING(recipe_id) WHERE r.run_id=?',(run_id,)).fetchone()[0]
            require(Plan.model_validate_json(plan).single_peer is not None,'CM_CONFLICT','Expected single-peer attempt',409)
            require(c.execute("SELECT 1 FROM events WHERE attempt_id=? AND kind='KEY_USE'",(req.attempt_id,)).fetchone() is not None,'CM_CONFLICT','Peer not dispatched',409)
            require(not c.execute("SELECT 1 FROM calls WHERE attempt_id=? AND action='peer-stop'",(req.attempt_id,)).fetchone(),'CM_CONFLICT','Stop already reserved for attempt',409)
            self._admit(c,recovery_attempt=req.attempt_id,stop_intent=True)
            self._save_call(c,call,actor,lab,'peer-stop',run_id,req.attempt_id)
            return None

    def complete_native(self,actor,lab,run_id,attempt_id,fence,result,*,stop_call=None):
        """Commit a bounded result only after trusted supervisor confirmed exit.

        Reuses the close reservation plus the single-peer extra result budget.
        A stop result can only finalize its already committed stop intent.
        A commit failure retains the intent (UNKNOWN). run_steps remains the
        WS-01 historical dispatch marker; verdict comes from the begin receipt.
        """
        require(isinstance(result,NativeResult),'CM_UNKNOWN','Invalid native result',409)
        with self.transaction(True,recovery=True) as c:
            self._active(c,actor,lab,run_id,attempt_id,fence)
            require(c.execute("SELECT 1 FROM events WHERE attempt_id=? AND kind='KEY_USE'",(attempt_id,)).fetchone() is not None,'CM_UNKNOWN','Missing key audit',409)
            row=_safe_row(c.execute("SELECT call_id FROM calls WHERE attempt_id=? AND action='begin'",(attempt_id,)).fetchone())
            plan=c.execute('SELECT p.plan FROM recipes p JOIN runs r USING(recipe_id) WHERE r.run_id=?',(run_id,)).fetchone()[0]
            plan=Plan.model_validate_json(plan)
            pins=json.loads(c.execute('SELECT public_refs FROM source_refs WHERE run_id=?',(run_id,)).fetchone()[0])
            result=validate_result(plan,result,pins=pins)
            require(result.classification=='v3' and result.verdict!='ERROR','CM_UNKNOWN','Inconclusive or legacy native result',409)
            require(result.verdict!='STOPPED' or stop_call is not None,'CM_UNKNOWN','Missing explicit stop request',409)
            reserved_stop=c.execute("SELECT * FROM calls WHERE attempt_id=? AND action='peer-stop'",(attempt_id,)).fetchall()
            require(len(reserved_stop)==(1 if stop_call is not None else 0),'CM_UNKNOWN','Stop intent not bound to supervisor',409)
            if stop_call is not None:
                stop_actor,req,key=stop_call
                require(plan.single_peer is not None and stop_actor==actor and isinstance(req,PeerStop)
                        and req.attempt_id==attempt_id and req.expected_revision==self._run(c,lab,run_id)['revision'],
                        'CM_CONFLICT','Invalid stop binding',409)
                stop=reserved_stop[0];h=_key_hash(key)
                require(stop['actor']==actor and stop['lab']==lab and stop['run_id']==run_id and stop['key_hash']==h
                        and stop['call_id']==digest(canonical([actor,lab,h]))
                        and stop['request_hash']==_request_hash('peer-stop',[run_id,req.model_dump(mode='json')])
                        and not c.execute('SELECT 1 FROM results WHERE call_id=?',(stop['call_id'],)).fetchone(),
                        'CM_UNKNOWN','Stop reservation mismatch',409)
            self._admit(c,recovery_attempt=attempt_id)
            c.execute("UPDATE attempts SET state='CLOSED' WHERE attempt_id=?",(attempt_id,))
            c.execute("UPDATE runs SET state='CLOSED',revision=revision+1 WHERE run_id=?",(run_id,))
            receipt={'run_id':run_id,'attempt_id':attempt_id,'fence':fence,'revision':self._run(c,lab,run_id)['revision'],'state':'CLOSED','worker_started':True,'verdict':result.verdict,'native_result':result.model_dump(mode='json'),'test_only':True}
            require(len(canonical(receipt))<=1024,'CM_LIMIT','Native receipt exceeds reserved size',429)
            c.execute('INSERT INTO results VALUES(?,?)',(row['call_id'],_json(receipt)))
            if stop_call is not None:c.execute('INSERT INTO results VALUES(?,?)',(stop['call_id'],_json(receipt)))
            return receipt
