"""SQLite metadata, immutable artifact directories and crash detection.

A committed DB row is the publication point. A crash before commit can leave an
orphan directory, which is detected (never automatically trusted or deleted).
The OS user is the security boundary; shared malicious host users are out of scope.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import uuid
from .errors import LabError, require
from ..paths import is_link_or_reparse
from .pki import now, iso

SCHEMA=2
ID_RE=re.compile(r'[a-z0-9][a-z0-9_-]{0,47}\Z')
OBJECT_RE=re.compile(r'(?:ca|cset)-[a-f0-9]{32}\Z')
FILES={'root.cert.pem','intermediate.cert.pem','leaf.cert.pem','leaf.key.pem','ca.key.pem','request.csr.pem','certificate-chain.pem','manifest.json'}

def digest(data): return hashlib.sha256(data).hexdigest()
def canonical(obj): return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode('utf-8')
def uid(prefix): return prefix+'-'+uuid.uuid4().hex

def safe_id(value):
    require(isinstance(value,str) and ID_RE.fullmatch(value),'INVALID_ID','Invalid lab or logical ID')
    return value

def safe_object(value):
    require(isinstance(value,str) and OBJECT_RE.fullmatch(value),'INVALID_ID','Invalid object ID')
    return value

def check_path(p):
    p=Path(p).absolute()
    for part in reversed([p,*p.parents]):
        require(not is_link_or_reparse(part),'UNSAFE_PATH','Symbolic links or junctions are not allowed')
    return p

def lstat_sqlite_member(path, *, optional=False):
    """Recheck a transient unlinked regular SQLite sidecar, never follow links.

    On POSIX, lstat can resolve an inode just before SQLite unlinks its last
    name, then report st_nlink == 0. Only the caller-selected optional SQLite
    sidecars may disappear. Recheck the name to detect replacement objects;
    never accept a zero-link snapshot as an existing valid file. All other
    types, link counts and I/O errors are left to the original strict checks.
    Bound the number of observations so persistent anomalies fail closed.
    """
    for _ in range(8):
        info = path.lstat()
        if not (optional and stat.S_ISREG(info.st_mode) and info.st_nlink == 0
                and not (getattr(info, 'st_file_attributes', 0) & 0x400)):
            return info
    return info  # still zero: caller rejects it (not a confirmed absence)

def write_file(p,data):
    check_path(p)
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_BINARY',0),0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(data);f.flush();os.fsync(f.fileno())

def sync_dir(path):
    if os.name!='nt':
        fd=os.open(path,os.O_RDONLY|getattr(os,'O_DIRECTORY',0))
        try: os.fsync(fd)
        finally: os.close(fd)

class Store:
    def __init__(self,base):
        self.base=check_path(base);self.db=self.base/'lab.sqlite3';self.objects=self.base/'objects'
        require(not any(p.name.casefold().rstrip(' .') in ('lifecycle-repository','lifecycle-repository.init.lock','communication-repository','communication-repository.init.lock') for p in (self.base,*self.base.parents)),
                'UNSAFE_PATH','Normal repository cannot use lifecycle storage')
        require(not self.base.exists() or self.base.is_dir(),'UNSAFE_PATH','Repository path must be a directory')
        self.base.mkdir(parents=True,exist_ok=True,mode=0o700)
        check_path(self.db);check_path(self.objects)
        if not self.db.exists():
            require(not any(self.base.iterdir()),'REPOSITORY_MISSING','Existing repository without its database',409)
            self.objects.mkdir(mode=0o700)
            try:
                with self.connect(create=True) as c:
                    c.executescript('''BEGIN IMMEDIATE;
                    CREATE TABLE labs (id TEXT PRIMARY KEY, hierarchy TEXT NOT NULL, created_at TEXT NOT NULL);
                    CREATE TABLE objects (id TEXT PRIMARY KEY, lab TEXT NOT NULL REFERENCES labs(id), kind TEXT NOT NULL, logical TEXT NOT NULL, generation INTEGER NOT NULL, manifest TEXT NOT NULL, hashes TEXT NOT NULL, revoked_at TEXT, reason TEXT, UNIQUE(lab,kind,logical,generation));
                    CREATE TABLE idempotency (actor TEXT NOT NULL, lab TEXT NOT NULL, operation TEXT NOT NULL, key TEXT NOT NULL, request_hash TEXT NOT NULL, response TEXT NOT NULL, PRIMARY KEY(actor,lab,operation,key));
                    CREATE TABLE audit (id INTEGER PRIMARY KEY, actor TEXT NOT NULL, lab TEXT NOT NULL, operation TEXT NOT NULL, target TEXT NOT NULL, at TEXT NOT NULL);
                    PRAGMA user_version=2; COMMIT;''')
            except sqlite3.Error as e: raise LabError('REPOSITORY_ERROR','Database initialization failed',500) from e
            if os.name!='nt': self.db.chmod(0o600)
        self.check_integrity()

    @contextmanager
    def connect(self,create=False):
        check_path(self.db)
        for suffix in ('-journal','-wal','-shm'): check_path(Path(str(self.db)+suffix))
        if not create: require(self.db.is_file(),'REPOSITORY_MISSING','Database disappeared',409)
        c=None
        try:
            # mode=rw prevents sqlite from silently creating a replacement DB.
            c=sqlite3.connect(self.db.as_uri()+('?mode=rwc' if create else '?mode=rw'),uri=True,timeout=30,isolation_level=None)
            c.row_factory=sqlite3.Row;c.execute('PRAGMA foreign_keys=ON');c.execute('PRAGMA synchronous=FULL');c.execute('PRAGMA busy_timeout=30000')
            if not create:
                require(c.execute('PRAGMA user_version').fetchone()[0]==SCHEMA,'REPOSITORY_SCHEMA','Unsupported repository schema',409)
                required={'labs','objects','idempotency','audit'}
                require(required <= {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")},'REPOSITORY_CORRUPT','Required tables missing',409)
            yield c
        except sqlite3.Error as e:
            raise LabError('REPOSITORY_ERROR','SQLite operation failed; inspect repository locally',500) from e
        finally:
            if c is not None:c.close()

    def check_integrity(self):
        with self.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            try:
                require(c.execute('PRAGMA quick_check').fetchone()[0]=='ok' and not c.execute('PRAGMA foreign_key_check').fetchone(),'REPOSITORY_CORRUPT','SQLite integrity check failed',409)
                check_path(self.objects);require(self.objects.is_dir(),'REPOSITORY_CORRUPT','Artifact directory missing',409)
                expected={r[0] for r in c.execute('SELECT id FROM objects')}
                actual={p.name for p in self.objects.iterdir()}
                require(actual==expected,'INCOMPLETE_REPOSITORY','Missing or orphan artifacts; preserve directory for inspection',409)
                tx=Tx(self,c)
                for name in actual: tx.files(tx.record(name))
                require({p.name for p in self.base.iterdir()} <= {'lab.sqlite3','lab.sqlite3-journal','lab.sqlite3-wal','lab.sqlite3-shm','objects'},'INCOMPLETE_REPOSITORY','Unexpected repository members',409)
            finally:c.rollback()

    @contextmanager
    def transaction(self,write=False):
        with self.connect() as c:
            c.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            tx=Tx(self,c)
            try:
                yield tx
                c.commit()
            except BaseException:
                c.rollback()
                # Remove only directories that this transaction created.
                for p in reversed(tx.created):
                    if p.is_dir() and not p.is_symlink(): shutil.rmtree(p)
                raise

class Tx:
    def __init__(self,store,c): self.store,self.c=store,c;self.created=[]
    def lab(self,id):
        safe_id(id);r=self.c.execute('SELECT * FROM labs WHERE id=?',(id,)).fetchone()
        require(r is not None,'NOT_FOUND','Lab not found',404);return dict(r)
    def labs(self):return [dict(r) for r in self.c.execute('SELECT * FROM labs ORDER BY id')]
    def create_lab(self,id,hierarchy):
        safe_id(id);require(hierarchy in ('direct','intermediate'),'INVALID_HIERARCHY','Invalid hierarchy')
        require(self.c.execute('SELECT 1 FROM labs WHERE id=?',(id,)).fetchone() is None,'ALREADY_EXISTS','Lab already exists',409)
        self.c.execute('INSERT INTO labs VALUES(?,?,?)',(id,hierarchy,iso(now())));return self.lab(id)
    def record(self,id):
        safe_object(id);r=self.c.execute('SELECT * FROM objects WHERE id=?',(id,)).fetchone()
        require(r is not None,'NOT_FOUND','Certificate object not found',404);return self._decode(r)
    def _decode(self,r):
        r=dict(r)
        try:r['manifest']=json.loads(r['manifest']);r['hashes']=json.loads(r['hashes'])
        except (ValueError,TypeError) as e:raise LabError('REPOSITORY_CORRUPT','Invalid metadata',409) from e
        require(isinstance(r['manifest'],dict) and isinstance(r['hashes'],dict),'REPOSITORY_CORRUPT','Invalid metadata',409)
        return r
    def latest(self,lab,kind,logical,generation=None,optional=False):
        sql='SELECT * FROM objects WHERE lab=? AND kind=? AND logical=?';args=[lab,kind,logical]
        if generation is not None:sql+=' AND generation=?';args.append(generation)
        r=self.c.execute(sql+' ORDER BY generation DESC LIMIT 1',args).fetchone()
        if r is None and optional:return None
        require(r is not None,'NOT_FOUND','Requested certificate authority or generation not found',404);return self._decode(r)
    def list(self,lab,kind):
        self.lab(lab);return [self._decode(r) for r in self.c.execute('SELECT * FROM objects WHERE lab=? AND kind=? ORDER BY logical,generation',(lab,kind))]
    def publish(self,id,lab,kind,logical,generation,manifest,files):
        safe_object(id);self.lab(lab);safe_id(logical)
        require(set(files)<=FILES and 'manifest.json' not in files,'INVALID_ARTIFACT','Unexpected artifact')
        manifest={**manifest,'artifact_sha256':{k:digest(v) for k,v in files.items() if not k.endswith('.key.pem')}}
        files={**files,'manifest.json':canonical(manifest)+b'\n'};hashes={k:digest(v) for k,v in files.items()}
        directory=check_path(self.store.objects/id);stage=check_path(self.store.objects/('.stage-'+uuid.uuid4().hex))
        require(not directory.exists(),'ALREADY_EXISTS','Artifact already exists',409)
        stage.mkdir(mode=0o700);self.created.append(stage)
        for name,data in files.items():write_file(stage/name,data)
        sync_dir(stage);os.rename(stage,directory);self.created.append(directory);sync_dir(self.store.objects)
        self.c.execute('INSERT INTO objects(id,lab,kind,logical,generation,manifest,hashes) VALUES(?,?,?,?,?,?,?)',(id,lab,kind,logical,generation,canonical(manifest).decode(),canonical(hashes).decode()))
        return self.record(id)
    def files(self,r):
        directory=check_path(self.store.objects/safe_object(r['id']))
        require(directory.is_dir(),'ARTIFACT_CORRUPT','Certificate artifact directory missing',409)
        expected=r['hashes'];require(set(expected)<=FILES and 'manifest.json' in expected,'REPOSITORY_CORRUPT','Unexpected artifact manifest',409)
        require({p.name for p in directory.iterdir()}==set(expected),'ARTIFACT_CORRUPT','Missing or unexpected artifact',409)
        data={}
        for name,h in expected.items():
            p=check_path(directory/name);require(p.is_file(),'ARTIFACT_CORRUPT','Artifact not a file',409);v=p.read_bytes()
            require(digest(v)==h,'ARTIFACT_CORRUPT','Artifact hash mismatch',409);data[name]=v
        require(data['manifest.json']==canonical(r['manifest'])+b'\n','ARTIFACT_CORRUPT','Metadata mismatch',409)
        return data
    def revoke(self,r,reason):
        require(r['revoked_at'] is None,'ALREADY_REVOKED','Certificate already revoked',409)
        at=iso(now());self.c.execute('UPDATE objects SET revoked_at=?,reason=? WHERE id=?',(at,reason,r['id']));return self.record(r['id'])
    def replay_record(self,id,lab):
        try:
            record=self.record(id)
        except LabError as exc:
            if exc.code in ('NOT_FOUND','INVALID_ID'):
                raise LabError('REPOSITORY_CORRUPT','Replay object missing or invalid',409) from exc
            raise
        require(record['lab']==lab,'REPOSITORY_CORRUPT','Replay object lab mismatch',409)
        return record
    def idem(self,actor,lab,op,key,body,fn,validate_replay=None):
        if key is not None:
            require(isinstance(key,str) and 1<=len(key)<=128 and key.isascii() and all(33<=ord(x)<=126 for x in key),'INVALID_IDEMPOTENCY_KEY','Invalid Idempotency-Key')
            h=digest(canonical(body));r=self.c.execute('SELECT request_hash,response FROM idempotency WHERE actor=? AND lab=? AND operation=? AND key=?',(actor,lab,op,key)).fetchone()
            if r:
                require(r['request_hash']==h,'IDEMPOTENCY_CONFLICT','Same key used with different request',409)
                result=json.loads(r['response'])
                target=result.get('certificate_set_id') or result.get('id')
                if op=='create-lab':
                    self.lab(lab)
                else:
                    record=self.replay_record(target,lab)
                    files=self.files(record)
                    # Check pinned issuer/root artifacts too, without revalidating expiry or revocation.
                    for parent in {record['manifest'].get('root_id'),record['manifest'].get('issuer_object_id')} - {None, target}:
                        ancestor=self.replay_record(parent,lab)
                        self.files(ancestor)
                    if validate_replay is not None: validate_replay(record,files)
                return result
        result=fn()
        if key is not None:self.c.execute('INSERT INTO idempotency VALUES(?,?,?,?,?,?)',(actor,lab,op,key,h,canonical(result).decode()))
        self.audit(actor,lab,op,result.get('certificate_set_id') or result.get('issuer_generation_id') or result.get('id') or lab)
        return result
    def audit(self,actor,lab,op,target):self.c.execute('INSERT INTO audit(actor,lab,operation,target,at) VALUES(?,?,?,?,?)',(actor,lab,op,target,iso(now())))
