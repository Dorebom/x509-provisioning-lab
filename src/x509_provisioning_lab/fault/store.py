"""Independent immutable scenario/run repository (schema 1).

The DB commit is the publication point. Only trusted internal code can publish
an inspected run. No certificate parsing or fault signing is performed here:
malformed fixtures are byte data, not evidence of storage corruption. All
files, including non-exportable evidence/keys, are checked against DB hashes.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import uuid
from pydantic import ValidationError
from cryptography.hazmat.primitives import serialization as ser
from cryptography.exceptions import UnsupportedAlgorithm
from ..v2.errors import LabError, require
from ..v2.store import canonical, digest, safe_id, check_path, write_file, sync_dir, uid, lstat_sqlite_member
from ..v2.pki import now, iso
from . import SCHEMA
from .catalog import expected_for
from .models import Scenario, RunManifest, RunDraft, Sources, ScenarioCreate, json_data, timestamp

SCENARIO_RE = re.compile(r'scn-[a-f0-9]{32}\Z')
RUN_RE = re.compile(r'frun-[a-f0-9]{32}\Z')
# Unique event suffix preserves schema 1's UNIQUE(action,target_id) while
# recording every private export, including repeated exports of one Run.
EXPORT_ACTION_RE = re.compile(r'export-private-(dut|peer)-(encrypted|unencrypted)-[a-f0-9]{32}\Z')
HASH_RE = re.compile(r'[a-f0-9]{64}\Z')
SIDES = ('dut','peer')
PUBLIC_FILES = frozenset(f'{side}.{name}' for side in SIDES for name in (
    'leaf.cert.pem','leaf.cert.der','intermediate.cert.pem','intermediate.cert.der',
    'subca.cert.pem','subca.cert.der','certificate-chain.pem','trust-anchor.pem','trust-anchor.der','overlay.json'))
PRIVATE_FILES = frozenset(f'{side}.fault-key.{fmt}' for side in SIDES for fmt in ('pem','der'))
EVIDENCE_FILES = frozenset(f'{side}.evidence-{name}.cert.{fmt}' for side in SIDES for name in ('root','issuer','intermediate','subca') for fmt in ('pem','der'))
FILES = PUBLIC_FILES | PRIVATE_FILES | EVIDENCE_FILES | {'manifest.json'}
TABLES = {'scenarios','runs','idempotency','audit'}
DB_NAME = 'fault.sqlite3'
REPOSITORY_NAME = 'fault-repository'
MEMBERS = {DB_NAME, DB_NAME+'-journal', DB_NAME+'-wal', DB_NAME+'-shm','objects'}

@dataclass(frozen=True)
class FaultLimits:
    scenarios_per_lab: int = 128
    runs_per_lab: int = 256
    run_bytes: int = 4*1024*1024
    request_bytes: int = 64*1024
    def __post_init__(self):
        require(all(type(v) is int and v>0 for v in vars(self).values()),'INVALID_FAULT_CONFIG','Positive integer limits required')


def _id(value, pattern):
    require(isinstance(value,str) and pattern.fullmatch(value),'INVALID_ID','Invalid fault object ID')
    return value


def _idem_key(key):
    if key is not None:
        require(isinstance(key,str) and 1<=len(key)<=128 and key.isascii() and all(33<=ord(x)<=126 for x in key),
                'INVALID_IDEMPOTENCY_KEY','Invalid Idempotency-Key')


def _guard(path):
    try:
        return check_path(path)
    except LabError as exc:
        raise LabError('UNSAFE_PATH','Links or reparse points are not allowed') from exc


def _regular(path, *, optional=False):
    # SQLite can unlink an auxiliary file during another connection's commit.
    # Inspect without following links; recheck a zero-link sidecar snapshot.
    # Absence is acceptable only
    # for the three optional sidecars, never for the DB or run artifacts.
    p=Path(path).absolute()
    _guard(p.parent)
    try: s=lstat_sqlite_member(p, optional=optional)
    except FileNotFoundError as exc:
        if optional:return None
        raise LabError('FAULT_ARTIFACT_CORRUPT','Expected regular file missing',409) from exc
    except OSError as exc:
        raise LabError('FAULT_NOT_READY','Fault repository file operation failed',503) from exc
    require(not (stat.S_ISLNK(s.st_mode) or getattr(s,'st_file_attributes',0)&0x400),
            'UNSAFE_PATH','Links or reparse points are not allowed')
    require(stat.S_ISREG(s.st_mode) and s.st_nlink==1,'FAULT_ARTIFACT_CORRUPT','Expected independent regular file',409)
    return s


def _decode(value, model):
    try:
        m=model.model_validate_json(value)
        require(canonical(json_data(m)).decode()==value,'FAULT_REPOSITORY_CORRUPT','Noncanonical stored metadata',409)
        return m
    except (ValidationError,ValueError,TypeError) as exc:
        raise LabError('FAULT_REPOSITORY_CORRUPT','Invalid stored metadata',409) from exc


def _object_json(value):
    try:
        obj=json.loads(value)
        require(isinstance(obj,dict) and canonical(obj).decode()==value,'FAULT_REPOSITORY_CORRUPT','Invalid stored JSON',409)
        return obj
    except (ValueError,TypeError) as exc:
        raise LabError('FAULT_REPOSITORY_CORRUPT','Invalid stored JSON',409) from exc


def _validate_sources(recipe,sources):
    require(sources.dut.set_id==recipe.dut_set_id and sources.peer.set_id==recipe.peer_set_id and
            sources.dut.root_id==sources.peer.root_id and sources.dut.root_fingerprint_sha256==sources.peer.root_fingerprint_sha256,
            'FAULT_REPOSITORY_CORRUPT','Scenario source binding mismatch',409)
    # Never place hashes of secret files or arbitrary internal paths in public metadata.
    allowed={'leaf.cert.pem','root.cert.pem','intermediate.cert.pem','certificate-chain.pem','request.csr.pem','manifest.json'}
    for src in (sources.dut,sources.peer,sources.replacement_set,sources.replacement_issuer):
        if src is not None:
            required={'manifest.json','request.csr.pem'}
            if hasattr(src,'set_id'):
                required|={'leaf.cert.pem','root.cert.pem','certificate-chain.pem'}
                if src.chain_depth==3:required.add('intermediate.cert.pem')
            else:required.add('intermediate.cert.pem')
            require(required<=set(src.source_hashes)<=allowed,'FAULT_REPOSITORY_CORRUPT','Invalid public source hashes',409)
    if recipe.fault_type=='mixed_generation':
        require(sources.replacement_set is not None and sources.replacement_set.set_id==recipe.parameters.replacement_set_id and sources.replacement_issuer is None,
                'FAULT_REPOSITORY_CORRUPT','Replacement set binding mismatch',409)
    elif recipe.fault_type=='wrong_intermediate':
        require(sources.replacement_issuer is not None and sources.replacement_issuer.object_id==recipe.parameters.replacement_issuer_object_id and sources.replacement_set is None,
                'FAULT_REPOSITORY_CORRUPT','Replacement issuer binding mismatch',409)
    else:
        require(sources.replacement_set is None and sources.replacement_issuer is None,'FAULT_REPOSITORY_CORRUPT','Unexpected replacement source',409)


def _inventory(manifest, hashes, recipe):
    """Verify the declared inventory independently of certificate semantics."""
    names=set(hashes)-{'manifest.json'}; absent=set(manifest.expected_absent);malformed=set(manifest.expected_malformed)
    def valid(ok): require(ok,'FAULT_ARTIFACT_CORRUPT','Fixture inventory does not match manifest',409)
    valid(names<=FILES-{'manifest.json'} and len(absent)==len(manifest.expected_absent) and len(malformed)==len(manifest.expected_malformed))
    valid(absent<=PUBLIC_FILES and not absent&names and malformed<=names & PUBLIC_FILES)
    valid(set(manifest.artifact_sha256)==names & PUBLIC_FILES and all(manifest.artifact_sha256[n]==hashes[n] for n in manifest.artifact_sha256))
    valid(set(manifest.presented_chain)==set(SIDES) and set(manifest.key_plan)==set(SIDES))
    fmt=manifest.artifact_format; target=manifest.target
    for side in SIDES:
        public={n for n in names if n.startswith(side+'.') and n in PUBLIC_FILES}
        for n in public|{n for n in absent if n.startswith(side+'.')}:
            valid(n.endswith('.'+fmt) or n.endswith('.overlay.json') or (fmt=='pem' and n.endswith('.certificate-chain.pem')))
        leaf=f'{side}.leaf.cert.{fmt}';trust=f'{side}.trust-anchor.{fmt}';chain=f'{side}.certificate-chain.pem'
        valid(leaf in names or leaf in absent);valid(trust in names)
        src=getattr(manifest.sources,side)
        intermediate=f'{side}.intermediate.cert.{fmt}'
        if src.chain_depth==3:valid(intermediate in names or intermediate in absent)
        else:valid(intermediate not in names and intermediate not in absent)
        seq=manifest.presented_chain[side];valid(len(seq)==len(set(seq)) and len(seq)<=3)
        eligible={f'{side}.{stem}.cert.{fmt}' for stem in ('leaf','intermediate','subca')}
        valid(set(seq)<=eligible and set(seq)<=names)
        if leaf in names:
            valid(bool(seq) and seq[0]==leaf)
            if fmt=='pem':valid(chain in names or chain in absent)
        else:
            valid(not seq and chain not in names)
        # Key bytes can only appear as an encrypted Leaf fault key in the
        # explicitly selected key plan. The engine handles actual key checks.
        kp=manifest.key_plan[side];private={n for n in names if n.startswith(side+'.') and n in PRIVATE_FILES}
        if kp.kind=='fault':valid(side==target and manifest.fault_type=='wrong_leaf_key' and private=={f'{side}.fault-key.{fmt}'})
        else:valid(not private)
        if kp.kind=='corrupt':valid(side==target and manifest.fault_type=='corrupt_leaf_key')
        if kp.kind=='replacement':
            valid(side==target and manifest.fault_type=='mixed_generation' and manifest.sources.replacement_set is not None and kp.source_set_id==manifest.sources.replacement_set.set_id and manifest.sources.replacement_set.key_exportable)
        if kp.kind in ('normal','external'):
            valid(kp.source_set_id==src.set_id and (kp.kind=='normal')==src.key_exportable)
        if side!=target:
            valid(not any(n.startswith(side+'.') for n in absent|malformed) and kp.kind in ('normal','external'))
            valid(seq==[leaf]+([intermediate] if src.chain_depth==3 else []))
        if side==target and manifest.fault_type=='wrong_leaf_key':valid(kp.kind=='fault')
        if side==target and manifest.fault_type=='corrupt_leaf_key':valid(kp.kind=='corrupt')
        if side==target and manifest.fault_type=='mixed_generation' and recipe.parameters.component=='key':valid(kp.kind=='replacement')
        if kp.kind=='replacement':valid(recipe.parameters.component=='key')
        if f'{side}.overlay.json' in names:valid(side==target and manifest.fault_type in ('leaf_revoked_overlay','issuer_revoked_overlay'))
        if side==target and manifest.fault_type in ('leaf_revoked_overlay','issuer_revoked_overlay'):valid(f'{side}.overlay.json' in names)
        subca=f'{side}.subca.cert.{fmt}'
        if side==target and manifest.fault_type=='pathlen_exceeded':valid(subca in names and seq==[leaf,subca,intermediate])
        else:valid(subca not in names)
        if side==target and manifest.fault_type in ('expired_root','invalid_signature','issuer_not_ca','unknown_critical_extension','mixed_generation'):
            valid(seq==[leaf]+([intermediate] if src.chain_depth==3 else []))
            if fmt=='pem':valid(chain in names)
    # A malformed/missing file is allowed only by the selected catalog intent.
    if manifest.fault_type=='missing_leaf':
        required_absent={f'{target}.leaf.cert.{fmt}'}|({f'{target}.certificate-chain.pem'} if fmt=='pem' else set())
        valid(required_absent==absent and not manifest.presented_chain[target])
    if manifest.fault_type=='missing_intermediate':
        valid(absent=={f'{target}.intermediate.cert.{fmt}'} and len(manifest.presented_chain[target])==1)
    if manifest.fault_type in ('corrupt_leaf_pem','corrupt_leaf_der'):
        bad_leaf=f'{target}.leaf.cert.{fmt}';bad_chain=f'{target}.certificate-chain.pem'
        if fmt=='pem':valid((malformed=={bad_leaf,bad_chain} and not absent) or (malformed=={bad_leaf} and absent=={bad_chain}))
        else:valid(malformed=={bad_leaf} and not absent)
    else:valid(not malformed)
    if manifest.fault_type not in ('missing_leaf','missing_intermediate','corrupt_leaf_pem','corrupt_leaf_der'):valid(not absent)
    if manifest.fault_type=='expired_root':
        verifier='dut' if target=='peer' else 'peer'
        valid(set(manifest.trust_overrides)=={verifier} and HASH_RE.fullmatch(manifest.trust_overrides[verifier]))
    else:valid(not manifest.trust_overrides)


class FaultStore:
    """The only production path is artifacts/fault-repository; never normal DB.

    Creating the store is explicit. The normal launcher never constructs it in
    WS-01. An existing incomplete directory is *not* initialized again.
    """
    def __init__(self, artifacts, limits=None):
        self.artifacts=_guard(artifacts)
        require(self.artifacts.is_dir(),'ARTIFACTS_DIRECTORY_UNAVAILABLE','Expected real artifacts directory')
        # Do not allow an alternate normal or fault repository as the parent.
        require(not any(p.name.casefold().rstrip(' .') in ('v2-repository','fault-repository','lifecycle-repository','lifecycle-repository.init.lock','communication-repository','communication-repository.init.lock','exports') for p in (self.artifacts,*self.artifacts.parents)),
                'UNSAFE_PATH','Fault repository cannot be nested in a reserved repository')
        self.base=_guard(self.artifacts/REPOSITORY_NAME);self.db=self.base/DB_NAME;self.objects=self.base/'objects'
        self.limits=limits or FaultLimits()
        require(isinstance(self.limits,FaultLimits),'INVALID_FAULT_CONFIG','Invalid fault limits')
        try:
            self.base.mkdir(mode=0o700)
            created=True
        except FileExistsError:
            created=False
        require(self.base.is_dir(),'UNSAFE_PATH','Fault repository must be a directory')
        if created:
            self.objects.mkdir(mode=0o700)
            # Reserve the DB file exclusively before SQLite opens it, including
            # private mode on POSIX. A crash leaves an incomplete DB, not a reset.
            write_file(self.db,b'')
            with self._connect(create=True) as c:
                c.executescript('''BEGIN IMMEDIATE;
                CREATE TABLE scenarios(id TEXT PRIMARY KEY,lab_id TEXT NOT NULL,revision_of TEXT REFERENCES scenarios(id),recipe_json TEXT NOT NULL,recipe_sha256 TEXT NOT NULL,record_json TEXT NOT NULL,record_sha256 TEXT NOT NULL,created_at TEXT NOT NULL);
                CREATE INDEX scenarios_lab ON scenarios(lab_id,id);
                CREATE TABLE runs(id TEXT PRIMARY KEY,scenario_id TEXT NOT NULL REFERENCES scenarios(id),lab_id TEXT NOT NULL,manifest_json TEXT NOT NULL,hashes_json TEXT NOT NULL,created_at TEXT NOT NULL);
                CREATE INDEX runs_lab ON runs(lab_id,id);
                CREATE INDEX runs_scenario ON runs(scenario_id,id);
                CREATE TABLE idempotency(actor TEXT NOT NULL,lab_id TEXT NOT NULL,operation TEXT NOT NULL,key TEXT NOT NULL,request_hash TEXT NOT NULL,response_json TEXT NOT NULL,PRIMARY KEY(actor,lab_id,operation,key));
                CREATE TABLE audit(id INTEGER PRIMARY KEY,actor TEXT NOT NULL,lab_id TEXT NOT NULL,action TEXT NOT NULL,target_id TEXT NOT NULL,at TEXT NOT NULL,UNIQUE(action,target_id));
                CREATE INDEX audit_lab ON audit(lab_id,id);
                PRAGMA user_version=1; COMMIT;''')
            sync_dir(self.base);sync_dir(self.artifacts)
        self.check_integrity()

    @contextmanager
    def _connect(self,create=False):
        for p in (self.base,self.db,self.objects):_guard(p)
        for suffix in ('-journal','-wal','-shm'):
            _regular(Path(str(self.db)+suffix),optional=True)
        require(self.base.is_dir() and self.db.is_file() and self.objects.is_dir(),'FAULT_NOT_READY','Fault repository is incomplete',503)
        _regular(self.db)
        c=None
        try:
            c=sqlite3.connect(self.db.as_uri()+'?mode=rw',uri=True,timeout=30,isolation_level=None)
            c.row_factory=sqlite3.Row
            c.execute('PRAGMA foreign_keys=ON');c.execute('PRAGMA synchronous=FULL');c.execute('PRAGMA busy_timeout=30000')
            if not create:
                require(c.execute('PRAGMA user_version').fetchone()[0]==SCHEMA and TABLES=={r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")},
                        'FAULT_NOT_READY','Fault repository schema mismatch',503)
            yield c
        except sqlite3.Error as exc:
            raise LabError('FAULT_NOT_READY','Fault repository database operation failed',503) from exc
        except OSError as exc:
            raise LabError('FAULT_NOT_READY','Fault repository file operation failed',503) from exc
        finally:
            if c is not None:c.close()

    @contextmanager
    def transaction(self,write=False):
        with self._connect() as c:
            c.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            tx=FaultTx(self,c,write)
            try:
                if write: self._check_layout(c)
                yield tx
                c.commit()
            except BaseException:
                # Clean only directories created by this transaction while the
                # write lock is held. If commit outcome is uncertain, retain
                # files and let readiness detect inconsistencies instead.
                if c.in_transaction:
                    try:
                        for p in reversed(tx.created):
                            if p.exists():
                                _guard(p);shutil.rmtree(p)
                        if tx.created:sync_dir(self.objects)
                    finally:c.rollback()
                raise

    def _check_layout(self,c):
        require({p.name for p in self.base.iterdir()}<=MEMBERS,'FAULT_NOT_READY','Unexpected fault repository member',503)
        expected={r[0] for r in c.execute('SELECT id FROM runs')}
        require({p.name for p in self.objects.iterdir()}==expected,'FAULT_NOT_READY','Orphan or missing run directory; preserve for inspection',503)

    def check_integrity(self):
        """Lock publication while comparing DB rows and the complete inventory."""
        with self.transaction(write=True) as tx:
            c=tx.c
            require([r[0] for r in c.execute('PRAGMA quick_check')]==['ok'] and not c.execute('PRAGMA foreign_key_check').fetchone(),
                    'FAULT_NOT_READY','Fault repository SQLite integrity check failed',503)
            for r in c.execute('SELECT id,lab_id FROM scenarios'):tx.scenario(r['lab_id'],r['id'])
            for r in c.execute('SELECT id,lab_id FROM runs'):tx.run(r['lab_id'],r['id'])
            for r in c.execute('SELECT * FROM idempotency'):tx._validate_replay(dict(r))
            for table,action in (('scenarios','create-scenario'),('runs','publish-run')):
                missing=c.execute(f'SELECT id FROM {table} WHERE NOT EXISTS (SELECT 1 FROM audit WHERE target_id={table}.id AND action=? AND lab_id={table}.lab_id)',(action,)).fetchone()
                require(missing is None,'FAULT_REPOSITORY_CORRUPT','Missing audit record',409)
            for r in c.execute('SELECT * FROM audit'):
                safe_id(r['actor']);safe_id(r['lab_id'])
                require(r['action'] in ('create-scenario','publish-run') or EXPORT_ACTION_RE.fullmatch(r['action']),'FAULT_REPOSITORY_CORRUPT','Invalid audit action',409)
                if r['action']=='create-scenario':tx.scenario(r['lab_id'],r['target_id'])
                else:tx.run(r['lab_id'],r['target_id'])
                try:timestamp(r['at'])
                except ValueError as exc:raise LabError('FAULT_REPOSITORY_CORRUPT','Invalid audit time',409) from exc
        return {'status':'OK','test_only':True,'schema':SCHEMA,'generator_available':True}


class FaultTx:
    def __init__(self,store,c,write):
        self.store=store;self.c=c;self.write=write;self.created=[]

    def _writing(self):require(self.write,'INTERNAL_ERROR','Write transaction required',500)
    def scenario(self,lab,id):
        safe_id(lab);_id(id,SCENARIO_RE)
        r=self.c.execute('SELECT * FROM scenarios WHERE id=? AND lab_id=?',(id,lab)).fetchone()
        require(r is not None,'NOT_FOUND','Fault scenario not found',404)
        require(digest(r['record_json'].encode())==r['record_sha256'],'FAULT_REPOSITORY_CORRUPT','Scenario record hash mismatch',409)
        sc=_decode(r['record_json'],Scenario);rec=json_data(sc);recipe=json_data(sc.recipe)
        require(sc.scenario_id==id and sc.lab_id==lab and sc.recipe.revision_of==r['revision_of'] and iso(sc.created_at)==r['created_at'] and
                canonical(recipe).decode()==r['recipe_json'] and digest(canonical(recipe))==sc.recipe_sha256==r['recipe_sha256'] and rec['expected']==expected_for(sc.recipe.fault_type),
                'FAULT_REPOSITORY_CORRUPT','Scenario recipe or metadata mismatch',409)
        _validate_sources(sc.recipe,sc.sources)
        if r['revision_of'] is not None:
            parent=self.c.execute('SELECT lab_id FROM scenarios WHERE id=?',(r['revision_of'],)).fetchone()
            require(parent is not None and parent['lab_id']==lab and r['revision_of']!=id,'FAULT_REPOSITORY_CORRUPT','Scenario revision lab mismatch',409)
        return sc

    def create_scenario(self,lab,recipe,sources):
        self._writing();safe_id(lab)
        if recipe.revision_of:self.scenario(lab,recipe.revision_of)
        _validate_sources(recipe,sources)
        require(self.c.execute('SELECT count(*) FROM scenarios WHERE lab_id=?',(lab,)).fetchone()[0]<self.store.limits.scenarios_per_lab,
                'FAULT_QUOTA_EXCEEDED','Scenario quota exceeded',409)
        raw=canonical(json_data(recipe));require(len(raw)<=self.store.limits.request_bytes,'FAULT_REQUEST_TOO_LARGE','Scenario request too large',413)
        sc=Scenario(scenario_id=uid('scn'),lab_id=lab,recipe=recipe,recipe_sha256=digest(raw),sources=sources,expected=expected_for(recipe.fault_type),created_at=now())
        record=canonical(json_data(sc))
        self.c.execute('INSERT INTO scenarios VALUES(?,?,?,?,?,?,?,?)',(sc.scenario_id,lab,recipe.revision_of,raw.decode(),sc.recipe_sha256,record.decode(),digest(record),iso(sc.created_at)))
        return self.scenario(lab,sc.scenario_id)

    def _manifest(self,lab,id):
        safe_id(lab);_id(id,RUN_RE)
        r=self.c.execute('SELECT * FROM runs WHERE id=? AND lab_id=?',(id,lab)).fetchone()
        require(r is not None,'NOT_FOUND','Fault run not found',404)
        m=_decode(r['manifest_json'],RunManifest);h=_object_json(r['hashes_json'])
        require(m.fault_run_id==id and m.lab_id==lab and m.scenario_id==r['scenario_id'] and iso(m.created_at)==r['created_at'],
                'FAULT_REPOSITORY_CORRUPT','Run metadata mismatch',409)
        sc=self.scenario(lab,m.scenario_id)
        require(m.recipe_sha256==sc.recipe_sha256 and json_data(m.sources)==json_data(sc.sources) and m.target==sc.recipe.target and m.fault_type==sc.recipe.fault_type and
                m.artifact_format==sc.recipe.artifact_format and json_data(m.expected)==json_data(sc.expected) and
                (sc.recipe.reference_time.mode!='fixed' or sc.recipe.reference_time.at==m.reference_at),
                'FAULT_REPOSITORY_CORRUPT','Run scenario binding mismatch',409)
        require('manifest.json' in h and set(h)<=FILES and all(isinstance(x,str) and HASH_RE.fullmatch(x) for x in h.values()),
                'FAULT_REPOSITORY_CORRUPT','Invalid run hash inventory',409)
        _inventory(m,h,sc.recipe)
        return m,h

    def run(self,lab,id):
        m,h=self._manifest(lab,id);directory=_guard(self.store.objects/id)
        require(directory.is_dir() and {p.name for p in directory.iterdir()}==set(h),'FAULT_ARTIFACT_CORRUPT','Missing or unexpected run artifact',409)
        result={};total=0
        for n,expected in h.items():
            p=directory/n;s=_regular(p);total+=s.st_size
            require(total<=self.store.limits.run_bytes,'FAULT_ARTIFACT_CORRUPT','Stored run exceeds configured byte limit',409)
            with p.open('rb') as stream: b=stream.read(s.st_size+1)
            require(len(b)==s.st_size and digest(b)==expected,'FAULT_ARTIFACT_CORRUPT','Run artifact hash mismatch',409)
            result[n]=b
        require(result['manifest.json']==canonical(json_data(m))+b'\n','FAULT_ARTIFACT_CORRUPT','Run manifest mismatch',409)
        return m,result

    def publish(self,lab,scenario_id,draft,files):
        """Commit a trusted, already inspected candidate. No public callers.

        The caller must not hold a normal DB transaction. Publication and
        idempotency/audit are performed under the same fault write lock.
        """
        self._writing();sc=self.scenario(lab,scenario_id)
        require(isinstance(draft,RunDraft),'INVALID_ARTIFACT','Expected internal run draft')
        draft=RunDraft.model_validate(json_data(draft))
        require(isinstance(files,dict) and set(files)<=FILES-{'manifest.json'} and all(type(b) is bytes for b in files.values()),
                'INVALID_ARTIFACT','Unexpected run artifact name or type')
        require(self.c.execute('SELECT count(*) FROM runs WHERE lab_id=?',(lab,)).fetchone()[0]<self.store.limits.runs_per_lab,
                'FAULT_QUOTA_EXCEEDED','Run quota exceeded',409)
        require(sum(len(b) for b in files.values())<=self.store.limits.run_bytes,'FAULT_QUOTA_EXCEEDED','Run byte quota exceeded',409)
        # Defense in depth: recognizable private-key encodings cannot be
        # placed in public/evidence slots. No password or decrypted key is
        # persisted by this store. The Inspector owns semantic key checks.
        for n,b in files.items():
            if n in PRIVATE_FILES:
                if n.endswith('.pem'):
                    require(b.startswith(b'-----BEGIN ENCRYPTED PRIVATE KEY-----') and b.rstrip().endswith(b'-----END ENCRYPTED PRIVATE KEY-----'),'INVALID_ARTIFACT','Encrypted Leaf key required')
                loader=ser.load_pem_private_key if n.endswith('.pem') else ser.load_der_private_key
                encrypted=False
                try:loader(b,password=None)
                except TypeError:encrypted=True  # recognized encrypted key, no password supplied
                except (ValueError,UnsupportedAlgorithm):pass
                require(encrypted,'INVALID_ARTIFACT','Encrypted PKCS#8 Leaf key required')
            else:
                require(not re.search(rb'-----BEGIN [A-Z ]*PRIVATE KEY-----',b),'INVALID_ARTIFACT','Private key in public/evidence artifact')
                if n.endswith('.der'):
                    is_key=False
                    try:ser.load_der_private_key(b,password=None);is_key=True
                    except (TypeError,UnsupportedAlgorithm):is_key=True
                    except ValueError:pass
                    require(not is_key,'INVALID_ARTIFACT','Private key in public/evidence artifact')
        require(sc.recipe.reference_time.mode!='fixed' or draft.reference_at==sc.recipe.reference_time.at,'INVALID_ARTIFACT','Fixed reference time mismatch')
        require(draft.snapshot_at<=now(),'INVALID_ARTIFACT','Snapshot timestamp is in the future')
        m=RunManifest(**json_data(draft),fault_run_id=uid('frun'),scenario_id=scenario_id,lab_id=lab,target=sc.recipe.target,
                      fault_type=sc.recipe.fault_type,recipe_sha256=sc.recipe_sha256,artifact_format=sc.recipe.artifact_format,
                      sources=sc.sources,expected=sc.expected,created_at=now(),artifact_sha256={n:digest(b) for n,b in files.items() if n in PUBLIC_FILES})
        files={**files,'manifest.json':canonical(json_data(m))+b'\n'}
        require(sum(map(len,files.values()))<=self.store.limits.run_bytes,'FAULT_QUOTA_EXCEEDED','Run byte quota exceeded',409)
        h={n:digest(b) for n,b in files.items()};_inventory(m,h,sc.recipe)
        dest=_guard(self.store.objects/m.fault_run_id);stage=_guard(self.store.objects/('.stage-'+uuid.uuid4().hex))
        require(not dest.exists(),'ALREADY_EXISTS','Fault run already exists',409)
        stage.mkdir(mode=0o700);self.created.append(stage)
        for n,b in files.items():write_file(stage/n,b)
        sync_dir(stage);os.rename(stage,dest);self.created.append(dest);sync_dir(self.store.objects)
        self.c.execute('INSERT INTO runs VALUES(?,?,?,?,?,?)',(m.fault_run_id,scenario_id,lab,canonical(json_data(m)).decode(),canonical(h).decode(),iso(m.created_at)))
        return self.run(lab,m.fault_run_id)[0]

    def _validate_replay(self,row):
        actor=row['actor'];lab=row['lab_id'];op=row['operation'];key=row['key']
        safe_id(actor);safe_id(lab);_idem_key(key)
        require(isinstance(row['request_hash'],str) and HASH_RE.fullmatch(row['request_hash']),'FAULT_REPOSITORY_CORRUPT','Invalid replay hash',409)
        saved=_object_json(row['response_json'])
        try:
            if op=='create-scenario':
                sc=self.scenario(lab,saved.get('scenario_id'));actual=json_data(sc);body=json_data(sc.recipe)
            elif op.startswith('run:'):
                m,_=self.run(lab,saved.get('fault_run_id'));actual=json_data(m);body={}
                require(op=='run:'+m.scenario_id,'FAULT_REPOSITORY_CORRUPT','Replay scenario mismatch',409)
            else:raise LabError('FAULT_REPOSITORY_CORRUPT','Unknown replay operation',409)
        except LabError as exc:
            if exc.code in ('NOT_FOUND','INVALID_ID'):raise LabError('FAULT_REPOSITORY_CORRUPT','Replay target missing or invalid',409) from exc
            raise
        require(saved==actual and row['request_hash']==digest(canonical(body)),'FAULT_REPOSITORY_CORRUPT','Replay response or request mismatch',409)
        return actual

    def replay(self,actor,lab,op,key,body):
        safe_id(actor);safe_id(lab);_idem_key(key)
        if key is None:return None
        r=self.c.execute('SELECT * FROM idempotency WHERE actor=? AND lab_id=? AND operation=? AND key=?',(actor,lab,op,key)).fetchone()
        if r is None:return None
        require(r['request_hash']==digest(canonical(body)),'IDEMPOTENCY_CONFLICT','Same key used with different request',409)
        return self._validate_replay(dict(r))

    def finish(self,actor,lab,op,key,body,record):
        self._writing();safe_id(actor);safe_id(lab);_idem_key(key)
        data=json_data(record)
        if isinstance(record,Scenario):target=record.scenario_id;action='create-scenario';require(op==action,'INTERNAL_ERROR','Operation mismatch',500)
        else:target=record.fault_run_id;action='publish-run';require(op=='run:'+record.scenario_id,'INTERNAL_ERROR','Operation mismatch',500)
        if key is not None:self.c.execute('INSERT INTO idempotency VALUES(?,?,?,?,?,?)',(actor,lab,op,key,digest(canonical(body)),canonical(data).decode()))
        self.c.execute('INSERT INTO audit(actor,lab_id,action,target_id,at) VALUES(?,?,?,?,?)',(actor,lab,action,target,iso(now())))
        return data

    def page(self,lab,kind,*,scenario_id=None,after=None,limit=50):
        safe_id(lab);require(type(limit) is int and 1<=limit<=100,'INVALID_REQUEST','Limit must be 1..100')
        pattern=SCENARIO_RE if kind=='scenarios' else RUN_RE
        if after is not None:_id(after,pattern)
        if kind=='scenarios':
            rows=self.c.execute('SELECT id FROM scenarios WHERE lab_id=? AND id>? ORDER BY id LIMIT ?',(lab,after or '',limit+1)).fetchall()
            load=lambda id:json_data(self.scenario(lab,id))
        else:
            require(kind=='runs','INTERNAL_ERROR','Invalid page type',500);self.scenario(lab,scenario_id)
            rows=self.c.execute('SELECT id FROM runs WHERE lab_id=? AND scenario_id=? AND id>? ORDER BY id LIMIT ?',(lab,scenario_id,after or '',limit+1)).fetchall()
            load=lambda id:json_data(self.run(lab,id)[0])
        return {'items':[load(r['id']) for r in rows[:limit]],'next_after':rows[limit-1]['id'] if len(rows)>limit else None}
