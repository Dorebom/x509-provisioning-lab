"""Fault service with authenticated WS-04 adapters.
No user input can publish arbitrary bytes.
"""
from threading import BoundedSemaphore
import uuid
from pydantic import ValidationError
from cryptography.hazmat.primitives import serialization as ser
from cryptography import x509
from ..v2 import pki
from ..v2.service import Secrets
from ..v2.errors import LabError, require
from ..v2.store import canonical
from .catalog import catalog, CORE_FAULTS, IMPLEMENTED_FAULTS
from .models import ScenarioCreate, RunCreate, RunDraft, Sources, FaultExport, json_data, strict_json
from .scope import FaultScope
from .source import resolve_sources, set_ref
from .snapshot import capture
from .generator import generate, GENERATOR_VERSION, PREVIOUS_GENERATOR_VERSION, CORRUPT_KEY, encoding
from .inspector import inspect, unlock_fault_key
from .store import FaultStore, SCENARIO_RE, RUN_RE, _id, _idem_key


_GENERATION_SLOTS=BoundedSemaphore(2)


class FaultService:
    def __init__(self, normal_store, store, *, enabled=False, secrets=None):
        require(type(enabled) is bool,'INVALID_FAULT_CONFIG','Fault mode must be Boolean')
        require(isinstance(store,FaultStore),'INVALID_FAULT_CONFIG','Independent FaultStore required')
        self.normal_store=normal_store;self.store=store;self.enabled=enabled
        require(secrets is None or isinstance(secrets,Secrets),'INVALID_FAULT_CONFIG','Trusted local Secrets required')
        self.secrets=secrets or Secrets()

    @classmethod
    def open(cls,normal_store,artifacts,*,enabled=False,limits=None,secrets=None):
        """Opt-in construction; disabled mode must not create fault files."""
        require(enabled is True,'FAULT_MODE_DISABLED','Fault mode is disabled',403)
        return cls(normal_store,FaultStore(artifacts,limits),enabled=True,secrets=secrets)

    def _authorize(self,scope,lab=None,*,lookup=False):
        require(isinstance(scope,FaultScope),'UNAUTHORIZED','Trusted caller required',401)
        scope.require_fault(self.enabled)
        if lab is not None:scope.require_lab(lab,object_lookup=lookup)

    def _validate(self,model,value):
        try:
            return model.model_validate(json_data(value) if isinstance(value,model) else value)
        except (ValidationError,ValueError,TypeError) as exc:
            raise LabError('INVALID_REQUEST','Fault request does not match the schema',422) from exc

    def parse_scenario_json(self,raw):
        require(type(raw) is bytes,'INVALID_REQUEST','Expected JSON bytes',422)
        require(len(raw)<=self.store.limits.request_bytes,'FAULT_REQUEST_TOO_LARGE','Fault request exceeds byte limit',413)
        try:return ScenarioCreate.model_validate(strict_json(raw))
        except (ValidationError,ValueError,TypeError,RecursionError) as exc:raise LabError('INVALID_REQUEST','Fault request does not match the schema',422) from exc

    def get_catalog(self,scope):
        self._authorize(scope);return catalog()

    def readiness(self,scope):
        self._authorize(scope);scope.require_admin()
        try:return self.store.check_integrity()
        except (LabError,OSError,ValueError) as exc:raise LabError('FAULT_NOT_READY','Fault repository integrity check failed; preserve it for inspection',503) from exc

    def create_scenario(self,scope,lab,request,*,idem=None):
        self._authorize(scope,lab);_idem_key(idem)
        req=self._validate(ScenarioCreate,request);body=json_data(req)
        require(len(canonical(body))<=self.store.limits.request_bytes,'FAULT_REQUEST_TOO_LARGE','Fault request exceeds byte limit',413)
        op='create-scenario'
        # Read replay before resolving sources: historic response must survive
        # ordinary source updates/expiry, without a normal-store read.
        with self.store.transaction() as tx:
            existing=tx.replay(scope.actor,lab,op,idem,body)
            if existing is not None:return existing
            if req.revision_of:tx.scenario(lab,req.revision_of)
        sources=resolve_sources(self.normal_store,lab,req)
        # Normal read transaction has closed before obtaining the write lock.
        with self.store.transaction(write=True) as tx:
            existing=tx.replay(scope.actor,lab,op,idem,body)
            if existing is not None:return existing
            return tx.finish(scope.actor,lab,op,idem,body,tx.create_scenario(lab,req,sources))

    def get_scenario(self,scope,lab,id):
        self._authorize(scope,lab,lookup=True)
        with self.store.transaction() as tx:return json_data(tx.scenario(lab,id))

    def scenarios(self,scope,lab,*,after=None,limit=50):
        self._authorize(scope,lab)
        with self.store.transaction() as tx:return tx.page(lab,'scenarios',after=after,limit=limit)

    def runs(self,scope,lab,scenario_id,*,after=None,limit=50):
        self._authorize(scope,lab,lookup=True)
        with self.store.transaction() as tx:return tx.page(lab,'runs',scenario_id=scenario_id,after=after,limit=limit)

    def get_run(self,scope,lab,id):
        self._authorize(scope,lab,lookup=True)
        with self.store.transaction() as tx:return json_data(tx.run(lab,id)[0])

    def public_artifacts(self,scope,lab,id,side):
        """Internal byte retrieval for WS-04 bundle assembly, no key export."""
        from .store import PUBLIC_FILES
        self._authorize(scope,lab,lookup=True);require(side in ('dut','peer'),'INVALID_REQUEST','Invalid fixture side',422)
        with self.store.transaction() as tx:
            m,files=tx.run(lab,id)
            return {n.removeprefix(side+'.'):b for n,b in files.items() if n.startswith(side+'.') and n in PUBLIC_FILES}

    def authorize_private_export(self,scope,lab,id,side):
        """Check permission and availability, not an export implementation.

        Any subsequent export must recheck key/Leaf correspondence when unlocking
        the key. Fault DB reads are finished before looking at the normal store.
        """
        self._authorize(scope,lab,lookup=True);scope.require_private()
        require(side in ('dut','peer'),'INVALID_REQUEST','Invalid fixture side',422)
        with self.store.transaction() as tx:
            m,_=tx.run(lab,id);kp=m.key_plan[side]
            require(kp.kind!='external','KEY_NOT_AVAILABLE','External key was never stored',409)
            pinned=m.sources.replacement_set if kp.kind=='replacement' else getattr(m.sources,side)
        if kp.kind in ('normal','replacement'):
            try:
                with self.normal_store.transaction() as tx:
                    ref,_,_=set_ref(tx,lab,kp.source_set_id)
                    require(ref.key_exportable and pinned is not None and json_data(ref)==json_data(pinned),'KEY_NOT_AVAILABLE','Pinned source key is not available',409)
            except (LabError,OSError,ValueError) as exc:
                raise LabError('KEY_NOT_AVAILABLE','Pinned source key is not available',409) from exc
        return json_data(kp)

    def replay_run(self,scope,lab,scenario_id,request=None,*,idem=None):
        """Check replay before doing expensive generation; returns None if new."""
        self._authorize(scope,lab,lookup=True);_idem_key(idem)
        req=self._validate(RunCreate,{} if request is None else request)
        with self.store.transaction() as tx:
            tx.scenario(lab,scenario_id)
            return tx.replay(scope.actor,lab,'run:'+scenario_id,idem,json_data(req))

    def publish_inspected(self,scope,lab,scenario_id,draft,files,*,sources,idem=None):
        """Trusted internal handoff only (no HTTP/CLI route in WS-01).

        WS-02/03 must verify source at t0 and pass an Inspector receipt. Check
        the *snapshot's* fixed bindings here and recheck replay under lock;
        don't revisit the normal store for an existing run.
        """
        self._authorize(scope,lab,lookup=True);_idem_key(idem)
        op='run:'+_id(scenario_id,SCENARIO_RE)
        with self.store.transaction(write=True) as tx:
            sc=tx.scenario(lab,scenario_id)
            replay=tx.replay(scope.actor,lab,op,idem,{})
            if replay is not None:return replay
            require(isinstance(sources,Sources) and json_data(sources)==json_data(sc.sources),'BASELINE_NOT_VALID','Snapshot differs from fixed scenario sources',409)
            require(isinstance(draft,RunDraft),'INVALID_ARTIFACT','Inspected draft required')
            return tx.finish(scope.actor,lab,op,idem,{},tx.publish(lab,scenario_id,draft,files))

    def run_scenario(self,scope,lab,scenario_id,request=None,*,idem=None):
        """Generate, independently inspect, and atomically publish one fixture.

        No caller-controlled raw bytes or signing parameters. Replay is checked
        before reading source data or taking a bounded generation slot.
        """
        replay=self.replay_run(scope,lab,scenario_id,request,idem=idem)
        if replay is not None:return replay
        with self.store.transaction() as tx:sc=tx.scenario(lab,scenario_id)
        require(sc.recipe.fault_type in IMPLEMENTED_FAULTS,'FAULT_NOT_IMPLEMENTED','Fault type not implemented',409)
        if not _GENERATION_SLOTS.acquire(blocking=False):
            replay=self.replay_run(scope,lab,scenario_id,request,idem=idem)
            if replay is not None:return replay
            raise LabError('FAULT_BUSY','Generation capacity reached; retry with the same idempotency key',429)
        try:
            replay=self.replay_run(scope,lab,scenario_id,request,idem=idem)
            if replay is not None:return replay
            snap=capture(self.normal_store,self.secrets,sc)
            candidate=generate(sc,snap,self.secrets)
            receipt=inspect(sc,snap,candidate.files,candidate,self.secrets)
            draft=RunDraft(generator_version=GENERATOR_VERSION,reference_at=snap.reference_at,snapshot_at=snap.snapshot_at,
                intended_changes=candidate.intended_changes,expected_absent=candidate.expected_absent,
                expected_malformed=candidate.expected_malformed,presented_chain=candidate.presented_chain,
                trust_overrides=candidate.trust_overrides,key_plan=candidate.key_plan,inspection=receipt)
            return self.publish_inspected(scope,lab,scenario_id,draft,candidate.files,sources=snap.sources,idem=idem)
        finally:_GENERATION_SLOTS.release()

    def inspect_run(self,scope,lab,id):
        """Re-inspect stored bytes, without regenerating or changing a run."""
        self._authorize(scope,lab,lookup=True)
        with self.store.transaction() as tx:
            m,files=tx.run(lab,id);sc=tx.scenario(lab,m.scenario_id)
        require(m.generator_version==GENERATOR_VERSION or (m.generator_version==PREVIOUS_GENERATOR_VERSION and m.fault_type in CORE_FAULTS),'FAULT_INSPECTION_UNAVAILABLE','Unsupported generator version',409)
        snap=capture(self.normal_store,self.secrets,sc,reference_at=m.reference_at,historical=True)
        receipt=inspect(sc,snap,{n:b for n,b in files.items() if n!='manifest.json'},m,self.secrets)
        return json_data(receipt)

    def _private_key_bytes(self,scope,lab,id,side):
        """Internal encrypted key material assembly for a future audited export.

        No public API or filesystem export in WS-02. Call only after explicit
        request and independent private-export authorization in the adapter.
        """
        self.authorize_private_export(scope,lab,id,side)
        with self.store.transaction() as tx:
            m,files=tx.run(lab,id)
        require(m.generator_version==GENERATOR_VERSION or (m.generator_version==PREVIOUS_GENERATOR_VERSION and m.fault_type in CORE_FAULTS),'FAULT_INSPECTION_UNAVAILABLE','Unsupported generator version',409)
        kp=m.key_plan[side];fmt=m.artifact_format
        if kp.kind=='corrupt':
            # Fixed nonsecret bytes, never derived from any real key.
            return CORRUPT_KEY
        require(kp.kind in ('normal','fault','replacement'),'KEY_NOT_AVAILABLE','Unsupported key plan',409)
        pinned=getattr(m.sources,side)
        try:
            with self.normal_store.transaction() as tx:
                ref,cert,_=set_ref(tx,lab,pinned.set_id)
                require(json_data(ref)==json_data(pinned),'KEY_NOT_AVAILABLE','Pinned source changed',409)
                if kp.kind=='normal':
                    data=tx.files(tx.record(ref.set_id))['leaf.key.pem']
                    key=pki.decode_key(data,self.secrets.leaf,'leaf');pki.match_key(key,cert)
                elif kp.kind=='replacement':
                    require(m.fault_type=='mixed_generation' and side==m.target and m.sources.replacement_set is not None,'KEY_NOT_AVAILABLE','Replacement key plan not applicable',409)
                    replacement=m.sources.replacement_set
                    rr,rc,_=set_ref(tx,lab,kp.source_set_id)
                    require(json_data(rr)==json_data(replacement) and rr.subject_id==ref.subject_id and rr.generation!=ref.generation,'KEY_NOT_AVAILABLE','Pinned replacement generation changed',409)
                    key=pki.decode_key(tx.files(tx.record(rr.set_id))['leaf.key.pem'],self.secrets.leaf,'leaf')
                    pki.match_key(key,rc)
                else:key=unlock_fault_key(files[f'{side}.fault-key.{fmt}'],fmt,self.secrets)
        except LabError as exc:
            if exc.code in ('KEY_UNLOCK_FAILED','LEAF_KEY_LOCKED','WEAK_PASSPHRASE','KEY_CERT_MISMATCH'):raise
            raise LabError('KEY_NOT_AVAILABLE','Pinned source key cannot be used',409) from exc
        except (KeyError,OSError,ValueError) as exc:
            raise LabError('KEY_NOT_AVAILABLE','Pinned source key cannot be used',409) from exc
        require((pki.public_der(key.public_key())==pki.public_der(cert.public_key()))==(kp.kind=='normal'),'KEY_CERT_MISMATCH','Key plan does not match pinned Leaf',409)
        # A generated or copied valid Leaf must retain the source SPKI even for
        # a key mismatch scenario. Corrupt/missing Leaf is checked against source.
        n=f'{side}.leaf.cert.{fmt}'
        if n in files and n not in m.expected_malformed:
            c=(x509.load_pem_x509_certificate if fmt=='pem' else x509.load_der_x509_certificate)(files[n])
            require(pki.public_der(c.public_key())==pki.public_der(cert.public_key()),'KEY_CERT_MISMATCH','Fixture Leaf SPKI differs from pinned source',409)
        if kp.kind=='fault':return files[f'{side}.fault-key.{fmt}']
        return key.private_bytes(encoding(fmt),ser.PrivateFormat.PKCS8,ser.BestAvailableEncryption(pki.secret(self.secrets.leaf,'leaf')))

    def audit(self,scope,lab,*,after=0,limit=50):
        self._authorize(scope,lab);scope.require_admin()
        require(type(after) is int and 0<=after<=9223372036854775807 and type(limit) is int and 1<=limit<=100,'INVALID_REQUEST','Invalid audit page',422)
        with self.store.transaction() as tx:
            rows=tx.c.execute('SELECT * FROM audit WHERE lab_id=? AND id>? ORDER BY id LIMIT ?',(lab,after,limit+1)).fetchall()
            return {'items':[dict(r) for r in rows[:limit]],'next_after':rows[limit-1]['id'] if len(rows)>limit else None}

    def object_lab(self,scope,id,*,scenario):
        self._authorize(scope)
        pattern=SCENARIO_RE if scenario else RUN_RE
        # Unknown or cross-family IDs must not leak object existence.
        require(isinstance(id,str) and pattern.fullmatch(id),'NOT_FOUND','Fault object not found',404)
        table='scenarios' if scenario else 'runs'
        with self.store.transaction() as tx:
            row=tx.c.execute(f'SELECT lab_id FROM {table} WHERE id=?',(id,)).fetchone()
            require(row is not None,'NOT_FOUND','Fault object not found',404)
            scope.require_lab(row['lab_id'],object_lookup=True)
            return row['lab_id']

    def export(self,scope,lab,id,request):
        """Build exactly one side's ZIP and record private export before release."""
        from .bundle import build_bundle
        self._authorize(scope,lab,lookup=True)
        req=self._validate(FaultExport,request)
        if req.include_private_key:scope.require_private()
        with self.store.transaction() as tx:
            m,files=tx.run(lab,id)
        key=self._private_key_bytes(scope,lab,id,req.side) if req.include_private_key else None
        data=build_bundle(m,files,req,key,self.secrets)
        if req.include_private_key:
            # No normal-store transaction is held. A failed audit must not
            # release key bytes. Record preparation, not network delivery.
            with self.store.transaction(write=True) as tx:
                current,current_files=tx.run(lab,id)
                require(json_data(current)==json_data(m) and current_files==files,'FAULT_ARTIFACT_CORRUPT','Run changed during export',409)
                action=f'export-private-{req.side}-{req.key_encryption}-{uuid.uuid4().hex}'
                tx.c.execute('INSERT INTO audit(actor,lab_id,action,target_id,at) VALUES(?,?,?,?,?)',(scope.actor,lab,action,id,pki.iso(pki.now())))
        return data
