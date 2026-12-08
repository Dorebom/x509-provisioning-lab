"""WS-02: actual disposable certificates, isolated clocks and checked migrations."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import timedelta
from pathlib import Path
import hashlib
import json
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from pydantic import ValidationError
from x509_provisioning_lab.lifecycle.clock import ClockCreate,ClockAdvance,parse_utc
from x509_provisioning_lab.lifecycle.models import (Target,Policy,Registration,CertificateRef,
    SimulatedObservation,CandidateSelection,ReconcileSelection,Intent)
from x509_provisioning_lab.lifecycle.gateway import LifecycleGateway
from x509_provisioning_lab.lifecycle.scope import LifecycleScope
from x509_provisioning_lab.lifecycle.store import LifecycleStore,LEGACY_DDL
from x509_provisioning_lab.lifecycle.validity import snapshot
from x509_provisioning_lab.v2 import pki
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.models import (LabCreate,RootCreate,IssuerCreate,IssuerRenew,Issue,Renew,Revoke,IssuerRevoke)
from x509_provisioning_lab.v2.service import Service,Secrets
from x509_provisioning_lab.v2.store import Store

PW=Secrets(b'test-root-password',b'test-issuer-password',b'test-leaf-password')

class GenerationTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.artifacts=Path(t.name)/'artifacts';self.artifacts.mkdir()
        self.normal=Service(Store(self.artifacts/'v2-repository'),PW)
        self.normal.create_lab(LabCreate(lab_id='lab'));self.normal.create_root('lab',RootCreate(validity_seconds=86400))
        self.ca=self.normal.create_issuer('lab',IssuerCreate(issuer_id='ca-a',validity_seconds=7200))
        self.leaf=self.normal.issue('lab',Issue(subject_id='dut',issuer_id='ca-a',validity_seconds=1800,kind='dut'))
        self.target=Target(lab='lab',kind='leaf',logical='dut');self.issuer=Target(lab='lab',kind='issuer',logical='ca-a')
        self.admin=LifecycleScope('admin',admin=True);self.user=LifecycleScope('operator',labs=frozenset({'lab'}),lifecycle_access=True)
        self.g=LifecycleGateway(self.normal,enabled=True);self.lid=self.leaf['certificate_set_id'];self.cid=self.ca['id']
    def error(self,code,fn,*a,**kw):
        with self.assertRaises(LabError) as cm:fn(*a,**kw)
        self.assertEqual(cm.exception.code,code)
    def observer(self,target,obj):
        x=snapshot(self.normal,target,[obj])['objects'][obj]['components'][0]
        return lambda t:SimulatedObservation(target=target,certificate=CertificateRef(object_id=obj,fingerprint_sha256=x['fingerprint_sha256'],spki_sha256=x['spki_sha256']))
    def register(self):return self.g.register(self.user,self.target,Registration(object_id=self.lid,expected_revision=0),'register',observer=self.observer(self.target,self.lid))
    def register_ca(self):return self.g.register(self.admin,self.issuer,Registration(object_id=self.cid,expected_revision=0),'register-ca')
    def clock(self,at,run='run',trusted=True,lab='lab'):
        return self.g.create_clock(self.admin,lab,ClockCreate(run_id=run,evaluation_at=at,dedicated_lab=True,trusted=trusted),'clock-'+run)
    def status(self,clock=None):return self.g.status(self.user,self.target,clock)
    def cand(self,s,obj,clock=None):return CandidateSelection(object_id=obj,expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256'],clock_id=clock)
    def test_register_requires_observation(self):
        self.error('LC_OBSERVATION_REQUIRED',self.g.register,self.user,self.target,Registration(object_id=self.lid,expected_revision=0),'r')
        self.error('NOT_FOUND',self.g.get_target,self.user,self.target)
    def test_register_wrong_observation(self):
        obs=SimulatedObservation(target=self.target,certificate=CertificateRef(object_id=self.lid,fingerprint_sha256='a'*64,spki_sha256='b'*64))
        self.error('LC_OBSERVATION_MISMATCH',self.g.register,self.user,self.target,Registration(object_id=self.lid,expected_revision=0),'r',observer=lambda t:obs)
        self.error('NOT_FOUND',self.g.get_target,self.user,self.target)
    def test_register_explicit_old_generation(self):
        newer=self.normal.renew(self.lid,Renew(key_mode='reuse'));r=self.register();s=self.status()
        self.assertEqual(r['confirmed_id'],self.lid);self.assertEqual(s['latest_issued_id'],newer['certificate_set_id']);self.assertIsNone(s['candidate_id']);self.assertEqual(s['observation_mode'],'SIMULATED');self.assertEqual(s['proof_of_possession'],'NOT_PERFORMED')
    def test_register_replay_no_new_observation(self):
        a=self.register();b=self.g.register(self.user,self.target,Registration(object_id=self.lid,expected_revision=0),'register',observer=lambda t:self.fail('observer replayed'))
        self.assertEqual(a,b);self.error('LC_CONFLICT',self.g.register,self.user,self.target,Registration(object_id=self.lid,expected_revision=1),'register')
    def test_registered_cannot_replace_leaf(self):
        self.register();n=self.normal.renew(self.lid,Renew());self.error('LC_CONFLICT',self.g.register,self.user,self.target,Registration(object_id=n['certificate_set_id'],expected_revision=1),'new');self.assertEqual(self.status()['confirmed_id'],self.lid)
    def test_generation_drift_and_reconcile(self):
        self.register();old=self.status();n=self.normal.renew(self.lid,Renew());s=self.status();self.assertTrue(s['reconciliation_required']);self.assertEqual(s['effective_health'],'BLOCKED');self.assertEqual(s['confirmed_id'],self.lid);self.assertEqual(s['latest_issued_id'],n['certificate_set_id'])
        self.error('LC_RECONCILE_REQUIRED',self.g.begin_intent,self.user,self.target,Intent(action='renew',expected_revision=s['revision'],request_hash='a'*64),'new-intent')
        self.error('LC_RECONCILE_REQUIRED',self.g.acknowledge,self.user,self.target,ReconcileSelection(expected_revision=s['revision'],expected_snapshot=old['observed_snapshot_sha256']),'ack',observer=self.observer(self.target,self.lid))
        self.g.acknowledge(self.user,self.target,ReconcileSelection(expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256']),'ack',observer=self.observer(self.target,self.lid));self.assertFalse(self.status()['reconciliation_required']);self.assertEqual(self.status()['confirmed_id'],self.lid)
    def test_revocation_cannot_be_hidden_by_past_clock(self):
        self.register();self.clock(self.leaf['not_before']);self.normal.revoke_set(self.lid,Revoke());s=self.status('run');self.assertTrue(s['reconciliation_required']);self.assertEqual(s['effective_health'],'BLOCKED')
        self.error('CERT_REVOKED_LAB',self.g.acknowledge,self.user,self.target,ReconcileSelection(expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256'],clock_id='run'),'ack',observer=self.observer(self.target,self.lid))
    def test_threshold_unset_and_policy_replay(self):
        self.register();self.clock(self.leaf['not_after']);v=self.status('run')['validity'][self.lid];self.assertEqual(v['components'][0]['remaining_seconds'],0);self.assertFalse(v['renewal_required']);self.assertTrue(v['chain_valid'])
        req=Policy(threshold_seconds=0);p=self.g.set_policy(self.user,self.target,req,'p');self.assertEqual(p,self.g.set_policy(self.user,self.target,req,'p'));self.assertTrue(self.status('run')['validity'][self.lid]['renewal_required']);self.error('LC_CONFLICT',self.g.set_policy,self.user,self.target,Policy(threshold_seconds=1),'p')
    def test_not_before_and_after_boundaries(self):
        self.register();start=parse_utc(self.leaf['not_before']);end=parse_utc(self.leaf['not_after']);self.clock(pki.iso(start-timedelta(seconds=1)));self.assertEqual(self.status('run')['validity'][self.lid]['components'][0]['state'],'NOT_YET_VALID')
        for delta,rev,state,remaining in [(1,0,'VALID',int((end-start).total_seconds())),(int((end-start).total_seconds())-1,1,'VALID',1),(1,2,'VALID',0),(1,3,'EXPIRED',-1)]:
            self.g.advance_clock(self.admin,'lab','run',ClockAdvance(seconds=delta,expected_revision=rev),f'adv{rev}');r=self.status('run')['validity'][self.lid]['components'][0];self.assertEqual((r['state'],r['remaining_seconds']),(state,remaining))
    def test_threshold_boundary(self):
        self.register();self.g.set_policy(self.user,self.target,Policy(threshold_seconds=60),'p');self.clock(pki.iso(parse_utc(self.leaf['not_after'])-timedelta(seconds=61)));self.assertFalse(self.status('run')['validity'][self.lid]['renewal_required']);self.g.advance_clock(self.user,'lab','run',ClockAdvance(seconds=1,expected_revision=0),'adv');self.assertTrue(self.status('run')['validity'][self.lid]['renewal_required'])
    def test_clock_persist_and_isolate(self):
        self.clock('2030-01-01T00:00:00Z');self.clock('2040-01-01T00:00:00Z','second');req=ClockAdvance(seconds=7,expected_revision=0);b=self.g.advance_clock(self.user,'lab','run',req,'advance');self.assertEqual(b,self.g.advance_clock(self.user,'lab','run',req,'advance'));self.g=LifecycleGateway(self.normal,enabled=True);self.assertEqual(self.g.clock(self.user,'lab','run')['evaluation_at'],'2030-01-01T00:00:07Z');self.assertEqual(self.g.clock(self.user,'lab','second')['evaluation_at'],'2040-01-01T00:00:00Z');self.error('LC_CONFLICT',self.g.advance_clock,self.user,'lab','run',req,'different')
    def test_clock_invalid_and_overflow(self):
        for at,flag in [('2030-01-01T00:00:00+00:00',True),('2030-01-01T00:00:00Z',False),('2030-01-01T00:00:00Z',1)]:
            with self.assertRaises(ValidationError):ClockCreate(run_id='a',evaluation_at=at,dedicated_lab=flag)
        for sec in [-1,315360001,True]:
            with self.assertRaises(ValidationError):ClockAdvance(seconds=sec,expected_revision=0)
        self.clock('9999-12-31T23:59:59Z');self.error('LC_TIME_RANGE',self.g.advance_clock,self.user,'lab','run',ClockAdvance(seconds=1,expected_revision=0),'adv')
    def test_untrusted_clock_stops_selection(self):
        self.clock(self.leaf['not_before'],trusted=False);req=Registration(object_id=self.lid,expected_revision=0,clock_id='run');self.error('LC_TIME_UNTRUSTED',self.g.register,self.user,self.target,req,'r',observer=self.observer(self.target,self.lid));self.register();s=self.status('run');self.assertEqual(s['effective_health'],'BLOCKED');self.assertIsNone(s['validity'][self.lid]['chain_remaining_seconds']);self.error('LC_TIME_UNTRUSTED',self.g.begin_intent,self.user,self.target,Intent(action='renew',expected_revision=s['revision'],request_hash='a'*64,clock_id='run'),'i')
    def test_clock_invalidation_is_monotonic(self):
        self.clock(self.leaf['not_before']);self.g.advance_clock(self.admin,'lab','run',ClockAdvance(seconds=0,expected_revision=0,invalidate=True),'invalidate');r=self.g.advance_clock(self.admin,'lab','run',ClockAdvance(seconds=1,expected_revision=1),'later');self.assertFalse(r['trusted'])
    def test_clock_does_not_change_normal_issuance(self):
        self.clock('2099-01-01T00:00:00Z');before=pki.now();new=self.normal.renew(self.lid,Renew());after=pki.now();self.assertTrue(before<=parse_utc(new['issued_at'])<=after)
    def test_root_and_chain_independent(self):
        self.register();self.register_ca();self.g.set_policy(self.admin,self.issuer,Policy(threshold_seconds=7000),'ca-policy');self.g.set_policy(self.user,self.target,Policy(threshold_seconds=60),'leaf-policy');self.clock(pki.iso(parse_utc(self.ca['not_after'])-timedelta(seconds=6999)));s=self.g.status(self.admin,self.issuer,'run');self.assertTrue(s['validity'][self.cid]['renewal_required']);v=self.status('run')['validity'][self.lid];self.assertFalse(v['renewal_required']);self.assertEqual([r['kind'] for r in v['components']],['leaf','issuer','root']);self.assertEqual(v['chain_remaining_seconds'],min(r['remaining_seconds'] for r in v['components']));self.assertEqual(self.g.root_status(self.user,'lab','run')['components'][0]['kind'],'root')
    def test_future_ca_explicit_candidate(self):
        self.register();self.register_ca();future=self.normal.renew_issuer('lab','ca-a',IssuerRenew(not_before=pki.now()+timedelta(seconds=300)));s=self.g.status(self.admin,self.issuer);self.assertEqual(s['confirmed_id'],self.cid);self.assertEqual(s['latest_issued_id'],future['id']);self.assertTrue(s['reconciliation_required']);self.g.select_candidate(self.admin,self.issuer,self.cand(s,future['id']),'stage');s=self.g.status(self.admin,self.issuer);self.assertEqual(s['candidate_id'],future['id']);self.assertEqual(self.g.issuer_for_issuance(self.admin,self.issuer)['issuer_object_id'],self.cid)
        self.error('CERT_TIME_INVALID',self.g.select_issuer,self.admin,self.issuer,self.cand(s,future['id']),'select');self.clock(future['not_before']);self.error('CERT_TIME_INVALID',self.g.select_issuer,self.admin,self.issuer,self.cand(s,future['id'],'run'),'select-simulated');self.assertEqual(self.status()['confirmed_id'],self.lid)
    def test_select_valid_ca_keeps_pinned_leaf(self):
        self.register();self.register_ca();new=self.normal.renew_issuer('lab','ca-a',IssuerRenew());s=self.g.status(self.admin,self.issuer);self.g.select_candidate(self.admin,self.issuer,self.cand(s,new['id']),'stage');s=self.g.status(self.admin,self.issuer);self.g.select_issuer(self.admin,self.issuer,self.cand(s,new['id']),'select');r=self.g.issuer_for_issuance(self.admin,self.issuer);self.assertEqual(r['issuer_object_id'],new['id']);self.assertEqual(r['issuer_generation_id'],'ca-a-g002');self.assertEqual(self.status()['validity'][self.lid]['components'][1]['object_id'],self.cid)
    def test_external_change_after_candidate_blocks_selection(self):
        self.register_ca();new=self.normal.renew_issuer('lab','ca-a',IssuerRenew());self.g.select_candidate(self.admin,self.issuer,self.cand(self.g.status(self.admin,self.issuer),new['id']),'stage');s=self.g.status(self.admin,self.issuer);self.normal.renew_issuer('lab','ca-a',IssuerRenew());self.error('LC_RECONCILE_REQUIRED',self.g.select_issuer,self.admin,self.issuer,self.cand(s,new['id']),'select');self.error('LC_RECONCILE_REQUIRED',self.g.issuer_for_issuance,self.admin,self.issuer)
    def test_revoked_candidate_refused(self):
        self.register_ca();new=self.normal.renew_issuer('lab','ca-a',IssuerRenew());self.normal.revoke_issuer('lab','ca-a',IssuerRevoke(issuer_generation_id=new['issuer_generation_id']));s=self.g.status(self.admin,self.issuer);self.error('CERT_REVOKED_LAB',self.g.select_candidate,self.admin,self.issuer,self.cand(s,new['id']),'stage')
    def test_direct_mode(self):
        self.normal.create_lab(LabCreate(lab_id='direct',hierarchy='direct'));r=self.normal.create_root('direct',RootCreate(validity_seconds=1800));l=self.normal.issue('direct',Issue(subject_id='d',issuer_id='root',validity_seconds=3600));t=Target(lab='direct',kind='leaf',logical='d');self.g.register(self.admin,t,Registration(object_id=l['certificate_set_id'],expected_revision=0),'direct',observer=self.observer(t,l['certificate_set_id']));v=self.g.status(self.admin,t)['validity'][l['certificate_set_id']];self.assertEqual([c['kind'] for c in v['components']],['leaf','root']);self.assertEqual(v['components'][0]['not_after'],r['not_after']);self.assertEqual(self.g.root_status(self.admin,'direct')['object_id'],r['id']);root=Target(lab='direct',kind='issuer',logical='root');self.g.register(self.admin,root,Registration(object_id=r['id'],expected_revision=0),'direct-root');self.assertIsNone(self.g.issuer_for_issuance(self.admin,root)['issuer_generation_id'])
    def test_wrong_scope_and_wrong_object(self):
        self.error('FORBIDDEN',self.g.register,self.user,self.issuer,Registration(object_id=self.cid,expected_revision=0),'x');self.error('NOT_FOUND',self.g.register,self.user,self.target,Registration(object_id=self.cid,expected_revision=0),'x');self.normal.create_lab(LabCreate(lab_id='other'));self.error('FORBIDDEN',self.g.create_clock,self.user,'other',ClockCreate(run_id='x',evaluation_at=self.leaf['not_before'],dedicated_lab=True),'x');other=LifecycleScope('other',labs=frozenset({'other'}),lifecycle_access=True);self.error('NOT_FOUND',self.g.status,other,self.target)
    def test_corrupt_artifact_refused(self):
        p=self.normal.store.objects/self.lid/'leaf.cert.pem';p.write_bytes(b'broken');self.error('ARTIFACT_CORRUPT',self.g.register,self.user,self.target,Registration(object_id=self.lid,expected_revision=0),'x',observer=lambda t:None)
    def test_observation_race_refused(self):
        obs=self.observer(self.target,self.lid)
        def changing(t):self.normal.renew(self.lid,Renew());return obs(t)
        self.error('LC_RECONCILE_REQUIRED',self.g.register,self.user,self.target,Registration(object_id=self.lid,expected_revision=0),'x',observer=changing);self.error('NOT_FOUND',self.g.get_target,self.user,self.target)
    def test_policy_revision_and_open_intent(self):
        self.register();self.g.set_policy(self.user,self.target,Policy(threshold_seconds=20),'p');self.error('LC_CONFLICT',self.g.set_policy,self.user,self.target,Policy(threshold_seconds=30),'p2');s=self.status();self.g.begin_intent(self.user,self.target,Intent(action='renew',expected_revision=s['revision'],request_hash='a'*64),'i');self.error('LC_CONFLICT',self.g.set_policy,self.user,self.target,Policy(expected_revision=1),'p3')
    def test_clock_concurrent_distinct_requests(self):
        self.clock(self.leaf['not_before'])
        def advance(i):
            try:return self.g.advance_clock(self.user,'lab','run',ClockAdvance(seconds=1,expected_revision=0),str(i))['revision']
            except LabError as e:return e.code
        with ThreadPoolExecutor(max_workers=4) as pool:r=list(pool.map(advance,range(4)))
        self.assertEqual(r.count(1),1);self.assertEqual(r.count('LC_CONFLICT'),3)
    def test_clock_and_generation_audit_immutable(self):
        self.register();self.clock(self.leaf['not_before']);store=self.g._store
        with store._transaction() as c:
            e=dict(c.execute("SELECT * FROM events WHERE reason='REGISTERED'").fetchone());self.assertIsNotNone(parse_utc(e['evaluation_at']));self.assertIsNotNone(parse_utc(e['real_at']));self.assertEqual(len(e['public_evidence_sha256']),64)
        for table in ['clock_events','generation_receipts']:
            with self.assertRaises(LabError):
                with store._transaction(write=True) as c:c.execute(f'DELETE FROM {table}')
    def test_normal_store_not_modified_by_lifecycle(self):
        before=self.normal.store.db.read_bytes();files={p.relative_to(self.normal.store.base).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in self.normal.store.objects.rglob('*') if p.is_file()};self.register();self.register_ca();self.clock(self.leaf['not_before']);self.g.status(self.user,self.target,'run');self.assertEqual(before,self.normal.store.db.read_bytes());self.assertEqual(files,{p.relative_to(self.normal.store.base).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in self.normal.store.objects.rglob('*') if p.is_file()})

    def test_peer_independence(self):
        peer=self.normal.issue('lab',Issue(subject_id='peer',issuer_id='ca-a',kind='peer'));pt=Target(lab='lab',kind='leaf',logical='peer');pid=peer['certificate_set_id']
        self.g.register(self.user,pt,Registration(object_id=pid,expected_revision=0),'peer',observer=self.observer(pt,pid));self.register();self.g.set_policy(self.user,self.target,Policy(threshold_seconds=500),'p');self.normal.renew(self.lid,Renew());s=self.g.status(self.user,pt);self.assertEqual(s['confirmed_id'],pid);self.assertFalse(s['reconciliation_required']);self.assertIsNone(s['policy']['threshold_seconds'])
    def test_root_expiry_and_expired_threshold(self):
        self.register();self.g.set_policy(self.user,self.target,Policy(threshold_seconds=0),'p');root=self.normal.get_root('lab');self.clock(pki.iso(parse_utc(root['not_after'])+timedelta(seconds=1)));r=self.g.root_status(self.user,'lab','run');self.assertEqual(r['components'][0]['remaining_seconds'],-1);self.assertEqual(r['components'][0]['state'],'EXPIRED');v=self.status('run')['validity'][self.lid];self.assertTrue(v['components'][0]['threshold_reached']);self.assertFalse(v['renewal_required']);self.assertFalse(v['chain_valid'])
    def test_cross_lab_normal_object_refused(self):
        self.normal.create_lab(LabCreate(lab_id='other',hierarchy='direct'));self.normal.create_root('other',RootCreate());o=self.normal.issue('other',Issue(subject_id='dut',issuer_id='root'));self.error('NOT_FOUND',self.g.register,self.admin,self.target,Registration(object_id=o['certificate_set_id'],expected_revision=0),'x',observer=lambda t:None)
    def test_observation_clock_race_refused(self):
        self.clock(self.leaf['not_before']);obs=self.observer(self.target,self.lid)
        def advancing(t):self.g.advance_clock(self.user,'lab','run',ClockAdvance(seconds=0,expected_revision=0,invalidate=True),'advance');return obs(t)
        self.error('LC_CONFLICT',self.g.register,self.user,self.target,Registration(object_id=self.lid,expected_revision=0,clock_id='run'),'x',observer=advancing);self.error('NOT_FOUND',self.g.get_target,self.user,self.target)
    def test_registered_fingerprint_corruption_stops_status(self):
        self.register()
        with self.g._store._transaction(write=True) as c:c.execute("UPDATE deployments SET observed_fp=?",('a'*64,))
        self.error('LC_NOT_READY',self.status)
    def test_no_secret_material_in_receipts(self):
        self.register();self.register_ca();self.clock(self.leaf['not_before']);state=self.status('run');raw=json.dumps(state).encode()+self.g._store.db.read_bytes()
        for forbidden in [PW.root,PW.intermediate,PW.leaf,b'BEGIN '+b'ENCRYPTED PRIVATE KEY',b'BEGIN '+b'CERTIFICATE REQUEST']:
            self.assertNotIn(forbidden,raw)
    def test_register_existing_uninitialized_target(self):
        self.g.create_target(self.user,self.target);a=self.register();self.assertEqual(a['revision'],1);self.assertEqual(a['confirmed_id'],self.lid)
    def test_fault_object_shape_refused(self):
        with self.assertRaises(ValidationError):Registration(object_id='frun-'+'a'*32,expected_revision=0)
    def test_quota_no_auto_purge(self):
        from x509_provisioning_lab.lifecycle.store import LifecycleLimits
        self.g=LifecycleGateway(self.normal,enabled=True,limits=LifecycleLimits(targets_per_lab=1,operations_per_lab=2));self.clock(self.leaf['not_before']);self.error('LC_QUOTA',self.g.create_clock,self.user,'lab',ClockCreate(run_id='two',evaluation_at=self.leaf['not_before'],dedicated_lab=True),'new');self.g.advance_clock(self.user,'lab','run',ClockAdvance(seconds=1,expected_revision=0),'one');self.error('LC_QUOTA',self.g.advance_clock,self.user,'lab','run',ClockAdvance(seconds=1,expected_revision=1),'two');self.assertEqual(self.g.clock(self.user,'lab','run')['revision'],1)

class MigrationTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.artifacts=Path(t.name);self.base=self.artifacts/'lifecycle-repository';self.base.mkdir();self.db=self.base/'lifecycle.sqlite3'
        with closing(sqlite3.connect(self.db)) as c,c:
            for sql in LEGACY_DDL:c.execute(sql)
            c.execute('PRAGMA user_version=1');c.execute("INSERT INTO deployments(lab,kind,logical,health,revision,fence) VALUES('lab','leaf','dut','UNINITIALIZED',0,0)");c.execute("INSERT INTO policies VALUES('lab','leaf','dut',NULL,3,5,0,0)");c.execute("INSERT INTO events(lab,kind,logical,actor,to_state,reason,real_at) VALUES('lab','leaf','dut','operator','UNINITIALIZED','CREATED','2026-12-08T00:00:00Z')")
    def test_exact_legacy_migration_preserves_rows(self):
        with closing(sqlite3.connect(self.db)) as c:old=c.execute('SELECT * FROM events').fetchall()
        s=LifecycleStore(self.artifacts);self.assertEqual(s.check_integrity()['schema'],2)
        with s._connect() as c:self.assertEqual([tuple(r) for r in c.execute('SELECT * FROM events')],old);self.assertEqual(c.execute('SELECT count(*) FROM generation_snapshots').fetchone()[0],0)
        self.assertEqual(s.get_target(Target(lab='lab',kind='leaf',logical='dut'))['health'],'UNINITIALIZED')
    def test_wrong_legacy_schema_fails_without_migration(self):
        with closing(sqlite3.connect(self.db)) as c,c:c.execute('DROP TRIGGER events_no_update')
        with self.assertRaises(LabError):LifecycleStore(self.artifacts)
        with closing(sqlite3.connect(self.db)) as c:self.assertEqual(c.execute('PRAGMA user_version').fetchone()[0],1)
    def test_incomplete_legacy_data_fails_without_migration(self):
        with closing(sqlite3.connect(self.db)) as c,c:c.execute('DELETE FROM policies')
        with self.assertRaises(LabError):LifecycleStore(self.artifacts)
        with closing(sqlite3.connect(self.db)) as c:self.assertEqual(c.execute('PRAGMA user_version').fetchone()[0],1);self.assertIsNone(c.execute("SELECT name FROM sqlite_master WHERE name='clocks'").fetchone())
    def test_failed_migration_is_atomic(self):
        from x509_provisioning_lab.lifecycle import store
        with patch.object(store,'ADDITIONAL_DDL',store.ADDITIONAL_DDL+('CREATE TABLE deployments(x)',)):
            with self.assertRaises(LabError):LifecycleStore(self.artifacts)
        with closing(sqlite3.connect(self.db)) as c:self.assertEqual(c.execute('PRAGMA user_version').fetchone()[0],1);self.assertIsNone(c.execute("SELECT name FROM sqlite_master WHERE name='clocks'").fetchone())
