"""WS-04: actual PKI and local durable simulated apply/rollback effects."""
from contextlib import closing
from datetime import timedelta
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import json
import os
import sqlite3
import subprocess
import sys
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import ValidationError
import test_lifecycle_renewal as fixture
from x509_provisioning_lab.lifecycle.recovery import EffectRequest, RollbackRequest, RecoveryEngine, SimulatedTransport
from x509_provisioning_lab.lifecycle.renewal import RecoveryRenewalRequest, NormalRenewalAdapter
from x509_provisioning_lab.lifecycle.gateway import LifecycleGateway
from x509_provisioning_lab.lifecycle.models import Policy, Target, CandidateSelection
from x509_provisioning_lab.lifecycle.clock import ClockCreate, ClockAdvance
from x509_provisioning_lab.lifecycle.scope import LifecycleScope
from x509_provisioning_lab.lifecycle.store import LifecycleStore, LEGACY_DDL, ADDITIONAL_DDL, RENEWAL_DDL
from x509_provisioning_lab.v2 import pki
from x509_provisioning_lab.v2.models import Renew, Revoke, IssuerRevoke


class RecoveryTests(unittest.TestCase):
    # Reuse the exact disposable WS-03 fixture, without inheriting its tests.
    setUp=fixture.RenewalTests.setUp
    register=fixture.RenewalTests.register
    observer=fixture.RenewalTests.observer
    req=fixture.RenewalTests.req
    renew=fixture.RenewalTests.renew
    error=fixture.RenewalTests.error
    latest=fixture.RenewalTests.latest
    spki=fixture.RenewalTests.spki

    def effect_req(self,t=None,clock=None):
        t=t or self.t;s=self.g.status(self.user,t,clock)
        return EffectRequest(expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256'],clock_id=clock)
    def apply(self,o,req=None,**kw):return self.g.apply(self.user,'lab',o['op_id'],req or self.effect_req(),**kw)
    def rb_req(self,obj=None,t=None,who=None,clock=None):
        t=t or self.t;who=who or self.user;s=self.g.status(who,t,clock)
        return RollbackRequest(object_id=obj or self.lid,expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256'],clock_id=clock)
    def state(self,t=None):return self.g.status(self.user,t or self.t)
    def ready(self):self.assertEqual(self.g.readiness(self.user,'lab')['schema'],4)
    def applied(self,**kw):
        o=self.renew(self.req(**kw));r=self.apply(o);self.assertEqual(r['state'],'SUCCEEDED',r);self.ready();return o
    def restart(self):self.g=LifecycleGateway(self.normal,enabled=True)
    def step(self,op):
        with self.g._store._transaction() as c:return dict(c.execute('SELECT * FROM effect_steps WHERE op_id=? ORDER BY step DESC LIMIT 1',(op['op_id'],)).fetchone())
    def device(self):
        with self.g._store._transaction() as c:return SimulatedTransport._row(c,self.t)

    def test_apply_real_cert_and_peer_unchanged(self):
        p=self.state(self.p);o=self.applied(key_mode='new');s=self.state();self.assertEqual(s['confirmed_id'],o['result_id']);self.assertEqual(s['desired_id'],s['confirmed_id']);self.assertIsNone(s['candidate_id']);self.assertEqual(s['health'],'CONFIRMED')
        # Compare persistent peer state and its certificate snapshot, not the
        # wall-clock-dependent evaluation timestamp / remaining validity.
        stable=lambda v:{k:x for k,x in v.items() if k not in ('clock','validity')}
        self.assertEqual(stable(self.state(self.p)),stable(p))
    def test_apply_same_key(self):
        o=self.applied(key_mode='reuse');self.assertEqual(self.spki(self.t,o['result_id']),self.spki(self.t,self.lid))
    def test_apply_idempotence_after_restart(self):
        o=self.renew();q=self.effect_req();r=self.apply(o,q);self.restart();self.assertEqual(self.apply(o,q),r);self.assertEqual(self.device()['fence'],1);self.error('LC_CONFLICT',self.apply,o,self.effect_req())
    def test_no_effect_before_send_confirm_old(self):
        o=self.renew();r=self.apply(o,fault='BEFORE_SEND');self.assertEqual(r['state'],'FAILED');self.assertEqual(self.state()['confirmed_id'],self.lid);self.assertEqual(self.latest(),o['result_id']);self.assertIsNone(self.state()['candidate_id']);self.ready();self.assertEqual(self.renew(self.req(key_mode='reuse'),idem='next')['state'],'STAGED')
    def test_lost_apply_response_reconcile(self):
        o=self.renew();r=self.apply(o,fault='AFTER_COMMIT');self.assertEqual(r['state'],'UNKNOWN');self.assertEqual(self.state()['confirmed_id'],self.lid);self.assertEqual(self.state()['desired_id'],o['result_id']);self.ready();self.restart();r=self.g.reconcile_effect(self.user,'lab',o['op_id']);self.assertEqual(r['state'],'SUCCEEDED');self.ready()
    def test_observation_unavailable_blocks_new_operation(self):
        o=self.renew();r=self.apply(o,fault='OBSERVE_UNAVAILABLE');self.assertEqual(r['state'],'UNKNOWN');self.error('LC_CONFLICT',self.renew,self.req(),idem='other');self.assertEqual(self.g.reconcile_effect(self.user,'lab',o['op_id'],fault='OBSERVE_UNAVAILABLE')['state'],'UNKNOWN')
    def test_late_delivery_after_observation_rejected(self):
        o=self.renew();r=self.apply(o,fault='BEFORE_SEND');self.assertEqual(r['state'],'FAILED');step=self.step(o);self.error('LC_CONFLICT',SimulatedTransport(self.g._store).deliver,self.t,step);self.assertEqual(self.device()['object_id'],self.lid)
    def test_bad_proof_stops_until_new_observation(self):
        o=self.renew();r=self.apply(o,fault='BAD_PROOF');self.assertEqual(r['state'],'RECOVERY_REQUIRED');self.assertEqual(self.state()['health'],'BLOCKED');self.ready();self.assertEqual(self.g.reconcile_effect(self.user,'lab',o['op_id'])['state'],'SUCCEEDED')
    def test_future_candidate_refused_before_effect(self):
        o=self.renew(self.req(not_before=pki.now()+timedelta(seconds=60),validity_seconds=300));self.error('CERT_TIME_INVALID',self.apply,o);self.assertEqual(self.state()['fence'],0);self.assertEqual(self.g.operation(self.user,'lab',o['op_id'])['state'],'STAGED')
    def test_invalid_clock_stops_apply(self):
        self.g.create_clock(self.user,'lab',ClockCreate(run_id='run',evaluation_at=pki.iso(pki.now()),dedicated_lab=True),'clock');o=self.renew(self.req(clock='run'));self.g.advance_clock(self.user,'lab','run',ClockAdvance(seconds=0,expected_revision=0,invalidate=True),'bad');self.error('LC_TIME_UNTRUSTED',self.apply,o,self.effect_req(clock='run'))
    def test_candidate_revoked_after_stage(self):
        o=self.renew();self.normal.revoke_set(o['result_id'],Revoke(reason='superseded'));self.error('CERT_REVOKED_LAB',self.apply,o);self.assertEqual(self.state()['fence'],0)
    def test_discard_revoked_candidate_preserves_issued_generation(self):
        o=self.renew();self.normal.revoke_set(o['result_id'],Revoke(reason='superseded'));q=self.effect_req();r=self.g.discard_staged(self.user,'lab',o['op_id'],q);self.assertEqual(r['state'],'FAILED');self.assertEqual(self.latest(),o['result_id']);self.assertEqual(self.state()['confirmed_id'],self.lid);self.assertIsNone(self.state()['candidate_id']);self.ready();self.assertEqual(self.renew(self.req(key_mode='new'),idem='next')['state'],'STAGED')
    def test_discard_after_delivery_refused(self):
        o=self.renew();self.apply(o,fault='AFTER_COMMIT');self.error('LC_CONFLICT',self.g.discard_staged,self.user,'lab',o['op_id'],self.effect_req())
    def test_revocation_after_delivery_requires_recovery(self):
        o=self.renew();self.apply(o,fault='AFTER_COMMIT');self.normal.revoke_set(o['result_id'],Revoke(reason='superseded'));r=self.g.reconcile_effect(self.user,'lab',o['op_id']);self.assertEqual(r['state'],'RECOVERY_REQUIRED');r=self.g.rollback_pending(self.user,'lab',o['op_id']);self.assertEqual(r['state'],'ROLLED_BACK');self.assertEqual(self.state()['confirmed_id'],self.lid);self.ready()
    def test_manual_rollback_after_success(self):
        o=self.applied(key_mode='new');q=self.rb_req();r=self.g.rollback(self.user,self.t,q,'rb');self.assertEqual(r['state'],'ROLLED_BACK');self.assertEqual(self.state()['confirmed_id'],self.lid);self.assertEqual(self.latest(),o['result_id']);self.assertEqual(self.g.rollback(self.user,self.t,q,'rb'),r);self.ready();n=self.renew(self.req(key_mode='reuse'),idem='next');self.assertEqual(n['predecessor_id'],o['result_id']);self.assertEqual(n['key_source_id'],self.lid)
    def test_rollback_loss_and_restart(self):
        o=self.applied();r=self.g.rollback(self.user,self.t,self.rb_req(),'rb',fault='AFTER_COMMIT');self.assertEqual(r['state'],'UNKNOWN');self.ready();self.restart();self.assertEqual(self.g.reconcile_effect(self.user,'lab',r['op_id'])['state'],'ROLLED_BACK');self.assertEqual(self.state()['confirmed_id'],self.lid);self.ready()
    def test_rollback_unconfirmed_generation_refused(self):
        o=self.renew();self.apply(o,fault='BEFORE_SEND');self.error('LC_CONFLICT',self.g.rollback,self.user,self.t,self.rb_req(o['result_id']),'rb')
    def test_rollback_revoked_leaf_refused(self):
        self.applied(key_mode='new');self.normal.revoke_set(self.lid,Revoke(reason='superseded'));self.error('CERT_REVOKED_LAB',self.g.rollback,self.user,self.t,self.rb_req(),'rb')
    def test_rollback_expired_leaf_refused(self):
        self.applied(key_mode='new',validity_seconds=3600);self.g.create_clock(self.user,'lab',ClockCreate(run_id='run',evaluation_at=pki.iso(pki.now()+timedelta(seconds=1900)),dedicated_lab=True),'clock');self.error('CERT_TIME_INVALID',self.g.rollback,self.user,self.t,self.rb_req(clock='run'),'rb')
    def test_rollback_revoked_issuer_refused(self):
        self.applied();self.normal.revoke_issuer('lab','ca-a',IssuerRevoke(issuer_generation_id='ca-a-g001',reason='superseded'));self.error('CERT_REVOKED_LAB',self.g.rollback,self.user,self.t,self.rb_req(),'rb')
    def test_rollback_compromised_shared_key_refused(self):
        self.applied(key_mode='reuse');self.normal.revoke_set(self.lid,Revoke(reason='key-compromise'));self.error('CERT_REVOKED_LAB',self.g.rollback,self.user,self.t,self.rb_req(),'rb')
    def test_auto_rollback_opt_in(self):
        self.g.set_policy(self.user,self.t,Policy(auto_rollback=True),'policy');o=self.renew();r=self.apply(o,fault='HEALTH_FAILURE');self.assertEqual(r['state'],'ROLLED_BACK',r);self.assertEqual(self.state()['confirmed_id'],self.lid);self.assertEqual(self.device()['fence'],2);self.ready()
    def test_auto_rollback_default_off(self):
        o=self.renew();r=self.apply(o,fault='HEALTH_FAILURE');self.assertEqual(r['state'],'RECOVERY_REQUIRED');self.assertEqual(self.device()['object_id'],o['result_id']);self.ready()
    def test_rollback_pending_failure_stays_blocked(self):
        o=self.renew();self.apply(o,fault='HEALTH_FAILURE');r=self.g.rollback_pending(self.user,'lab',o['op_id'],fault='BEFORE_SEND');self.assertEqual(r['state'],'RECOVERY_REQUIRED');self.assertEqual(self.state()['health'],'BLOCKED');self.ready()
    def test_no_rollback_on_unobserved_before_send(self):
        o=self.renew()
        with patch.object(SimulatedTransport,'deliver',side_effect=RuntimeError('no response')):self.assertEqual(self.apply(o)['state'],'UNKNOWN')
        self.error('LC_CONFLICT',self.g.rollback_pending,self.user,'lab',o['op_id']);self.assertEqual(self.g.reconcile_effect(self.user,'lab',o['op_id'])['state'],'FAILED');self.ready()
    def test_external_csr_proof(self):
        key=pki.new_key();csr=pki.make_csr(key,pki.subject_name('dut'),pki.sans_to_x509(self.leaf['san']));o=self.renew(self.req(key_mode='csr',csr_pem=csr.public_bytes(serialization.Encoding.PEM).decode()));self.error('KEY_NOT_AVAILABLE',self.apply,o);r=self.apply(o,signer=lambda t,i,m:key.sign(m,ec.ECDSA(hashes.SHA256())));self.assertEqual(r['state'],'SUCCEEDED');self.assertFalse(self.normal.get_set(o['result_id'])['key_exportable']);self.ready()
    def test_external_csr_wrong_key_or_replayed_signature(self):
        key=pki.new_key();csr=pki.make_csr(key,pki.subject_name('dut'),pki.sans_to_x509(self.leaf['san']));o=self.renew(self.req(key_mode='csr',csr_pem=csr.public_bytes(serialization.Encoding.PEM).decode()));wrong=pki.new_key();self.error('LC_PROOF_INVALID',self.apply,o,signer=lambda t,i,m:wrong.sign(m,ec.ECDSA(hashes.SHA256())))
        cache=[]
        def signer(t,i,m):
            if not cache:cache.append(key.sign(m,ec.ECDSA(hashes.SHA256())))
            return cache[0]
        self.assertEqual(self.apply(o,signer=signer)['state'],'RECOVERY_REQUIRED');self.ready()
    def test_issuer_rollback_admin_and_leaf_unchanged(self):
        o=self.renew(self.req(self.i,self.admin,key_mode='new'),t=self.i,who=self.admin);s=self.g.status(self.admin,self.i);self.g.select_issuer(self.admin,self.i,CandidateSelection(object_id=o['result_id'],expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256']),'select');q=self.rb_req(self.cid,self.i,self.admin);self.error('FORBIDDEN',self.g.rollback,self.user,self.i,q,'rb');r=self.g.rollback(self.admin,self.i,q,'rb');self.assertEqual(r['state'],'ROLLED_BACK');self.assertEqual(self.g.issuer_for_issuance(self.admin,self.i)['issuer_object_id'],self.cid);self.assertEqual(self.normal.get_set(self.lid)['issuer_object_id'],self.cid);self.ready()
    def test_scope_and_opt_in(self):
        o=self.renew();q=self.effect_req();no=LifecycleScope('other',labs=frozenset({'lab'}));self.error('FORBIDDEN',self.g.apply,no,'lab',o['op_id'],q);other=LifecycleScope('other',labs=frozenset({'else'}),lifecycle_access=True);self.error('NOT_FOUND',self.g.apply,other,'lab',o['op_id'],q)
    def test_compromised_leaf_recovery_fresh_key(self):
        self.normal.revoke_set(self.lid,Revoke(reason='key-compromise'));s=self.state();q=RecoveryRenewalRequest(expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256'],renewal=Renew(issuer_id='ca-a',key_mode='new'),recovery=True);self.error('FORBIDDEN',self.g.renew,self.user,self.t,q,'recover');o=self.g.renew(self.admin,self.t,q,'recover');self.assertEqual(o['state'],'STAGED',o);self.assertNotEqual(self.spki(self.t,o['result_id']),self.spki(self.t,self.lid));self.assertEqual(self.apply(o)['state'],'SUCCEEDED');self.ready()
    def test_expired_leaf_recovery(self):
        self.g.create_clock(self.user,'lab',ClockCreate(run_id='run',evaluation_at=pki.iso(pki.now()+timedelta(seconds=1900)),dedicated_lab=True),'clock');s=self.g.status(self.admin,self.t,'run');q=RecoveryRenewalRequest(expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256'],clock_id='run',renewal=Renew(issuer_id='ca-a',key_mode='new',validity_seconds=3600),recovery=True);o=self.g.renew(self.admin,self.t,q,'recover');self.assertEqual(o['state'],'STAGED',o);self.assertEqual(self.apply(o,self.effect_req(clock='run'))['state'],'SUCCEEDED');self.ready()
    def test_recovery_requires_new_key(self):
        s=self.state()
        with self.assertRaises(ValidationError):RecoveryRenewalRequest(expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256'],renewal=Renew(issuer_id='ca-a',key_mode='reuse'),recovery=True)
    def test_abandon_ambiguous_issuance_without_receipt(self):
        q=self.req()
        with patch.object(NormalRenewalAdapter,'issue',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):self.renew(q)
        o=self.renew(q);self.assertTrue(o['outcome_pending']);self.error('FORBIDDEN',self.g.abandon_issuance,self.user,'lab',o['op_id'],quiesced=True);self.error('LC_CONFLICT',self.g.abandon_issuance,self.admin,'lab',o['op_id']);r=self.g.abandon_issuance(self.admin,'lab',o['op_id'],quiesced=True);self.assertEqual(r['state'],'FAILED');self.assertEqual(self.latest(),self.lid);self.ready();self.assertEqual(self.renew(self.req(),idem='new')['state'],'STAGED')
    def test_abandon_refuses_existing_receipt(self):
        q=self.req()
        with patch.object(NormalRenewalAdapter,'stage_snapshot',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):self.renew(q)
        with self.g._store._transaction() as c:oid=c.execute('SELECT op_id FROM renewal_jobs').fetchone()[0]
        self.error('LC_RECONCILE_REQUIRED',self.g.abandon_issuance,self.admin,'lab',oid,quiesced=True);self.assertEqual(self.renew(q)['state'],'STAGED')
    def test_effect_intent_immutable_and_no_secret(self):
        o=self.applied();with_db=self.g._store.db
        with closing(sqlite3.connect(with_db)) as c,c:
            with self.assertRaises(sqlite3.IntegrityError):c.execute('UPDATE effect_steps SET fence=0')
            with self.assertRaises(sqlite3.IntegrityError):c.execute('DELETE FROM confirmed_history')
        self.assertNotIn(fixture.PW.leaf,with_db.read_bytes());self.ready()
    def test_real_process_exit_before_apply_effect(self):self._crash('before')
    def test_real_process_exit_after_apply_effect(self):self._crash('after')
    def test_real_process_exit_after_rollback_effect(self):self._crash('rollback')
    def _crash(self,mode):
        o=self.applied() if mode=='rollback' else self.renew();q=self.rb_req() if mode=='rollback' else self.effect_req()
        script='''import os,sys,json
from pathlib import Path
from x509_provisioning_lab.v2.service import Service,Secrets
from x509_provisioning_lab.v2.store import Store
from x509_provisioning_lab.lifecycle.gateway import LifecycleGateway
from x509_provisioning_lab.lifecycle.scope import LifecycleScope
from x509_provisioning_lab.lifecycle.models import Target
from x509_provisioning_lab.lifecycle.recovery import RecoveryEngine,SimulatedTransport,EffectRequest,RollbackRequest
normal=Service(Store(Path(sys.argv[1])/'v2-repository'),Secrets(b'fixture-root-password',b'fixture-issuer-password',b'fixture-leaf-password'))
g=LifecycleGateway(normal,enabled=True);scope=LifecycleScope('operator',labs=frozenset({'lab'}),lifecycle_access=True)
mode=sys.argv[2];original=SimulatedTransport.deliver
def stop(self,t,step):
    if mode!='before':original(self,t,step)
    os._exit(93)
SimulatedTransport.deliver=stop
if mode=='rollback':g.rollback(scope,Target(lab='lab',kind='leaf',logical='dut'),RollbackRequest.model_validate_json(sys.argv[4]),'rb')
else:g.apply(scope,'lab',sys.argv[3],EffectRequest.model_validate_json(sys.argv[4]))
'''
        env=os.environ.copy();env['PYTHONPATH']=str(Path(__file__).resolve().parents[1]/'src');r=subprocess.run([sys.executable,'-c',script,str(self.art),mode,o['op_id'],q.model_dump_json()],env=env,capture_output=True,timeout=60);self.assertEqual(r.returncode,93,r.stderr.decode(errors='replace'));self.restart();self.ready()
        with self.g._store._transaction() as c:oid=c.execute('SELECT op_id FROM operations WHERE state IN (\'APPLYING\',\'ROLLING_BACK\')').fetchone()[0]
        result=self.g.reconcile_effect(self.user,'lab',oid);self.assertEqual(result['state'],{'before':'FAILED','after':'SUCCEEDED','rollback':'ROLLED_BACK'}[mode],result);self.ready()


class RecoveryMigrationTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.art=Path(tmp.name);self.base=self.art/'lifecycle-repository';self.base.mkdir();self.db=self.base/'lifecycle.sqlite3'
        with closing(sqlite3.connect(self.db)) as c,c:
            for sql in LEGACY_DDL+ADDITIONAL_DDL+RENEWAL_DDL:c.execute(sql)
            c.execute('PRAGMA user_version=3')
    def test_schema3_upgrade(self):self.assertEqual(LifecycleStore(self.art).check_integrity()['schema'],4)
    def test_unknown_schema3_rejected(self):
        with closing(sqlite3.connect(self.db)) as c,c:c.execute('DROP TRIGGER renewal_plan_immutable')
        from x509_provisioning_lab.v2.errors import LabError
        with self.assertRaises(LabError):LifecycleStore(self.art)
        with closing(sqlite3.connect(self.db)) as c:self.assertEqual(c.execute('PRAGMA user_version').fetchone()[0],3)
