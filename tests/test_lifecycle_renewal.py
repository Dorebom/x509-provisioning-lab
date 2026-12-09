"""WS-03 actual PKI issuance and durable lifecycle renewal, disposable fixtures."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import timedelta
from pathlib import Path
import json
import base64
import os
import subprocess
import sys
import time
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from pydantic import ValidationError
from x509_provisioning_lab.lifecycle.models import (Target, Registration, CertificateRef, SimulatedObservation,
    CandidateSelection, ReconcileSelection, Policy, Transition, Intent)
from x509_provisioning_lab.lifecycle.clock import ClockCreate, ClockAdvance
from x509_provisioning_lab.lifecycle.gateway import LifecycleGateway
from x509_provisioning_lab.lifecycle.scope import LifecycleScope
from x509_provisioning_lab.lifecycle.store import LifecycleStore, LEGACY_DDL, ADDITIONAL_DDL
from x509_provisioning_lab.lifecycle.renewal import RenewalRequest, NormalRenewalAdapter, RenewalEngine
from x509_provisioning_lab.lifecycle.validity import snapshot
from x509_provisioning_lab.v2 import pki
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.models import (LabCreate, RootCreate, IssuerCreate, Issue, Renew, IssuerRenew, Revoke, IssuerRevoke)
from x509_provisioning_lab.v2.service import Service, Secrets
from x509_provisioning_lab.v2.store import Store

PW=Secrets(b'fixture-root-password',b'fixture-issuer-password',b'fixture-leaf-password')


class RenewalTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.art=Path(tmp.name)/'artifacts';self.art.mkdir()
        self.normal=Service(Store(self.art/'v2-repository'),PW)
        self.normal.create_lab(LabCreate(lab_id='lab'));self.normal.create_root('lab',RootCreate(validity_seconds=86400))
        self.ca=self.normal.create_issuer('lab',IssuerCreate(issuer_id='ca-a',validity_seconds=7200))
        self.leaf=self.normal.issue('lab',Issue(subject_id='dut',issuer_id='ca-a',kind='dut',validity_seconds=1800))
        self.peer=self.normal.issue('lab',Issue(subject_id='peer',issuer_id='ca-a',kind='peer',validity_seconds=1800))
        self.user=LifecycleScope('operator',labs=frozenset({'lab'}),lifecycle_access=True);self.admin=LifecycleScope('admin',admin=True)
        self.g=LifecycleGateway(self.normal,enabled=True)
        self.t=Target(lab='lab',kind='leaf',logical='dut');self.p=Target(lab='lab',kind='leaf',logical='peer');self.i=Target(lab='lab',kind='issuer',logical='ca-a')
        self.lid=self.leaf['certificate_set_id'];self.pid=self.peer['certificate_set_id'];self.cid=self.ca['id']
        self.register(self.i,self.cid,self.admin);self.register(self.t,self.lid,self.user);self.register(self.p,self.pid,self.user)

    def register(self,t,obj,who):
        kwargs={} if t.kind=='issuer' else {'observer':self.observer(t,obj)}
        return self.g.register(who,t,Registration(object_id=obj,expected_revision=0),'reg-'+t.logical,**kwargs)

    def observer(self,t,obj):
        cert=snapshot(self.normal,t,[obj])['objects'][obj]['components'][0]
        return lambda _:SimulatedObservation(target=t,certificate=CertificateRef(object_id=obj,fingerprint_sha256=cert['fingerprint_sha256'],spki_sha256=cert['spki_sha256']))

    def req(self,t=None,who=None,clock=None,**kw):
        t=t or self.t;who=who or self.user;s=self.g.status(who,t,clock)
        r=Renew(**({'issuer_id':'ca-a'} if t.kind=='leaf' else {}),**kw)
        return RenewalRequest(expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256'],clock_id=clock,renewal=r)

    def renew(self,req=None,idem='op',t=None,who=None):
        t=t or self.t;who=who or self.user
        return self.g.renew(who,t,req or self.req(t,who),idem)

    def error(self,code,fn,*a,**kw):
        with self.assertRaises(LabError) as cm:fn(*a,**kw)
        self.assertEqual(cm.exception.code,code)

    def spki(self,t,obj):return snapshot(self.normal,t,[obj])['objects'][obj]['components'][0]['spki_sha256']
    def latest(self,t=None):return self.g.status(self.user,t or self.t)['latest_issued_id']
    def assert_staged(self,o,old=None,t=None):
        t=t or self.t;old=old or self.lid;s=self.g.status(self.user,t)
        self.assertEqual(o['state'],'STAGED',o);self.assertFalse(o['deployment_applied'])
        self.assertEqual(s['confirmed_id'],old);self.assertEqual(s['desired_id'],old);self.assertEqual(s['candidate_id'],o['result_id'])
        self.assertEqual(s['latest_issued_id'],o['result_id']);self.assertFalse(s['reconciliation_required']);self.assertEqual(self.g.readiness(self.user,'lab')['schema'],5)
        return o['result_id']

    def test_leaf_reuse_and_peer_unchanged(self):
        peer=self.g.status(self.user,self.p);o=self.renew(self.req(key_mode='reuse'));rid=self.assert_staged(o)
        self.assertEqual(self.spki(self.t,rid),self.spki(self.t,self.lid));self.assertEqual(o['key_source_id'],self.lid)
        self.assertEqual(self.normal.get_set(rid)['previous_set_id'],self.lid)
        self.assertEqual(self.g.status(self.user,self.p)['confirmed_id'],peer['confirmed_id']);self.assertEqual(self.g.status(self.user,self.p)['observed_snapshot_sha256'],peer['observed_snapshot_sha256'])

    def test_peer_independent(self):
        before=self.g.status(self.user,self.t);o=self.renew(self.req(self.p,key_mode='new'),t=self.p);self.assert_staged(o,self.pid,self.p)
        self.assertEqual(self.g.status(self.user,self.t)['observed_snapshot_sha256'],before['observed_snapshot_sha256'])

    def test_leaf_new_key(self):
        o=self.renew(self.req(key_mode='new'));rid=self.assert_staged(o)
        self.assertNotEqual(self.spki(self.t,rid),self.spki(self.t,self.lid));self.assertIsNone(o['key_source_id'])

    def test_old_applied_key_distinct_from_latest_predecessor(self):
        external=self.normal.renew(self.lid,Renew(key_mode='new'));xid=external['certificate_set_id'];s=self.g.status(self.user,self.t)
        self.g.acknowledge(self.user,self.t,ReconcileSelection(expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256']),'ack',observer=self.observer(self.t,self.lid))
        self.error('NOT_LATEST_GENERATION',self.normal.renew,self.lid,Renew())
        o=self.renew(self.req(key_mode='reuse'));rid=self.assert_staged(o)
        self.assertEqual(o['predecessor_id'],xid);self.assertEqual(o['key_source_id'],self.lid)
        self.assertEqual(self.normal.get_set(rid)['generation'],3);self.assertEqual(self.normal.get_set(rid)['previous_set_id'],xid)
        self.assertEqual(self.spki(self.t,rid),self.spki(self.t,self.lid));self.assertNotEqual(self.spki(self.t,rid),self.spki(self.t,xid))

    def test_external_csr_pem(self):
        key=pki.new_key();csr=pki.make_csr(key,pki.subject_name('dut'),pki.sans_to_x509(self.leaf['san']))
        pem=csr.public_bytes(serialization.Encoding.PEM).decode();o=self.renew(self.req(key_mode='csr',csr_pem=pem));rid=self.assert_staged(o)
        self.assertFalse(self.normal.get_set(rid)['key_exportable'])
        with self.normal.store.transaction() as tx:self.assertNotIn('leaf.key.pem',tx.files(tx.record(rid)))
        self.assertNotIn(pem.encode(),self.g._store.db.read_bytes())
        self.assertEqual(self.spki(self.t,rid),__import__('hashlib').sha256(pki.public_der(key.public_key())).hexdigest())

    def test_external_csr_identity_mismatch(self):
        csr=pki.make_csr(pki.new_key(),pki.subject_name('wrong'),pki.sans_to_x509(self.leaf['san']))
        o=self.renew(self.req(key_mode='csr',csr_pem=csr.public_bytes(serialization.Encoding.PEM).decode()));self.assertEqual(o['state'],'FAILED');self.assertEqual(o['failure_code'],'CSR_IDENTITY_MISMATCH');self.assertEqual(self.latest(),self.lid)

    def test_invalid_csr_no_issue(self):
        o=self.renew(self.req(key_mode='csr',csr_pem='invalid'));self.assertEqual(o['state'],'FAILED');self.assertEqual(o['failure_code'],'INVALID_CSR');self.assertEqual(self.latest(),self.lid)

    def test_idempotent_restart_and_conflict(self):
        req=self.req(key_mode='reuse');o=self.renew(req);self.g=LifecycleGateway(self.normal,enabled=True);self.assertEqual(self.renew(req),o)
        bad=RenewalRequest(expected_revision=req.expected_revision,expected_snapshot=req.expected_snapshot,renewal=Renew(issuer_id='ca-a',key_mode='new'))
        self.error('LC_CONFLICT',self.renew,bad);self.error('LC_CONFLICT',self.renew,self.req(),idem='another');self.assertEqual(len([x for x in self.normal.sets('lab') if x['subject_id']=='dut']),2)

    def test_issuer_reuse_staged_and_explicit_selection(self):
        o=self.renew(self.req(self.i,self.admin,key_mode='reuse',validity_seconds=3600),t=self.i,who=self.admin);rid=self.assert_staged(o,self.cid,self.i)
        self.assertEqual(self.spki(self.i,rid),self.spki(self.i,self.cid))
        s=self.g.status(self.admin,self.i);self.assertEqual(self.g.issuer_for_issuance(self.admin,self.i)['issuer_object_id'],self.cid)
        leaf_op=self.renew(self.req(key_mode='new'),idem='leaf');self.assertEqual(self.normal.get_set(leaf_op['result_id'])['issuer_object_id'],self.cid)
        self.g.select_issuer(self.admin,self.i,CandidateSelection(object_id=rid,expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256']),'select')
        self.assertEqual(self.g.operation(self.admin,'lab',o['op_id'])['state'],'SUCCEEDED');self.assertEqual(self.g.issuer_for_issuance(self.admin,self.i)['issuer_object_id'],rid)
        peer=self.renew(self.req(self.p,key_mode='new'),idem='peer',t=self.p);self.assertEqual(self.normal.get_set(peer['result_id'])['issuer_object_id'],rid)
        self.assertEqual(self.normal.get_set(self.lid)['issuer_object_id'],self.cid)
        self.g.readiness(self.admin,'lab')

    def test_issuer_new_key_and_future_candidate(self):
        future=pki.now()+timedelta(seconds=120)
        o=self.renew(self.req(self.i,self.admin,key_mode='new',not_before=future,validity_seconds=1200),t=self.i,who=self.admin);rid=self.assert_staged(o,self.cid,self.i)
        self.assertNotEqual(self.spki(self.i,rid),self.spki(self.i,self.cid));s=self.g.status(self.admin,self.i)
        self.error('CERT_TIME_INVALID',self.g.select_issuer,self.admin,self.i,CandidateSelection(object_id=rid,expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256']),'select')
        self.assertEqual(self.g.issuer_for_issuance(self.admin,self.i)['issuer_object_id'],self.cid)

    def test_issuer_older_selected_key(self):
        x=self.normal.renew_issuer('lab','ca-a',IssuerRenew(key_mode='new'));s=self.g.status(self.admin,self.i)
        self.g.acknowledge(self.admin,self.i,ReconcileSelection(expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256']),'ack')
        o=self.renew(self.req(self.i,self.admin,key_mode='reuse'),t=self.i,who=self.admin);rid=self.assert_staged(o,self.cid,self.i)
        self.assertEqual(o['predecessor_id'],x['id']);self.assertEqual(o['key_source_id'],self.cid);self.assertEqual(self.spki(self.i,rid),self.spki(self.i,self.cid))

    def test_direct_root_leaf_renewal(self):
        self.normal.create_lab(LabCreate(lab_id='direct',hierarchy='direct'));root=self.normal.create_root('direct',RootCreate());leaf=self.normal.issue('direct',Issue(subject_id='dut',issuer_id='root'))
        t=Target(lab='direct',kind='leaf',logical='dut');i=Target(lab='direct',kind='issuer',logical='root')
        self.register(i,root['id'],self.admin);self.register(t,leaf['certificate_set_id'],self.admin);s=self.g.status(self.admin,t)
        o=self.g.renew(self.admin,t,RenewalRequest(expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256'],renewal=Renew(issuer_id='root')),'direct');self.assertEqual(o['state'],'STAGED');self.assertEqual(self.normal.get_set(o['result_id'])['issuer_object_id'],root['id'])

    def test_ca_locked_retry_delay_and_same_operation(self):
        self.g.set_policy(self.user,self.t,Policy(retry_max=1,retry_delay_seconds=5),'policy');req=self.req(key_mode='reuse');self.normal.secrets=Secrets(PW.root,None,PW.leaf)
        a=self.renew(req);self.assertEqual(a['state'],'RETRY_WAIT');self.assertEqual(a['failure_code'],'CA_LOCKED');self.assertEqual(a['dispatches'],1);self.assertEqual(self.latest(),self.lid)
        self.normal.secrets=PW;self.assertEqual(self.renew(req),a)
        now=pki.now()+timedelta(seconds=10)
        with patch('x509_provisioning_lab.lifecycle.renewal.pki.now',return_value=now):b=self.renew(req)
        self.assert_staged(b);self.assertEqual(a['op_id'],b['op_id']);self.assertEqual(b['dispatches'],2)

    def test_retry_exhausted(self):
        self.g.set_policy(self.user,self.t,Policy(retry_max=0),'policy');self.normal.secrets=Secrets(PW.root,None,PW.leaf);req=self.req();o=self.renew(req)
        self.assertEqual(o['state'],'FAILED');self.assertEqual(o['dispatches'],1);self.normal.secrets=PW;self.assertEqual(self.renew(req),o);self.assertEqual(self.latest(),self.lid)

    def test_post_commit_loss_replay(self):
        req=self.req();original=NormalRenewalAdapter.issue
        def lose(adapter,op,plan,request,**kw):
            rid=original(adapter,op,plan,request,**kw)
            raise RuntimeError('simulated lost response')
        with patch.object(NormalRenewalAdapter,'issue',lose):o=self.renew(req)
        self.assertEqual(o['state'],'UNKNOWN');self.assertEqual(self.g.status(self.user,self.t)['health'],'UNKNOWN')
        self.g=LifecycleGateway(self.normal,enabled=True);r=self.renew(req);self.assert_staged(r);self.assertEqual(o['op_id'],r['op_id']);self.assertEqual(r['dispatches'],1);self.assertEqual(len([x for x in self.normal.sets('lab') if x['subject_id']=='dut']),2)

    def test_process_stop_after_commit_before_stage(self):
        req=self.req()
        with patch.object(NormalRenewalAdapter,'stage_snapshot',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):self.renew(req)
        self.g=LifecycleGateway(self.normal,enabled=True);r=self.renew(req);self.assert_staged(r);self.assertEqual(r['dispatches'],1)

    def test_unknown_without_receipt_never_redispatches(self):
        req=self.req()
        with patch.object(NormalRenewalAdapter,'issue',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):self.renew(req)
        self.g=LifecycleGateway(self.normal,enabled=True);r=self.renew(req);self.assertEqual(r['dispatch_phase'],'RUNNING');self.assertEqual(r['dispatches'],1);self.assertEqual(self.latest(),self.lid)
        self.error('LC_CONFLICT',self.renew,self.req(),idem='new')

    def test_external_change_between_intent_and_normal_lock(self):
        req=self.req();original=NormalRenewalAdapter.issue
        def drift(adapter,op,plan,request,**kw):
            self.normal.renew(self.lid,Renew());return original(adapter,op,plan,request,**kw)
        with patch.object(NormalRenewalAdapter,'issue',drift):o=self.renew(req)
        self.assertEqual(o['state'],'FAILED');self.assertEqual(o['failure_code'],'LC_RECONCILE_REQUIRED');self.assertEqual(len([x for x in self.normal.sets('lab') if x['subject_id']=='dut']),2)

    def test_external_change_after_issue_blocks_stage(self):
        req=self.req();original=NormalRenewalAdapter.issue
        def drift(adapter,op,plan,request,**kw):
            rid=original(adapter,op,plan,request,**kw);self.normal.renew(rid,Renew());return rid
        with patch.object(NormalRenewalAdapter,'issue',drift):o=self.renew(req)
        self.assertEqual(o['state'],'UNKNOWN');s=self.g.status(self.user,self.t);self.assertEqual(s['confirmed_id'],self.lid);self.assertIsNone(s['candidate_id']);self.assertEqual(self.renew(req)['state'],'UNKNOWN')

    def test_compromised_historical_leaf_key_blocks_reuse(self):
        n=self.normal.renew(self.lid,Renew(key_mode='reuse'));self.normal.revoke_set(n['certificate_set_id'],Revoke(reason='key-compromise'));s=self.g.status(self.user,self.t)
        self.assertEqual(s['effective_health'],'BLOCKED')
        self.error('LC_KEY_COMPROMISED',self.g.acknowledge,self.user,self.t,ReconcileSelection(expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256']),'ack',observer=self.observer(self.t,self.lid))
        self.error('LC_KEY_COMPROMISED',self.renew,self.req(key_mode='reuse'))

    def test_compromised_historical_issuer_key_blocks_leaf(self):
        n=self.normal.renew_issuer('lab','ca-a',IssuerRenew(key_mode='reuse'));self.normal.revoke_issuer('lab','ca-a',IssuerRevoke(reason='ca-compromise',issuer_generation_id=n['issuer_generation_id']));s=self.g.status(self.admin,self.i)
        self.assertEqual(s['effective_health'],'BLOCKED')
        self.error('LC_KEY_COMPROMISED',self.g.acknowledge,self.admin,self.i,ReconcileSelection(expected_revision=s['revision'],expected_snapshot=s['observed_snapshot_sha256']),'ack')
        self.error('LC_KEY_COMPROMISED',self.renew,self.req());self.assertEqual(self.latest(),self.lid)

    def test_untrusted_clock_rejected(self):
        self.g.create_clock(self.admin,'lab',ClockCreate(run_id='run',evaluation_at=pki.iso(pki.now()),dedicated_lab=True,trusted=False),'clock');self.error('LC_TIME_UNTRUSTED',self.renew,self.req(clock='run'))

    def test_authorization_and_issuer_override(self):
        r=self.req();self.error('FORBIDDEN',self.g.renew,LifecycleScope('plain',labs=frozenset({'lab'})),self.t,r,'x');self.error('FORBIDDEN',self.g.renew,self.user,self.i,self.req(self.i,self.admin),'x')
        self.error('LC_DISABLED',LifecycleGateway(self.normal,enabled=False).renew,self.user,self.t,r,'x')
        with self.assertRaises(ValidationError):RenewalRequest(expected_revision=1,expected_snapshot='a'*64,renewal=Renew(issuer_id='ca-a',issuer_generation_id='ca-a-g001'))

    def test_managed_job_cannot_use_generic_transition(self):
        self.normal.secrets=Secrets(PW.root,None,PW.leaf);o=self.renew(self.req())
        self.error('LC_CONFLICT',self.g.transition,self.user,'lab',o['op_id'],Transition(expected_op_revision=o['revision'],state='FAILED',reason='FAILED_BEFORE_EFFECT'))

    def test_concurrent_same_request_one_issuance(self):
        req=self.req();barrier=threading.Barrier(2)
        def worker():barrier.wait(timeout=10);return self.renew(req)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=[f.result(timeout=30) for f in [pool.submit(worker),pool.submit(worker)]]
        a=self.renew(req);self.assertEqual(a['state'],'STAGED');self.assertEqual({r['op_id'] for r in results},{a['op_id']});self.assertEqual(len([x for x in self.normal.sets('lab') if x['subject_id']=='dut']),2)

    def test_csr_der_and_external_identity_renewal(self):
        key=pki.new_key();csr=pki.make_csr(key,pki.subject_name('dut'),pki.sans_to_x509(self.leaf['san']))
        encoded=base64.b64encode(csr.public_bytes(serialization.Encoding.DER)).decode()
        o=self.renew(self.req(key_mode='csr',csr_der_b64=encoded));rid=self.assert_staged(o)
        self.assertFalse(self.normal.get_set(rid)['key_exportable']);self.assertNotIn(encoded.encode(),self.g._store.db.read_bytes())
        self.error('CSR_REQUIRED',self.normal.renew,rid,Renew(key_mode='reuse'))

    def test_conflicting_parallel_requests_one_issuance(self):
        req=self.req();barrier=threading.Barrier(2)
        def worker(k):
            barrier.wait(timeout=10)
            try:return self.renew(req,idem=k)['state']
            except LabError as exc:return exc.code
        with ThreadPoolExecutor(max_workers=2) as pool:
            out=[f.result(timeout=30) for f in [pool.submit(worker,'one'),pool.submit(worker,'two')]]
        self.assertCountEqual(out,['STAGED','LC_CONFLICT']);self.assertEqual(len([x for x in self.normal.sets('lab') if x['subject_id']=='dut']),2)

    def test_clock_change_after_retry_wait_prevents_signing(self):
        self.g.create_clock(self.admin,'lab',ClockCreate(run_id='run',evaluation_at=pki.iso(pki.now()),dedicated_lab=True),'clock')
        req=self.req(clock='run');self.normal.secrets=Secrets(PW.root,None,PW.leaf);o=self.renew(req);self.assertEqual(o['state'],'RETRY_WAIT')
        self.g.advance_clock(self.admin,'lab','run',ClockAdvance(seconds=1,expected_revision=0,invalidate=True),'advance')
        self.normal.secrets=PW
        with patch('x509_provisioning_lab.lifecycle.renewal.pki.now',return_value=pki.now()+timedelta(seconds=10)):r=self.renew(req)
        self.assertEqual(r['state'],'FAILED');self.assertEqual(r['dispatches'],1);self.assertEqual(r['failure_code'],'LC_TIME_UNTRUSTED');self.assertEqual(self.latest(),self.lid)

    def test_issuer_change_after_retry_wait_prevents_signing(self):
        self.normal.secrets=Secrets(PW.root,None,PW.leaf);req=self.req();o=self.renew(req);self.assertEqual(o['state'],'RETRY_WAIT')
        self.normal.secrets=PW;self.g.set_policy(self.admin,self.i,Policy(threshold_seconds=10),'issuer-policy')
        with patch('x509_provisioning_lab.lifecycle.renewal.pki.now',return_value=pki.now()+timedelta(seconds=10)):r=self.renew(req)
        self.assertEqual(r['state'],'FAILED');self.assertEqual(r['failure_code'],'LC_CONFLICT');self.assertEqual(self.latest(),self.lid)

    def test_other_lab_request_rejected(self):
        self.normal.create_lab(LabCreate(lab_id='other'))
        self.error('FORBIDDEN',self.g.renew,self.user,Target(lab='other',kind='leaf',logical='dut'),self.req(),'foreign')

    def test_root_renewal_refused(self):
        self.normal.create_lab(LabCreate(lab_id='direct',hierarchy='direct'));root=self.normal.create_root('direct',RootCreate());i=Target(lab='direct',kind='issuer',logical='root');self.register(i,root['id'],self.admin)
        self.error('INVALID_HIERARCHY',self.g.renew,self.admin,i,self.req(i,self.admin),'root')

    def test_historical_receipt_requires_normal_artifacts(self):
        req=self.req();o=self.renew(req);path=self.normal.store.objects/o['result_id']/'leaf.cert.pem';path.write_bytes(b'invalid')
        with self.assertRaises(LabError):self.renew(req)
        self.assertEqual(self.g.operation(self.user,'lab',o['op_id'])['state'],'STAGED')

    def test_preexisting_foundation_intent_cannot_sign(self):
        req=self.req();o=self.g.begin_intent(self.user,self.t,Intent(action='renew',expected_revision=req.expected_revision,request_hash='a'*64),'op')
        self.error('LC_CONFLICT',self.renew,req);self.assertEqual(self.latest(),self.lid)

    def test_real_process_kill_after_normal_commit(self):
        self._kill_and_recover(after_commit=True)

    def test_real_process_kill_before_normal_effect(self):
        self._kill_and_recover(after_commit=False)

    def _kill_and_recover(self,*,after_commit):
        req=self.req();root=self.art.parent;payload=root/'request.json';marker=root/'ready';log=root/'child.log'
        payload.write_text(req.model_dump_json(),encoding='utf-8')
        code=r"""
import sys,time
from pathlib import Path
from x509_provisioning_lab.v2.service import Service,Secrets
from x509_provisioning_lab.v2.store import Store
from x509_provisioning_lab.lifecycle.gateway import LifecycleGateway
from x509_provisioning_lab.lifecycle.scope import LifecycleScope
from x509_provisioning_lab.lifecycle.models import Target
from x509_provisioning_lab.lifecycle.renewal import RenewalRequest,NormalRenewalAdapter
root=Path(sys.argv[1]);normal=Service(Store(root/'artifacts'/'v2-repository'),Secrets(b'fixture-root-password',b'fixture-issuer-password',b'fixture-leaf-password'))
g=LifecycleGateway(normal,enabled=True);scope=LifecycleScope('operator',labs=frozenset({'lab'}),lifecycle_access=True)
original=NormalRenewalAdapter.issue
def pause(self,*args,**kwargs):
    if sys.argv[2]=='after':original(self,*args,**kwargs)
    (root/'ready').write_text('committed' if sys.argv[2]=='after' else 'before',encoding='ascii')
    while True:time.sleep(0.1)
NormalRenewalAdapter.issue=pause
g.renew(scope,Target(lab='lab',kind='leaf',logical='dut'),RenewalRequest.model_validate_json((root/'request.json').read_text(encoding='utf-8')),'op')
"""
        env=os.environ.copy();env['PYTHONPATH']=str(Path(__file__).resolve().parents[1]/'src')
        with log.open('wb') as stream:
            child=subprocess.Popen([sys.executable,'-c',code,str(root),'after' if after_commit else 'before'],env=env,stdout=stream,stderr=subprocess.STDOUT)
            try:
                deadline=time.monotonic()+45
                while not marker.exists() and child.poll() is None and time.monotonic()<deadline:time.sleep(.025)
                reached=marker.exists()
            finally:
                if child.poll() is None:child.kill()
                child.wait(timeout=15)
        self.assertTrue(reached,log.read_text(encoding='utf-8',errors='replace'))
        self.g=LifecycleGateway(self.normal,enabled=True);r=self.renew(req)
        if after_commit:self.assert_staged(r);self.assertEqual(r['dispatches'],1)
        else:self.assertTrue(r['outcome_pending']);self.assertEqual(r['dispatches'],1);self.assertEqual(self.latest(),self.lid)
        self.assertEqual(len([x for x in self.normal.sets('lab') if x['subject_id']=='dut']),2 if after_commit else 1)

    def test_plan_immutable_and_no_csr_payload(self):
        o=self.renew(self.req());db=self.g._store.db
        with closing(sqlite3.connect(db)) as c,c:
            p=json.loads(c.execute('SELECT plan FROM renewal_jobs WHERE op_id=?',(o['op_id'],)).fetchone()[0]);self.assertNotIn('csr_pem',p);self.assertNotIn('renewal',p)
            with self.assertRaises(sqlite3.IntegrityError):c.execute('UPDATE renewal_jobs SET plan=? WHERE op_id=?',('{}',o['op_id']))
        self.assertEqual(self.g.readiness(self.user,'lab')['schema'],5)


class RenewalMigrationTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.art=Path(t.name);self.base=self.art/'lifecycle-repository';self.base.mkdir();self.db=self.base/'lifecycle.sqlite3'
        with closing(sqlite3.connect(self.db)) as c,c:
            for sql in LEGACY_DDL+ADDITIONAL_DDL:c.execute(sql)
            c.execute('PRAGMA user_version=2')
    def test_schema2_upgrade(self):
        s=LifecycleStore(self.art);self.assertEqual(s.check_integrity()['schema'],5)
        with s._connect() as c:self.assertEqual(c.execute('SELECT count(*) FROM renewal_jobs').fetchone()[0],0)
    def test_invalid_schema2_not_migrated(self):
        with closing(sqlite3.connect(self.db)) as c,c:c.execute('DROP TRIGGER clock_events_no_update')
        with self.assertRaises(LabError):LifecycleStore(self.art)
        with closing(sqlite3.connect(self.db)) as c:self.assertEqual(c.execute('PRAGMA user_version').fetchone()[0],2)
    def test_schema2_upgrade_rollback(self):
        from x509_provisioning_lab.lifecycle import store
        with patch.object(store,'RENEWAL_DDL',store.RENEWAL_DDL+('CREATE TABLE clocks(x)',)):
            with self.assertRaises(LabError):LifecycleStore(self.art)
        with closing(sqlite3.connect(self.db)) as c:self.assertEqual(c.execute('PRAGMA user_version').fetchone()[0],2);self.assertIsNone(c.execute("SELECT name FROM sqlite_master WHERE name='renewal_jobs'").fetchone())
