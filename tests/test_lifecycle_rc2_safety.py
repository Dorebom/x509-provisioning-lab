"""RC2 assessment regressions. Real PKI + deterministic legal interleavings.

The original RC1 probes are inverted: success now means safe refusal or
verified outcome. Fixtures are isolated and no production credentials are used.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import unittest
import time
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
from test_lifecycle_scenario import TARGET, CA, ADMIN
from x509_provisioning_lab.lifecycle.gateway import LifecycleGateway
from x509_provisioning_lab.lifecycle.models import Target, Policy
from x509_provisioning_lab.lifecycle.scope import LifecycleScope
from x509_provisioning_lab.lifecycle.clock import ClockAdvance
from x509_provisioning_lab.lifecycle.public import PublicLifecycle
from x509_provisioning_lab.lifecycle.recovery import SimulatedTransport
from x509_provisioning_lab.lifecycle.validity import snapshot
from x509_provisioning_lab.v2 import pki
from x509_provisioning_lab.v2.models import Renew, Revoke, IssuerCreate, IssuerRenew, IssuerRevoke, Issue
from x509_provisioning_lab.v2.errors import LabError

# Import the fixture via its module, not as a TestCase class in the test
# module namespace: unittest discovery must not duplicate old test IDs.
import test_lifecycle_scenario as fixture


class SafetyTests(unittest.TestCase):
    def setUp(self):
        self.t=fixture.ScenarioTests();self.t.setUp();self.addCleanup(self.t.doCleanups)
        self.target=Target(lab='lab',kind='leaf',logical='dut')
        self.user=LifecycleScope('operator',labs=frozenset({'lab'}),lifecycle_access=True)
        self.admin=LifecycleScope('admin',admin=True)

    def spki(self,logical,obj,kind='leaf'):
        return snapshot(self.t.normal,Target(lab='lab',kind=kind,logical=logical),[obj])['objects'][obj]['components'][0]['spki_sha256']

    def assert_unknown(self,r,i=0):
        self.assertEqual(r['verdict'],'UNKNOWN',r)
        self.assertEqual(r['steps'][i]['verdict'],'UNKNOWN')
        self.assertEqual(r['steps'][i]['actual']['integrity_error'],'LC_SCENARIO_DRIFT')
        self.assertTrue(all(x['verdict']=='NOT_RUN' for x in r['steps'][i+1:]))
        self.t.fail_code(self.t.advance(r,i+1,key='blocked'),'LC_CONFLICT')

    def clock(self,name='run'):
        t=self.t;t.ok(t.post('/clocks',{'run_id':name,'evaluation_at':pki.iso(pki.now()+timedelta(seconds=60)),'dedicated_lab':True},'clock-'+name));return name

    def separate_clock(self,name,*,seconds=0,invalidate=True,revision=0):
        # Separate gateway/connection. Calls made inside a test boundary are
        # real transactions, not fabricated state changes.
        g=LifecycleGateway(self.t.normal,enabled=True)
        return g.advance_clock(self.user,'lab',name,ClockAdvance(seconds=seconds,expected_revision=revision,invalidate=invalidate),'external-'+name)

    def test_p01_active_shared_key_blocks_status_ack_and_allows_recovery(self):
        t=self.t;o=t.renew(key_mode='reuse');self.assertEqual(t.apply(o)['state'],'SUCCEEDED');rid=o['result_id'];before=t.status()
        self.assertEqual(self.spki('dut',t.lid),self.spki('dut',rid));clock=self.clock()
        t.normal.revoke_set(t.lid,Revoke(reason='key-compromise'));t.reopen();s=t.status(clock)
        self.assertEqual(s['confirmed_id'],rid);self.assertEqual(s['effective_health'],'BLOCKED');self.assertTrue(s['reconciliation_required'])
        self.assertNotEqual(s['observed_snapshot_sha256'],before['observed_snapshot_sha256'])
        v=s['validity'][rid];self.assertTrue(v['key_compromised']);self.assertFalse(v['chain_valid']);self.assertEqual(v['components'][0]['state'],'KEY_COMPROMISED')
        self.assertFalse(v['revocation_recorded']);self.assertFalse(v['renewal_required'])
        t.fail_code(t.post(TARGET+'/acknowledge',{**t.pins(clock),'simulated':True},'ack-compromised'),'LC_KEY_COMPROMISED')
        t.fail_code(t.post(TARGET+'/renewals',t.renewal(clock=clock,key_mode='reuse'),'reuse-compromised'),'LC_KEY_COMPROMISED')
        # A pseudo past clock cannot hide a recorded compromise. Keep Normal's
        # revocation history unchanged: the new generation is not auto-revoked.
        from x509_provisioning_lab.lifecycle.clock import parse_utc
        past=pki.iso(parse_utc(v['components'][0]['not_before'])-timedelta(seconds=1))
        t.ok(t.post('/clocks',{'run_id':'past','evaluation_at':past,'dedicated_lab':True},'past-clock'))
        self.assertTrue(t.status('past')['validity'][rid]['key_compromised'])
        self.assertEqual(t.status('past')['effective_health'],'BLOCKED')
        self.assertIsNone(t.normal.get_set(rid).get('revoked_at'))
        recovery=t.ok(t.post(TARGET+'/renewals',{**t.renewal(key_mode='new'),'recovery':True},'recover',ADMIN))
        self.assertEqual(recovery['state'],'STAGED');self.assertNotEqual(self.spki('dut',rid),self.spki('dut',recovery['result_id']))
        self.assertEqual(t.apply(recovery,key='apply-recovery')['state'],'SUCCEEDED');self.assertEqual(t.status()['effective_health'],'CONFIRMED')

    def test_p02_unregistered_leaf_shared_key_rejected(self):
        t=self.t;old=t.peer['certificate_set_id'];new=t.normal.renew(old,Renew(key_mode='reuse'))['certificate_set_id']
        self.assertEqual(self.spki('peer',old),self.spki('peer',new));t.normal.revoke_set(old,Revoke(reason='key-compromise'))
        path='/targets/leaf/peer';t.fail_code(t.post(path+'/register',{'object_id':new,'expected_revision':0,'simulated':True},'peer-compromised'),'LC_KEY_COMPROMISED')
        self.assertEqual(t.c.get(fixture.PREFIX+path,headers=t.headers()).status_code,404)

    def test_p05_unregistered_ca_shared_key_rejected(self):
        t=self.t;old=t.normal.create_issuer('lab',IssuerCreate(issuer_id='ca-review',validity_seconds=7200));new=t.normal.renew_issuer('lab','ca-review',IssuerRenew(key_mode='reuse'))
        self.assertEqual(self.spki('ca-review',old['id'],'issuer'),self.spki('ca-review',new['id'],'issuer'))
        t.normal.revoke_issuer('lab','ca-review',IssuerRevoke(reason='ca-compromise',issuer_generation_id=old['issuer_generation_id']))
        t.fail_code(t.post('/targets/issuer/ca-review/register',{'object_id':new['id'],'expected_revision':0},'ca-compromised',ADMIN),'LC_KEY_COMPROMISED')

    def test_ca_candidate_and_descendant_chain_share_compromise(self):
        t=self.t;new=t.normal.renew_issuer('lab','ca-a',IssuerRenew(key_mode='reuse'))
        # A descendant signed by the newer CA is affected by the older CA's
        # compromise, although its own serial and the new CA are not revoked.
        leaf=t.normal.issue('lab',Issue(subject_id='extra-peer',issuer_id='ca-a',issuer_generation_id=new['issuer_generation_id'],kind='peer',validity_seconds=1800))
        path='/targets/leaf/extra-peer';t.ok(t.post(path+'/register',{'object_id':leaf['certificate_set_id'],'expected_revision':0,'simulated':True},'extra-peer'))
        t.normal.revoke_issuer('lab','ca-a',IssuerRevoke(reason='ca-compromise',issuer_generation_id=t.ca['issuer_generation_id']))
        s=t.status(target=path);v=s['validity'][leaf['certificate_set_id']]
        self.assertEqual(s['effective_health'],'BLOCKED');self.assertTrue(v['key_compromised']);self.assertEqual(v['components'][1]['state'],'KEY_COMPROMISED')
        t.fail_code(t.post(CA+'/candidate',{**t.pins(target=CA),'object_id':new['id']},'candidate',ADMIN),'LC_KEY_COMPROMISED')

    def test_shared_csr_key_across_targets_and_unrelated_control(self):
        t=self.t;key=pki.new_key();ids={}
        for logical in ('shared-a','shared-b'):
            csr=pki.make_csr(key,pki.subject_name(logical),pki.sans_to_x509([{'type':'URI','value':'urn:x509lab:test:subject:'+logical}]))
            leaf=t.normal.issue('lab',Issue(subject_id=logical,issuer_id='ca-a',kind='peer',key_source='csr',csr_pem=csr.public_bytes(serialization.Encoding.PEM).decode(),validity_seconds=1800));ids[logical]=leaf['certificate_set_id']
            t.ok(t.post('/targets/leaf/'+logical+'/register',{'object_id':ids[logical],'expected_revision':0,'simulated':True},'reg-'+logical))
        self.assertEqual(self.spki('shared-a',ids['shared-a']),self.spki('shared-b',ids['shared-b']))
        untouched=t.status();t.normal.revoke_set(ids['shared-a'],Revoke(reason='key-compromise'))
        s=t.status(target='/targets/leaf/shared-b');self.assertEqual(s['effective_health'],'BLOCKED');self.assertTrue(s['validity'][ids['shared-b']]['key_compromised'])
        self.assertEqual(t.status()['observed_snapshot_sha256'],untouched['observed_snapshot_sha256']);self.assertEqual(t.status()['effective_health'],'CONFIRMED')
        # A compromised external CSR must still be rejected inside the Normal
        # issuance transaction, even though the old active DUT key is clean.
        csr=pki.make_csr(key,pki.subject_name('dut'),pki.sans_to_x509(t.leaf['san']))
        o=t.renew(key_mode='csr',csr_pem=csr.public_bytes(serialization.Encoding.PEM).decode())
        self.assertEqual(o['state'],'FAILED');self.assertEqual(o['failure_code'],'LC_KEY_COMPROMISED');self.assertEqual(t.status()['latest_issued_id'],t.lid)

    def test_superseded_same_key_is_not_compromise(self):
        t=self.t;o=t.renew(key_mode='reuse');self.assertEqual(t.apply(o)['state'],'SUCCEEDED');before=t.status()
        t.normal.revoke_set(t.lid,Revoke(reason='superseded'));s=t.status();self.assertEqual(s['effective_health'],'CONFIRMED');self.assertFalse(s['validity'][o['result_id']]['key_compromised']);self.assertEqual(s['observed_snapshot_sha256'],before['observed_snapshot_sha256'])

    def test_p03_clock_invalidated_before_apply_commit(self):
        t=self.t;clock=self.clock();o=t.renew(clock=clock,key_mode='new');orig=SimulatedTransport.deliver;seen=[]
        def interpose(transport,target,step):
            seen.append((step,self.separate_clock(clock)['trusted']));return orig(transport,target,step)
        with patch.object(SimulatedTransport,'deliver',interpose):r=t.apply(o)
        self.assertEqual(seen[0][1],0);self.assertEqual(r['state'],'UNKNOWN');self.assertEqual(t.get(TARGET+'/device')['device']['object_id'],t.lid)
        self.assertEqual(t.status(clock)['confirmed_id'],t.lid)
        g=LifecycleGateway(t.normal,enabled=True)
        with self.assertRaises(LabError) as e:SimulatedTransport(g._store).deliver(self.target,seen[0][0])
        self.assertEqual(e.exception.code,'LC_TIME_UNTRUSTED');self.assertEqual(t.get(TARGET+'/device')['device']['object_id'],t.lid)

    def test_p06_clock_invalidated_before_rollback_commit(self):
        t=self.t;o=t.renew(key_mode='new');self.assertEqual(t.apply(o)['state'],'SUCCEEDED');clock=self.clock();q={**t.pins(clock),'object_id':t.lid};orig=SimulatedTransport.deliver
        def interpose(transport,target,step):
            self.assertEqual(self.separate_clock(clock)['trusted'],0);return orig(transport,target,step)
        with patch.object(SimulatedTransport,'deliver',interpose):r=t.ok(t.post(TARGET+'/rollbacks',q,'rollback'))
        self.assertEqual(r['state'],'UNKNOWN');self.assertEqual(t.get(TARGET+'/device')['device']['object_id'],o['result_id']);self.assertEqual(t.status(clock)['confirmed_id'],o['result_id'])

    def test_clock_revision_changes_before_pending_rollback(self):
        t=self.t;clock=self.clock();o=t.renew(clock=clock,key_mode='new');r=t.apply(o,fault='AFTER_COMMIT');self.assertEqual(r['state'],'UNKNOWN');orig=SimulatedTransport.deliver
        def interpose(transport,target,step):
            self.assertEqual(self.separate_clock(clock,seconds=1,invalidate=False)['revision'],1);return orig(transport,target,step)
        with patch.object(SimulatedTransport,'deliver',interpose):r=t.ok(t.post('/operations/'+o['op_id']+'/rollback-pending',{'expected_op_revision':r['revision']},'pending'))
        self.assertIn(r['state'],('UNKNOWN','RECOVERY_REQUIRED'));self.assertEqual(t.get(TARGET+'/device')['device']['object_id'],o['result_id']);self.assertEqual(t.status(clock)['confirmed_id'],t.lid)

    def test_clock_advance_past_expiry_before_apply(self):
        t=self.t;clock=self.clock();o=t.renew(clock=clock,key_mode='new',validity_seconds=120);orig=SimulatedTransport.deliver
        def interpose(transport,target,step):
            self.separate_clock(clock,seconds=121,invalidate=False);return orig(transport,target,step)
        with patch.object(SimulatedTransport,'deliver',interpose):r=t.apply(o)
        self.assertEqual(r['state'],'UNKNOWN');self.assertEqual(t.get(TARGET+'/device')['device']['object_id'],t.lid)

    def test_p04_status_external_issuance_inside_step(self):
        t=self.t;r=t.start(t.scenario(t.recipe([{'action':'status','expect':{'confirmed':'INITIAL'}}]*2)));orig=LifecycleGateway.status;calls=[]
        def interpose(g,scope,target,clock_id=None):
            if target==self.target:
                calls.append(True)
                if len(calls)==2:t.normal.renew(t.lid,Renew(key_mode='new'))
            return orig(g,scope,target,clock_id)
        with patch.object(LifecycleGateway,'status',interpose):result=t.ok(t.advance(r,0))
        self.assert_unknown(result);self.assertEqual(t.ok(t.advance(r,0)),result);t.reopen();self.assertEqual(t.report(r),result)

    def test_external_revocation_after_renewal_receipt(self):
        t=self.t;r=t.start(t.scenario());orig=PublicLifecycle.target_action
        def interpose(public,action,kind,logical,req,key):
            result=orig(public,action,kind,logical,req,key)
            if action=='renew':t.normal.revoke_set(result['result_id'],Revoke(reason='superseded'))
            return result
        with patch.object(PublicLifecycle,'target_action',interpose):result=t.ok(t.advance(r,0))
        self.assert_unknown(result);self.assertEqual(len(t.get(TARGET+'/operations')['items']),1)

    def test_external_issuer_update_during_clock_step(self):
        t=self.t;clock=self.clock();r=t.start(t.scenario(t.recipe([{'action':'clock','seconds':1,'expect':{'health':'CONFIRMED'}},{'action':'renew','renewal':{'issuer_id':'ca-a'},'expect':{'state':'STAGED'}}])),clock=clock);orig=PublicLifecycle.clock_action
        def interpose(public,*args,**kwargs):
            result=orig(public,*args,**kwargs);t.normal.renew_issuer('lab','ca-a',IssuerRenew());return result
        with patch.object(PublicLifecycle,'clock_action',interpose):result=t.ok(t.advance(r,0,seconds=1))
        self.assert_unknown(result)

    def test_extra_clock_advance_during_clock_step(self):
        t=self.t;clock=self.clock();r=t.start(t.scenario(t.recipe([{'action':'clock','seconds':1,'expect':{'health':'CONFIRMED'}},{'action':'status','expect':{'health':'CONFIRMED'}}])),clock=clock);orig=PublicLifecycle.clock_action
        def interpose(public,*args,**kwargs):
            result=orig(public,*args,**kwargs);self.separate_clock(clock,seconds=2,invalidate=False,revision=1);return result
        with patch.object(PublicLifecycle,'clock_action',interpose):result=t.ok(t.advance(r,0,seconds=1))
        self.assert_unknown(result);self.assertEqual(t.get('/clocks/'+clock)['revision'],2)

    def test_external_policy_during_activate_after_receipt(self):
        t=self.t;r=t.start(t.scenario(t.recipe([{'action':'renew','renewal':{'issuer_id':'ca-a'},'expect':{'state':'STAGED'}},{'action':'activate','expect':{'state':'SUCCEEDED'}},{'action':'status','expect':{'confirmed':'LATEST'}}])));r=t.ok(t.advance(r,0));orig=PublicLifecycle.target_action
        def interpose(public,action,kind,logical,req,key):
            result=orig(public,action,kind,logical,req,key)
            if action=='activate':
                with ThreadPoolExecutor(max_workers=1) as pool:pool.submit(lambda:LifecycleGateway(t.normal,enabled=True).set_policy(self.user,self.target,Policy(threshold_seconds=30),'outside-policy')).result()
            return result
        with patch.object(PublicLifecycle,'target_action',interpose):result=t.ok(t.advance(r,1))
        self.assert_unknown(result,1);self.assertEqual(t.status()['policy']['threshold_seconds'],30)

    def test_same_actor_other_context_reconcile_is_not_step_event(self):
        t=self.t;r=t.start(t.scenario(t.recipe([{'action':'renew','renewal':{'issuer_id':'ca-a'},'expect':{'state':'STAGED'}},{'action':'activate','expect':{'state':'SUCCEEDED'}},{'action':'status','expect':{'confirmed':'LATEST'}}])));r=t.ok(t.advance(r,0));orig=SimulatedTransport.deliver
        def interpose(transport,target,step):
            result=orig(transport,target,step)
            def other():
                g=LifecycleGateway(t.normal,enabled=True);return g.reconcile_effect(self.user,'lab',step['op_id'])
            with ThreadPoolExecutor(max_workers=1) as pool:self.assertEqual(pool.submit(other).result()['state'],'SUCCEEDED')
            return result
        with patch.object(SimulatedTransport,'deliver',interpose):result=t.ok(t.advance(r,1))
        self.assert_unknown(result,1);self.assertEqual(t.status()['effective_health'],'CONFIRMED')

    def test_intentional_clock_invalidation_is_valid_negative_scenario(self):
        t=self.t;clock=self.clock();r=t.start(t.scenario(t.recipe([{'action':'clock','invalidate':True,'expect':{'health':'BLOCKED'}},{'action':'status','expect':{'health':'BLOCKED'}}])),clock=clock)
        r=t.ok(t.advance(r,0));self.assertEqual(r['steps'][0]['verdict'],'PASS',r);r=t.ok(t.advance(r,1));self.assertEqual(r['verdict'],'PASS',r)

    def test_issuer_scenario_selection_and_rollback_control(self):
        t=self.t;recipe=t.recipe([{'action':'renew','renewal':{'key_mode':'new'},'expect':{'state':'STAGED'}},{'action':'select-issuer','expect':{'state':'SUCCEEDED','confirmed':'LATEST'}},{'action':'rollback','expect':{'state':'ROLLED_BACK','confirmed':'INITIAL'}}],kind='issuer',logical='ca-a')
        sc=t.ok(t.post('/scenarios',recipe,'ca-scenario',ADMIN));r=t.ok(t.post('/scenarios/'+sc['scenario_id']+'/runs',t.pins(target=CA),'ca-run',ADMIN))
        for i in range(3):
            r=t.ok(t.advance(r,i,token=ADMIN));self.assertEqual(r['steps'][i]['verdict'],'PASS',r)
        self.assertEqual(r['verdict'],'PASS')

    def test_issuer_candidate_selected_before_compromise_cannot_activate(self):
        t=self.t;new=t.normal.renew_issuer('lab','ca-a',IssuerRenew(key_mode='reuse'))
        t.ok(t.post(CA+'/candidate',{**t.pins(target=CA),'object_id':new['id']},'stage-ca',ADMIN))
        t.normal.revoke_issuer('lab','ca-a',IssuerRevoke(reason='ca-compromise',issuer_generation_id=t.ca['issuer_generation_id']))
        t.fail_code(t.post(CA+'/select-issuer',{**t.pins(target=CA),'object_id':new['id']},'select-ca',ADMIN),'LC_KEY_COMPROMISED')
        self.assertEqual(t.status(target=CA)['confirmed_id'],t.cid)

    def test_pending_rollback_and_discard_control(self):
        t=self.t;steps=[{'action':'renew','renewal':{'issuer_id':'ca-a'},'expect':{'state':'STAGED'}},
            {'action':'discard','expect':{'state':'FAILED','confirmed':'INITIAL'}},
            {'action':'renew','renewal':{'issuer_id':'ca-a'},'expect':{'state':'STAGED'}},
            {'action':'activate','fault':'AFTER_COMMIT','expect':{'state':'UNKNOWN'}},
            {'action':'rollback-pending','expect':{'state':'ROLLED_BACK','confirmed':'INITIAL'}}]
        r=t.start(t.scenario(t.recipe(steps)))
        for i in range(len(steps)):
            r=t.ok(t.advance(r,i));self.assertEqual(r['steps'][i]['verdict'],'PASS',r)
        self.assertEqual(r['verdict'],'PASS')

    def test_retry_control_with_real_temporary_ca_failure(self):
        t=self.t;from x509_provisioning_lab.v2.service import Secrets
        t.ok(t.c.put(fixture.PREFIX+TARGET+'/policy',json={'retry_delay_seconds':1},headers=t.headers(key='retry-policy')))
        r=t.start(t.scenario(t.recipe([{'action':'renew','renewal':{'issuer_id':'ca-a'},'expect':{'state':'RETRY_WAIT'}},{'action':'retry','expect':{'state':'STAGED'}}])))
        original=t.normal.secrets;t.normal.secrets=Secrets(original.root,b'incorrect-fixture-password',original.leaf)
        try:r=t.ok(t.advance(r,0));self.assertEqual(r['steps'][0]['verdict'],'PASS',r)
        finally:t.normal.secrets=original
        time.sleep(1.1)
        r=t.ok(t.advance(r,1));self.assertEqual(r['verdict'],'PASS',r)

    def test_external_generation_after_mutating_step_receipt(self):
        t=self.t;r=t.start(t.scenario());orig=PublicLifecycle.target_action
        def interpose(public,action,kind,logical,req,key):
            result=orig(public,action,kind,logical,req,key)
            if action=='renew':t.normal.renew(result['result_id'],Renew(key_mode='new'))
            return result
        with patch.object(PublicLifecycle,'target_action',interpose):result=t.ok(t.advance(r,0))
        self.assert_unknown(result);self.assertEqual(len(t.get(TARGET+'/operations')['items']),1)
