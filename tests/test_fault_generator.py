"""WS-02 core engine: real cryptography and independent fixture observations."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import timedelta
import json
from pathlib import Path
import shutil
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.x509.oid import ExtensionOID as OID, ExtendedKeyUsageOID as EKU
from x509_provisioning_lab.v2 import pki
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.models import LabCreate, RootCreate, IssuerCreate, IssuerRenew, Issue, Renew, Revoke, IssuerRevoke, Verify
from x509_provisioning_lab.v2.service import Service, Secrets
from x509_provisioning_lab.v2.store import Store, digest
from x509_provisioning_lab.fault.catalog import CORE_FAULTS, ADVANCED_FAULTS
from x509_provisioning_lab.fault.models import Scenario
from x509_provisioning_lab.fault.scope import FaultScope
from x509_provisioning_lab.fault.service import FaultService
from x509_provisioning_lab.fault.snapshot import capture
from x509_provisioning_lab.fault.generator import generate
from x509_provisioning_lab.fault.inspector import inspect, overlay_denies
from x509_provisioning_lab.fault import service as fs_module

# Disposable temporary credentials only.
PW=Secrets(b'ws02-root-test-only-123',b'ws02-issuer-test-only-123',b'ws02-leaf-test-only-123')
OP=FaultScope('operator',labs=frozenset({'lab','direct'}),fault_access=True)
PRIVATE=FaultScope('exporter',labs=frozenset({'lab','direct'}),fault_access=True,private_export=True)
ADMIN=FaultScope('admin',admin=True,private_export=True)
OTHER=FaultScope('other',labs=frozenset({'other'}),fault_access=True)

def parse(data,fmt):return (x509.load_pem_x509_certificate if fmt=='pem' else x509.load_der_x509_certificate)(data)
def pub(c):return pki.public_der(c.public_key())
def at(c,t):return c.not_valid_before_utc<=t<=c.not_valid_after_utc

class CoreFaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='x509-ws02-');self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name);self.artifacts=self.base/'artifacts';self.artifacts.mkdir()
        self.normal=Store(self.artifacts/'v2-repository');self.n=Service(self.normal,PW)
        self.n.create_lab(LabCreate(lab_id='lab'));self.root=self.n.create_root('lab',RootCreate(backdate_seconds=3600))
        self.a=self.n.create_issuer('lab',IssuerCreate(issuer_id='ca-a',backdate_seconds=3600))
        self.b=self.n.create_issuer('lab',IssuerCreate(issuer_id='ca-b',backdate_seconds=3600))
        self.dut=self.n.issue('lab',Issue(subject_id='dut',issuer_id='ca-a',kind='dut',backdate_seconds=600))
        self.peer=self.n.issue('lab',Issue(subject_id='peer',issuer_id='ca-b',kind='peer',role='server',san=[{'type':'DNS','value':'peer.lab.test'},{'type':'IP','value':'127.0.0.1'}],backdate_seconds=600))
        self.s=FaultService.open(self.normal,self.artifacts,enabled=True,secrets=PW)
        self.t=pki.now()
    def err(self,code,fn,*args,**kwargs):
        with self.assertRaises(LabError) as cm:fn(*args,**kwargs)
        self.assertEqual(cm.exception.code,code,str(cm.exception));return cm.exception
    def scenario(self,f,side='peer',fmt='pem',lab='lab',**kw):
        p={'name':'core fault','dut_set_id':self.dut['certificate_set_id'],'peer_set_id':self.peer['certificate_set_id'],'target':side,'fault_type':f,'artifact_format':fmt,'reference_time':{'mode':'fixed','at':pki.iso(self.t)}}
        if f=='wrong_intermediate':p['parameters']={'replacement_issuer_object_id':(self.a if side=='peer' else self.b)['id']}
        if f=='wrong_eku':p['parameters']={'verify_purpose':'server' if side=='peer' else 'client'}
        if f=='san_mismatch':p['reference_identity']={'type':'DNS','value':'peer.lab.test'} if side=='peer' else {'type':'URI','value':'urn:x509lab:test:subject:dut'}
        p.update(kw);return self.s.create_scenario(OP,lab,p)
    def run_case(self,f,side='peer',fmt='pem',lab='lab',**kw):
        sc=self.scenario(f,side,fmt,lab,**kw);m=self.s.run_scenario(OP,lab,sc['scenario_id']);self.assertEqual(m['status'],'FIXTURE_READY');self.assertFalse(m['inspection']['dut_test_performed']);self.assertEqual(self.s.inspect_run(OP,lab,m['fault_run_id']),m['inspection']);return sc,m
    def files(self,m,side='peer'):
        return self.s.public_artifacts(OP,m['lab_id'],m['fault_run_id'],side)
    def orig(self,side):
        with self.normal.transaction() as tx:return tx.files(tx.record((self.dut if side=='dut' else self.peer)['certificate_set_id']))
    def baseline(self):
        with closing(sqlite3.connect(self.normal.db)) as c:
            rows={t:c.execute('SELECT * FROM '+t+' ORDER BY rowid').fetchall() for t in ('labs','objects','idempotency','audit')};ver=c.execute('PRAGMA user_version').fetchone()[0]
        return ver,rows,{p.relative_to(self.normal.objects).as_posix():digest(p.read_bytes()) for p in self.normal.objects.rglob('*') if p.is_file()}
    def counts(self):
        with closing(sqlite3.connect(self.s.store.db)) as c:return tuple(c.execute('SELECT count(*) FROM '+t).fetchone()[0] for t in ('scenarios','runs','idempotency','audit'))
    def normal_side(self,m,side):
        f=self.files(m,side);orig=self.orig(side);fmt=m['artifact_format']
        for dest,source in [('leaf.cert','leaf.cert.pem'),('intermediate.cert','intermediate.cert.pem'),('trust-anchor','root.cert.pem')]:
            if source in orig:self.assertEqual(f[dest+'.'+fmt],orig[source] if fmt=='pem' else parse(orig[source],'pem').public_bytes(ser.Encoding.DER))
        self.assertEqual(set(m['key_plan'][side]),{'kind','source_set_id'});self.assertEqual(m['key_plan'][side]['source_set_id'],(self.dut if side=='dut' else self.peer)['certificate_set_id'])
    def oracle(self,m,side,*,purpose=None,host=None,success=False):
        if not shutil.which('openssl'):self.skipTest('OpenSSL CLI unavailable')
        f=self.files(m,side);fmt=m['artifact_format'];other='dut' if side=='peer' else 'peer';trust=self.files(m,other)['trust-anchor.'+fmt]
        with tempfile.TemporaryDirectory(dir=self.base) as tmp:
            d=Path(tmp);(d/'root.pem').write_bytes(parse(trust,fmt).public_bytes(ser.Encoding.PEM));(d/'leaf.pem').write_bytes(parse(f['leaf.cert.'+fmt],fmt).public_bytes(ser.Encoding.PEM))
            t=int(self.t.timestamp());args=['openssl','verify','-x509_strict','-attime',str(t),'-CAfile',str(d/'root.pem'),'-no-CApath']
            if 'intermediate.cert.'+fmt in f:
                (d/'issuer.pem').write_bytes(parse(f['intermediate.cert.'+fmt],fmt).public_bytes(ser.Encoding.PEM));args+=['-untrusted',str(d/'issuer.pem')]
            if purpose:args+=['-purpose',purpose]
            if host:args+=['-verify_hostname',host]
            p=subprocess.run(args+[str(d/'leaf.pem')],capture_output=True,text=True,timeout=10)
            self.assertEqual(p.returncode==0,success,p.stdout+p.stderr);return p.stderr
    def test_01_all_core_profiles_both_targets_and_formats(self):
        before=self.baseline();seen=set()
        for f in sorted(CORE_FAULTS):
            for side in ('dut','peer'):
                for fmt in (('pem',) if f=='corrupt_leaf_pem' else ('der',) if f=='corrupt_leaf_der' else ('pem','der')):
                    with self.subTest(f=f,side=side,fmt=fmt):
                        _,m=self.run_case(f,side,fmt);seen.add(f)
                        self.normal_side(m,'dut' if side=='peer' else 'peer')
                        self.assertEqual(m['reference_at'],pki.iso(self.t));self.assertEqual(m['artifact_format'],fmt)
                        files=self.files(m,side);self.assertFalse(any('key' in n or 'evidence' in n for n in files));self.assertFalse(any('key' in n or 'evidence' in n for n in m['artifact_sha256']))
        self.assertEqual(seen,CORE_FAULTS);self.assertEqual(self.baseline(),before);self.assertEqual(self.s.readiness(ADMIN)['status'],'OK')
    def test_02_leaf_time_windows_and_openssl(self):
        for f in ('expired_leaf','future_leaf'):
            for side in ('dut','peer'):
                with self.subTest(f=f,side=side):
                    _,m=self.run_case(f,side,parameters={'offset_seconds':5});data=self.files(m,side);c=parse(data['leaf.cert.pem'],'pem');i=parse(data['intermediate.cert.pem'],'pem');old=parse(self.orig(side)['leaf.cert.pem'],'pem');self.assertEqual(pub(c),pub(old));self.assertNotEqual(c.serial_number,old.serial_number);self.assertTrue(at(i,self.t));self.assertFalse(at(c,self.t));c.verify_directly_issued_by(i)
                    self.assertIn('expired' if f=='expired_leaf' else 'not yet valid',self.oracle(m,side).lower())
    def test_03_shadow_intermediate_time(self):
        for f in ('expired_intermediate','future_intermediate'):
            _,m=self.run_case(f,parameters={'offset_seconds':7});d=self.files(m);c=parse(d['leaf.cert.pem'],'pem');i=parse(d['intermediate.cert.pem'],'pem');root=parse(d['trust-anchor.pem'],'pem');self.assertTrue(at(c,self.t));self.assertFalse(at(i,self.t));self.assertTrue(at(root,self.t));i.verify_directly_issued_by(root);c.verify_directly_issued_by(i);self.assertEqual(pub(c),pub(parse(self.orig('peer')['leaf.cert.pem'],'pem')));self.assertNotEqual(pub(i),pub(parse(self.orig('peer')['intermediate.cert.pem'],'pem')))
            self.assertIn('expired' if f=='expired_intermediate' else 'not yet valid',self.oracle(m,'peer').lower())
    def test_04_missing_intermediate_and_wrong_intermediate(self):
        for f in ('missing_intermediate','wrong_intermediate'):
            _,m=self.run_case(f);data=self.files(m);self.assertEqual(data['leaf.cert.pem'],self.orig('peer')['leaf.cert.pem']);self.assertNotIn(self.orig('peer')['intermediate.cert.pem'],data.values());self.assertNotIn(self.orig('peer')['intermediate.cert.pem'],data['certificate-chain.pem']);self.oracle(m,'peer')
            if f=='wrong_intermediate':self.assertEqual(data['intermediate.cert.pem'],self.orig('dut')['intermediate.cert.pem'])
            else:self.assertEqual(set(data),{'leaf.cert.pem','certificate-chain.pem','trust-anchor.pem'})
    def test_05_wrong_root_evidence_not_distributed(self):
        _,m=self.run_case('wrong_root');d=self.files(m);self.assertEqual(d['trust-anchor.pem'],self.orig('peer')['root.cert.pem']);self.oracle(m,'peer')
        with self.s.store.transaction() as tx:_,allfiles=tx.run('lab',m['fault_run_id'])
        foreign=parse(allfiles['peer.evidence-root.cert.pem'],'pem');issuer=parse(d['intermediate.cert.pem'],'pem');leaf=parse(d['leaf.cert.pem'],'pem');foreign.verify_directly_issued_by(foreign);issuer.verify_directly_issued_by(foreign);leaf.verify_directly_issued_by(issuer);self.assertNotEqual(pub(foreign),pub(parse(d['trust-anchor.pem'],'pem')));self.assertNotIn(allfiles['peer.evidence-root.cert.pem'],d.values());self.assertFalse(any('evidence' in n for n in m['artifact_sha256']))
    def test_06_key_material_permissions_and_mismatch(self):
        for fmt in ('pem','der'):
            _,m=self.run_case('wrong_leaf_key',fmt=fmt);id=m['fault_run_id'];self.err('FORBIDDEN',self.s._private_key_bytes,OP,'lab',id,'peer');self.err('NOT_FOUND',self.s._private_key_bytes,OTHER,'lab',id,'peer');loader=ser.load_pem_private_key if fmt=='pem' else ser.load_der_private_key
            bad=self.s._private_key_bytes(PRIVATE,'lab',id,'peer');good=self.s._private_key_bytes(PRIVATE,'lab',id,'dut');self.assertNotEqual(pki.public_der(loader(bad,PW.leaf).public_key()),pub(parse(self.files(m)['leaf.cert.'+fmt],fmt)));self.assertEqual(pki.public_der(loader(good,PW.leaf).public_key()),pub(parse(self.files(m,'dut')['leaf.cert.'+fmt],fmt)))
            with self.assertRaises(TypeError):loader(bad,None)
    def test_07_wrong_ku_and_eku(self):
        for side in ('dut','peer'):
            _,m=self.run_case('wrong_ku',side);d=self.files(m,side);c=parse(d['leaf.cert.pem'],'pem');self.assertFalse(c.extensions.get_extension_for_oid(OID.KEY_USAGE).value.digital_signature);self.assertTrue(c.extensions.get_extension_for_oid(OID.KEY_USAGE).value.key_agreement);self.assertEqual(c.extensions.get_extension_for_oid(OID.SUBJECT_ALTERNATIVE_NAME),parse(self.orig(side)['leaf.cert.pem'],'pem').extensions.get_extension_for_oid(OID.SUBJECT_ALTERNATIVE_NAME));self.err('CERT_POLICY_MISMATCH',pki.validate_cert,c,parse(d['intermediate.cert.pem'],'pem'),self.t,role='server' if side=='peer' else 'client',sans=list(c.extensions.get_extension_for_oid(OID.SUBJECT_ALTERNATIVE_NAME).value))
            _,m=self.run_case('wrong_eku',side);self.oracle(m,side,purpose='sslserver' if side=='peer' else 'sslclient');c=parse(self.files(m,side)['leaf.cert.pem'],'pem');self.assertEqual(list(c.extensions.get_extension_for_oid(OID.EXTENDED_KEY_USAGE).value),[EKU.CLIENT_AUTH if side=='peer' else EKU.SERVER_AUTH])
    def test_08_dual_role_eku(self):
        d=self.n.issue('lab',Issue(subject_id='dual',issuer_id='ca-b',role='dual',san=[{'type':'DNS','value':'dual.lab.test'},{'type':'URI','value':'urn:dual:test'}],backdate_seconds=600));self.peer=d
        for purpose in ('client','server'):
            _,m=self.run_case('wrong_eku',parameters={'verify_purpose':purpose});self.oracle(m,'peer',purpose='ssl'+purpose)
    def test_09_san_mismatch_dns_uri_ip(self):
        for side,rid in [('peer',{'type':'DNS','value':'peer.lab.test'}),('peer',{'type':'IP','value':'127.0.0.1'}),('dut',{'type':'URI','value':'urn:x509lab:test:subject:dut'})]:
            _,m=self.run_case('san_mismatch',side,reference_identity=rid);c=parse(self.files(m,side)['leaf.cert.pem'],'pem');names=pki.san_json(list(c.extensions.get_extension_for_oid(OID.SUBJECT_ALTERNATIVE_NAME).value));self.assertNotIn(rid,names);self.assertEqual(pub(c),pub(parse(self.orig(side)['leaf.cert.pem'],'pem')));self.oracle(m,side,success=True)
            if rid['type']=='DNS':self.oracle(m,side,purpose='sslserver',host=rid['value'])
    def test_10_invalid_san_signed_but_normal_profile_rejects(self):
        for variant in ('malformed_uri','empty_extension'):
            _,m=self.run_case('invalid_san',parameters={'variant':variant});f=self.files(m);c=parse(f['leaf.cert.pem'],'pem');i=parse(f['intermediate.cert.pem'],'pem');c.verify_directly_issued_by(i);names=list(c.extensions.get_extension_for_oid(OID.SUBJECT_ALTERNATIVE_NAME).value)
            self.err('INVALID_SAN',lambda:pki.validate_role('server',pki.sans_to_x509(pki.san_json(names))))
            if variant=='malformed_uri':self.assertIn(x509.DNSName('peer.lab.test'),names)
            else:self.assertEqual(names,[])
    def test_11_overlays_only_target(self):
        before=self.baseline()
        for f in ('leaf_revoked_overlay','issuer_revoked_overlay'):
            _,m=self.run_case(f);target=self.files(m);other=self.files(m,'dut');d=json.loads(target['overlay.json']);certs=lambda x:[parse(x[n],'pem') for n in ('leaf.cert.pem','intermediate.cert.pem','trust-anchor.pem')];self.assertTrue(overlay_denies(certs(target),d));self.assertFalse(overlay_denies(certs(other),d));self.oracle(m,'peer',success=True);self.oracle(m,'dut',success=True)
        self.assertEqual(self.baseline(),before);self.assertEqual(self.n.verify(self.peer['certificate_set_id'],Verify())['status'],'VALID_LAB')
    def test_12_malformed_missing_and_corrupt_key(self):
        for f,fmt in [('corrupt_leaf_pem','pem'),('corrupt_leaf_der','der'),('missing_leaf','pem'),('missing_leaf','der')]:
            _,m=self.run_case(f,fmt=fmt);data=self.files(m);name='leaf.cert.'+fmt
            if f=='missing_leaf':self.assertNotIn(name,data);self.assertEqual(m['presented_chain']['peer'],[])
            else:
                with self.assertRaises(ValueError):parse(data[name],fmt)
            self.assertNotIn('certificate-chain.pem',data);self.assertNotIn(self.orig('peer')['leaf.cert.pem'],data.values())
        for fmt in ('pem','der'):
            _,m=self.run_case('corrupt_leaf_key',fmt=fmt);self.err('FORBIDDEN',self.s._private_key_bytes,OP,'lab',m['fault_run_id'],'peer');raw=self.s._private_key_bytes(PRIVATE,'lab',m['fault_run_id'],'peer');loader=ser.load_pem_private_key if fmt=='pem' else ser.load_der_private_key
            with self.assertRaises(ValueError):loader(raw,None)
    def test_13_fixed_generation_after_renewal_and_replay_after_revocation(self):
        sc=self.scenario('wrong_ku');first=self.s.run_scenario(OP,'lab',sc['scenario_id'],idem='one');self.n.renew_issuer('lab','ca-b',IssuerRenew());self.n.renew(self.peer['certificate_set_id'],Renew());second=self.s.run_scenario(OP,'lab',sc['scenario_id'],idem='two');self.assertEqual(first['sources'],second['sources']);self.assertNotEqual(first['fault_run_id'],second['fault_run_id']);self.assertNotEqual(self.files(first)['leaf.cert.pem'],self.files(second)['leaf.cert.pem']);self.n.revoke_set(self.peer['certificate_set_id'],Revoke());self.assertEqual(self.s.run_scenario(OP,'lab',sc['scenario_id'],idem='one'),first);self.assertEqual(self.s.inspect_run(OP,'lab',first['fault_run_id']),first['inspection'])
    def test_14_window_unavailable_no_partial_write(self):
        # At issuer start, expired Leaf cannot fit its parent.
        t=parse(self.orig('peer')['intermediate.cert.pem'],'pem').not_valid_before_utc
        # The original Leaf must also be valid at the reference time.
        t=max(t,parse(self.orig('peer')['leaf.cert.pem'],'pem').not_valid_before_utc,parse(self.orig('dut')['leaf.cert.pem'],'pem').not_valid_before_utc)
        sc=self.scenario('expired_leaf',parameters={'offset_seconds':86400},reference_time={'mode':'fixed','at':pki.iso(t)});before=self.counts();norm=self.baseline();self.err('FAULT_WINDOW_UNAVAILABLE',self.s.run_scenario,OP,'lab',sc['scenario_id'],idem='retry');self.assertEqual(before,self.counts());self.assertEqual(norm,self.baseline());self.assertEqual(list(self.s.store.objects.iterdir()),[])
    def test_15_invalid_baseline_and_locked_signer(self):
        sc=self.scenario('wrong_ku');locked=FaultService(self.normal,self.s.store,enabled=True);before=self.counts();self.err('CA_LOCKED',locked.run_scenario,OP,'lab',sc['scenario_id']);self.assertEqual(before,self.counts())
        bad=FaultService(self.normal,self.s.store,enabled=True,secrets=Secrets(PW.root,b'wrong-ca-secret-123',PW.leaf));self.err('KEY_UNLOCK_FAILED',bad.run_scenario,OP,'lab',sc['scenario_id']);self.assertEqual(before,self.counts())
        self.n.revoke_issuer('lab','ca-b',IssuerRevoke(issuer_generation_id=self.b['issuer_generation_id']));self.err('BASELINE_NOT_VALID',self.s.run_scenario,OP,'lab',sc['scenario_id']);self.assertEqual(before,self.counts())
    def test_16_no_key_unlock_when_unnecessary(self):
        locked=FaultService(self.normal,self.s.store,enabled=True)
        for f in ('missing_leaf','wrong_root','missing_intermediate','leaf_revoked_overlay','corrupt_leaf_key'):
            sc=self.scenario(f);self.assertEqual(locked.run_scenario(OP,'lab',sc['scenario_id'])['status'],'FIXTURE_READY')
        sc=self.scenario('wrong_leaf_key');self.err('LEAF_KEY_LOCKED',locked.run_scenario,OP,'lab',sc['scenario_id'])
        root_locked=FaultService(self.normal,self.s.store,enabled=True,secrets=Secrets(None,PW.intermediate,None));sc=self.scenario('wrong_ku');self.assertEqual(root_locked.run_scenario(OP,'lab',sc['scenario_id'])['status'],'FIXTURE_READY');sc=self.scenario('expired_intermediate');self.err('CA_LOCKED',root_locked.run_scenario,OP,'lab',sc['scenario_id'])
    def test_17_external_csr_spki_and_no_key_export(self):
        key=pki.new_key();csr=pki.make_csr(key,pki.subject_name('external'),[x509.DNSName('external.lab.test')]);self.peer=self.n.issue('lab',Issue(subject_id='external',issuer_id='ca-b',role='server',key_source='csr',csr_pem=csr.public_bytes(ser.Encoding.PEM).decode(),backdate_seconds=600));_,m=self.run_case('expired_leaf');c=parse(self.files(m)['leaf.cert.pem'],'pem');self.assertEqual(pub(c),pki.public_der(key.public_key()));self.assertEqual(m['key_plan']['peer']['kind'],'external');self.err('KEY_NOT_AVAILABLE',self.s._private_key_bytes,PRIVATE,'lab',m['fault_run_id'],'peer');self.err('FAULT_NOT_APPLICABLE',self.scenario,'wrong_leaf_key')
    def test_18_direct_mode(self):
        self.n.create_lab(LabCreate(lab_id='direct',hierarchy='direct'));self.n.create_root('direct',RootCreate(backdate_seconds=3600));self.dut=self.n.issue('direct',Issue(subject_id='dut',issuer_id='root',backdate_seconds=600));self.peer=self.n.issue('direct',Issue(subject_id='peer',issuer_id='root',role='server',san=[{'type':'DNS','value':'peer.lab.test'}],backdate_seconds=600));self.t=pki.now()
        for f in sorted(CORE_FAULTS-{'expired_intermediate','future_intermediate','missing_intermediate','wrong_intermediate','issuer_revoked_overlay'}):
            with self.subTest(f=f):
                _,m=self.run_case(f,lab='direct',fmt='der' if f=='corrupt_leaf_der' else 'pem');self.assertNotIn('intermediate.cert.pem',self.files(m));self.assertNotIn('intermediate.cert.der',self.files(m));self.normal_side(m,'dut')
        for f in ('expired_intermediate','future_intermediate','missing_intermediate','issuer_revoked_overlay'):self.err('FAULT_NOT_APPLICABLE',self.scenario,f,lab='direct')
    def test_19_advanced_catalog_executable(self):
        # WS-03 supersedes the former WS-02 PLANNED assertion; retain the
        # same recipes and require a published, independently inspected run.
        for f in sorted(ADVANCED_FAULTS-{'mixed_generation'}):
            self.run_case(f)
        new=self.n.renew(self.peer['certificate_set_id'],Renew());self.run_case('mixed_generation',parameters={'replacement_set_id':new['certificate_set_id'],'component':'key'});self.assertEqual(self.counts()[1],6)
    def test_20_inspector_rejects_bad_generator_outputs(self):
        for f in ('wrong_ku','missing_leaf','wrong_root','expired_intermediate','leaf_revoked_overlay','wrong_leaf_key'):
            with self.subTest(f=f):
                sc=Scenario.model_validate(self.scenario(f));snap=capture(self.normal,PW,sc);candidate=generate(sc,snap,PW);self.assertEqual(inspect(sc,snap,candidate.files,candidate,PW).status,'INTENDED_FAULT_CONFIRMED')
                # Tamper with the non-target side while leaving its manifest intact.
                data=dict(candidate.files);data['dut.leaf.cert.pem']=self.orig('peer')['leaf.cert.pem'];self.err('FAULT_INSPECTION_FAILED',inspect,sc,snap,data,candidate,PW)
                # A generator claiming the same fault but returning a normal Leaf is rejected.
                if f in ('wrong_ku','expired_intermediate','wrong_root'):
                    data=dict(candidate.files);data['peer.leaf.cert.pem']=self.orig('peer')['leaf.cert.pem'];data['peer.certificate-chain.pem']=data['peer.leaf.cert.pem']+data['peer.intermediate.cert.pem'];self.err('FAULT_INSPECTION_FAILED',inspect,sc,snap,data,candidate,PW)
    def test_21_inspection_failure_prevents_commit_and_releases_slot(self):
        sc=self.scenario('wrong_ku');before=self.counts()
        with patch.object(fs_module,'inspect',side_effect=LabError('FAULT_INSPECTION_FAILED','test oracle rejected',409)):self.err('FAULT_INSPECTION_FAILED',self.s.run_scenario,OP,'lab',sc['scenario_id'],idem='retry')
        self.assertEqual(before,self.counts());self.assertEqual(list(self.s.store.objects.iterdir()),[]);self.assertEqual(self.s.run_scenario(OP,'lab',sc['scenario_id'],idem='retry')['status'],'FIXTURE_READY')
    def test_22_concurrency_and_busy(self):
        sc=self.scenario('wrong_leaf_key');sid=sc['scenario_id'];before=self.counts()
        def call(_):
            try:return self.s.run_scenario(OP,'lab',sid,idem='parallel')['fault_run_id']
            except LabError as e:self.assertEqual(e.code,'FAULT_BUSY');return None
        with ThreadPoolExecutor(max_workers=6) as ex:results=list(ex.map(call,range(6)))
        final=self.s.run_scenario(OP,'lab',sid,idem='parallel')['fault_run_id'];self.assertEqual({x for x in results if x},{final});self.assertEqual(self.counts(),(before[0],before[1]+1,before[2]+1,before[3]+1));self.assertEqual(len(list(self.s.store.objects.iterdir())),1)
        # Force two occupied slots independently of thread scheduling.
        sc2=self.scenario('missing_leaf');slots=fs_module._GENERATION_SLOTS;self.assertTrue(slots.acquire(False));self.assertTrue(slots.acquire(False))
        try:self.err('FAULT_BUSY',self.s.run_scenario,OP,'lab',sc2['scenario_id'])
        finally:slots.release();slots.release()
    def test_23_historical_run_survives_source_loss_but_inspection_reports(self):
        sc=self.scenario('missing_intermediate');m=self.s.run_scenario(OP,'lab',sc['scenario_id'],idem='one');d=self.files(m);p=self.normal.objects/self.peer['certificate_set_id']/'leaf.cert.pem';p.unlink();self.assertEqual(self.s.run_scenario(OP,'lab',sc['scenario_id'],idem='one'),m);self.assertEqual(self.files(m),d);self.err('BASELINE_NOT_VALID',self.s.inspect_run,OP,'lab',m['fault_run_id']);self.err('KEY_NOT_AVAILABLE',self.s._private_key_bytes,PRIVATE,'lab',m['fault_run_id'],'peer')
    def test_24_post_publication_corruption_not_expected_fault(self):
        sc=self.scenario('corrupt_leaf_der',fmt='der');m=self.s.run_scenario(OP,'lab',sc['scenario_id'],idem='once');id=m['fault_run_id'];p=self.s.store.objects/id/'peer.leaf.cert.der';p.write_bytes(b'changed corruption');self.err('FAULT_ARTIFACT_CORRUPT',self.s.run_scenario,OP,'lab',sc['scenario_id'],idem='once');self.err('FAULT_ARTIFACT_CORRUPT',self.s.inspect_run,OP,'lab',id)
    def test_25_authorization_and_untrusted_parameters(self):
        sc=self.scenario('wrong_ku');sid=sc['scenario_id'];self.err('NOT_FOUND',self.s.run_scenario,OTHER,'lab',sid);self.err('UNAUTHORIZED',self.s.run_scenario,None,'lab',sid);self.err('INVALID_REQUEST',self.s.run_scenario,OP,'lab',sid,{'raw_bytes':'bad'});disabled=FaultService(self.normal,self.s.store);self.err('FAULT_MODE_DISABLED',disabled.run_scenario,OP,'lab',sid);self.assertEqual(self.counts()[1],0)
    def test_26_real_mtls_control_and_wrong_key_load(self):
        # Overlay leaves the signed chain/key intact; native TLS does not know the overlay.
        _,m=self.run_case('leaf_revoked_overlay');contexts={}
        for side in ('dut','peer'):
            f=self.files(m,side);d=self.base/side;d.mkdir();chain=d/'chain.pem';key=d/'key.pem';root=d/'root.pem';chain.write_bytes(f['certificate-chain.pem']);key.write_bytes(self.s._private_key_bytes(PRIVATE,'lab',m['fault_run_id'],side));root.write_bytes(f['trust-anchor.pem']);ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT if side=='dut' else ssl.PROTOCOL_TLS_SERVER);ctx.load_verify_locations(cafile=str(root));ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_cert_chain(str(chain),str(key),password=PW.leaf);contexts[side]=ctx
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0));listener.listen();listener.settimeout(5)
            def server():
                raw,_=listener.accept();raw.settimeout(5)
                with contexts['peer'].wrap_socket(raw,server_side=True) as s:self.assertEqual(s.recv(4),b'ping');s.sendall(b'pong')
            with ThreadPoolExecutor(max_workers=1) as ex:
                task=ex.submit(server)
                with socket.create_connection(listener.getsockname(),timeout=5) as raw:
                    with contexts['dut'].wrap_socket(raw,server_hostname='peer.lab.test') as s:s.sendall(b'ping');self.assertEqual(s.recv(4),b'pong')
                task.result(timeout=10)
        _,m=self.run_case('wrong_leaf_key');d=self.files(m);chain=self.base/'wrong-chain.pem';key=self.base/'wrong-key.pem';chain.write_bytes(d['certificate-chain.pem']);key.write_bytes(self.s._private_key_bytes(PRIVATE,'lab',m['fault_run_id'],'peer'))
        with self.assertRaises(ssl.SSLError):ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(chain),str(key),password=PW.leaf)
    def test_27_reference_time_and_outdated_baseline(self):
        sc=self.scenario('future_leaf',reference_time={'mode':'run_time'},parameters={'offset_seconds':1});a=self.s.run_scenario(OP,'lab',sc['scenario_id']);b=self.s.run_scenario(OP,'lab',sc['scenario_id']);self.assertEqual(a['reference_at'],a['snapshot_at']);self.assertEqual(b['reference_at'],b['snapshot_at']);self.assertNotEqual(a['fault_run_id'],b['fault_run_id']);self.assertNotEqual(self.files(a)['leaf.cert.pem'],self.files(b)['leaf.cert.pem'])
        t=parse(self.orig('peer')['leaf.cert.pem'],'pem').not_valid_after_utc+timedelta(seconds=1);sc=self.scenario('missing_leaf',reference_time={'mode':'fixed','at':pki.iso(t)});before=self.counts();self.err('BASELINE_NOT_VALID',self.s.run_scenario,OP,'lab',sc['scenario_id']);self.assertEqual(before,self.counts())
    def test_28_time_arithmetic_outside_x509_range(self):
        from datetime import datetime,timezone
        from x509_provisioning_lab.fault.generator import interval
        for t,a,b in [(datetime(1950,1,1,tzinfo=timezone.utc),-2,-1),(datetime.max.replace(tzinfo=timezone.utc),1,2),(datetime.min.replace(tzinfo=timezone.utc),-3,-1)]:
            self.err('FAULT_WINDOW_UNAVAILABLE',interval,t,60,a,b)
    def test_29_inspector_rejects_other_malformed_bytes_and_overlay_metadata(self):
        for f in ('corrupt_leaf_pem','leaf_revoked_overlay'):
            sc=Scenario.model_validate(self.scenario(f));snap=capture(self.normal,PW,sc);c=generate(sc,snap,PW);data=dict(c.files)
            if f=='corrupt_leaf_pem':data['peer.leaf.cert.pem']=b'other invalid bytes'
            else:data['peer.overlay.json']=data['peer.overlay.json']+b' '
            self.err('FAULT_INSPECTION_FAILED',inspect,sc,snap,data,c,PW)
    def test_30_invalid_san_full_capacity_retains_other_identities(self):
        names=[{'type':'DNS','value':f'host{i}.lab.test'} for i in range(32)]
        self.peer=self.n.issue('lab',Issue(subject_id='many-san',issuer_id='ca-b',role='server',san=names,backdate_seconds=600));_,m=self.run_case('invalid_san');c=parse(self.files(m)['leaf.cert.pem'],'pem');actual=pki.san_json(list(c.extensions.get_extension_for_oid(OID.SUBJECT_ALTERNATIVE_NAME).value));self.assertEqual(actual[:-1],names[:-1]);self.assertEqual(actual[-1],{'type':'URI','value':'urn:x509lab:fault:%ZZ'});self.assertEqual(len(actual),32)
