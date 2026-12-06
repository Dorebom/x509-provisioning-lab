"""WS-03 acceptance and negative tests. External oracle independent of Inspector."""
import copy
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import ExtensionOID as OID
import test_fault_generator as core
from x509_provisioning_lab.fault.catalog import ADVANCED_FAULTS, IMPLEMENTED_FAULTS, catalog
from x509_provisioning_lab.fault.models import Scenario
from x509_provisioning_lab.fault.snapshot import capture
from x509_provisioning_lab.fault.generator import generate
from x509_provisioning_lab.fault.inspector import inspect
from x509_provisioning_lab.fault.service import FaultService
from x509_provisioning_lab.v2 import pki
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.models import LabCreate, RootCreate, Issue, Renew, IssuerRenew, IssuerRevoke
from x509_provisioning_lab.v2.service import Secrets

PW,OP,PRIVATE,ADMIN=core.PW,core.OP,core.PRIVATE,core.ADMIN
parse,pub,at=core.parse,core.pub,core.at
UNKNOWN_OID=x509.ObjectIdentifier('1.3.6.1.4.1.32473.1.1')

def other(side):return 'dut' if side=='peer' else 'peer'
def dates(cert):return cert.not_valid_before_utc,cert.not_valid_after_utc

class AdvancedFaultTests(unittest.TestCase):
    # Reuse only setup/helpers, not the existing test methods.
    setUp=core.CoreFaultTests.setUp
    err=core.CoreFaultTests.err
    scenario=core.CoreFaultTests.scenario
    run_case=core.CoreFaultTests.run_case
    files=core.CoreFaultTests.files
    orig=core.CoreFaultTests.orig
    baseline=core.CoreFaultTests.baseline
    counts=core.CoreFaultTests.counts
    normal_side=core.CoreFaultTests.normal_side

    def oracle(self,m,side,*,success=False,when=None,original_trust=False):
        if not shutil.which('openssl'):self.skipTest('OpenSSL CLI unavailable')
        fmt=m['artifact_format'];data=self.files(m,side);trust=self.files(m,other(side))['trust-anchor.'+fmt]
        if original_trust:trust=parse(self.orig(side)['root.cert.pem'],'pem').public_bytes(ser.Encoding.PEM);tfmt='pem'
        else:tfmt=fmt
        sequence=[n.removeprefix(side+'.') for n in m['presented_chain'][side]]
        with tempfile.TemporaryDirectory(dir=self.base) as tmp:
            d=Path(tmp);(d/'root.pem').write_bytes(parse(trust,tfmt).public_bytes(ser.Encoding.PEM));(d/'leaf.pem').write_bytes(parse(data[sequence[0]],fmt).public_bytes(ser.Encoding.PEM))
            args=['openssl','verify','-x509_strict','-attime',str(int((when or self.t).timestamp())),'-CAfile',str(d/'root.pem'),'-no-CApath','-no-CAstore']
            if len(sequence)>1:
                (d/'issuers.pem').write_bytes(b''.join(parse(data[n],fmt).public_bytes(ser.Encoding.PEM) for n in sequence[1:]));args+=['-untrusted',str(d/'issuers.pem')]
            args+=['-purpose','sslserver' if side=='peer' else 'sslclient']
            if side=='peer':args+=['-verify_hostname','peer.lab.test']
            result=subprocess.run(args+[str(d/'leaf.pem')],capture_output=True,text=True,timeout=10)
            self.assertEqual(result.returncode==0,success,result.stdout+result.stderr)
            return result.stdout+result.stderr

    def replacement(self,side,*,issuer_change=False,reuse=False):
        old=self.peer if side=='peer' else self.dut
        req=Renew(key_mode='reuse' if reuse else 'new',issuer_id=('ca-a' if side=='peer' else 'ca-b') if issuer_change else None,backdate_seconds=600)
        obj=self.n.renew(old['certificate_set_id'],req);self.t=pki.now();return obj

    def mixed_params(self,side,component,repl):
        return {'replacement_set_id':repl['certificate_set_id'],'component':component}

    def candidate(self,f,**kw):
        sc=Scenario.model_validate(self.scenario(f,**kw));snap=capture(self.normal,PW,sc);c=generate(sc,snap,PW);return sc,snap,c

    def test_01_all_advanced_profiles_both_sides_formats_nonmutation(self):
        replacements={side:self.replacement(side,issuer_change=True) for side in ('dut','peer')};self.t=pki.now();before=self.baseline();count=0
        for f in sorted(ADVANCED_FAULTS):
            for side in ('dut','peer'):
                for fmt in ('pem','der'):
                    for component in (('key','intermediate') if f=='mixed_generation' else (None,)):
                        with self.subTest(f=f,side=side,fmt=fmt,component=component):
                            kw={} if component is None else {'parameters':self.mixed_params(side,component,replacements[side])}
                            sc,m=self.run_case(f,side,fmt,**kw);count+=1
                            if f!='expired_root':self.normal_side(m,other(side))
                            else:
                                non=self.files(m,other(side));source=self.orig(other(side));self.assertEqual(parse(non['leaf.cert.'+fmt],fmt),parse(source['leaf.cert.pem'],'pem'));self.assertEqual(parse(non['intermediate.cert.'+fmt],fmt),parse(source['intermediate.cert.pem'],'pem'))
                            self.assertFalse(any('key' in n or 'evidence' in n for n in m['artifact_sha256']))
                            for s in ('dut','peer'):
                                self.assertFalse(any('key' in n or 'evidence' in n for n in self.files(m,s)))
        self.assertEqual(count,28);self.assertEqual(self.baseline(),before);self.assertEqual(self.s.readiness(ADMIN)['status'],'OK')
        self.assertEqual(len(IMPLEMENTED_FAULTS),24);self.assertTrue(all(x['implementation_status']=='IMPLEMENTED' for x in catalog()['entries']))

    def test_02_expired_root_exact_windows_and_trust_direction(self):
        for side in ('dut','peer'):
            d=timedelta(seconds=15);_,m=self.run_case('expired_root',side,parameters={'offset_seconds':15});f=self.files(m,side);v=self.files(m,other(side));r=parse(v['trust-anchor.pem'],'pem');i=parse(f['intermediate.cert.pem'],'pem');l=parse(f['leaf.cert.pem'],'pem')
            self.assertEqual(dates(r),(self.t-4*d,self.t-d));self.assertEqual(dates(i),(self.t-3*d,self.t+2*d));self.assertEqual(dates(l),(self.t-2*d,self.t+d));self.assertFalse(at(r,self.t));self.assertTrue(at(i,self.t) and at(l,self.t));r.verify_directly_issued_by(r);i.verify_directly_issued_by(r);l.verify_directly_issued_by(i)
            self.assertEqual(m['trust_overrides'],{other(side):pki.fp(r)});self.assertEqual(f['trust-anchor.pem'],self.orig(side)['root.cert.pem']);self.assertEqual(pub(l),pub(parse(self.orig(side)['leaf.cert.pem'],'pem')));self.assertEqual(m['expected']['outcome'],'policy_dependent')
            self.assertNotIn(r.public_bytes(ser.Encoding.PEM),f.values())

    def test_03_expired_root_openssl_isolates_expiry(self):
        d=timedelta(seconds=60);_,m=self.run_case('expired_root')
        self.assertIn('error 10',self.oracle(m,'peer').lower())
        # At a time when all three certs overlap, the identical fixture is valid.
        self.oracle(m,'peer',success=True,when=self.t-d-timedelta(seconds=1))
        # Old root cannot authenticate this newly signed chain even at that time.
        self.oracle(m,'peer',when=self.t-d-timedelta(seconds=1),original_trust=True)
        # Reverse direction still has the original Root as verifier trust.
        self.oracle(m,'dut',success=True)

    def test_04_signature_only_one_der_bit_no_resign(self):
        for fmt in ('pem','der'):
            _,m=self.run_case('invalid_signature',fmt=fmt);f=self.files(m);old=parse(self.orig('peer')['leaf.cert.pem'],'pem');bad=parse(f['leaf.cert.'+fmt],fmt);issuer=parse(f['intermediate.cert.'+fmt],fmt)
            self.assertEqual(old.tbs_certificate_bytes,bad.tbs_certificate_bytes);self.assertEqual(old.serial_number,bad.serial_number);self.assertEqual(pub(old),pub(bad));self.assertEqual(old.signature_algorithm_oid,bad.signature_algorithm_oid)
            a,b=old.public_bytes(ser.Encoding.DER),bad.public_bytes(ser.Encoding.DER);self.assertEqual(len(a),len(b));self.assertEqual(sum((x^y).bit_count() for x,y in zip(a,b)),1)
            r0,s0=decode_dss_signature(old.signature);r1,s1=decode_dss_signature(bad.signature);self.assertNotEqual(r0,r1);self.assertEqual(s0,s1);old.verify_directly_issued_by(issuer)
            with self.assertRaises(InvalidSignature):bad.verify_directly_issued_by(issuer)
            self.assertEqual(m['expected_malformed'],[]);self.assertEqual(m['expected_absent'],[])
            self.assertIn('error 7',self.oracle(m,'peer').lower())

    def test_05_issuer_not_ca_only_bc_conflict(self):
        _,m=self.run_case('issuer_not_ca');f=self.files(m);c=parse(f['leaf.cert.pem'],'pem');i=parse(f['intermediate.cert.pem'],'pem');r=parse(f['trust-anchor.pem'],'pem');old=parse(self.orig('peer')['intermediate.cert.pem'],'pem')
        i.verify_directly_issued_by(r);c.verify_directly_issued_by(i);self.assertTrue(at(c,self.t) and at(i,self.t));self.assertEqual(dates(i),dates(old));self.assertEqual(dates(c),dates(parse(self.orig('peer')['leaf.cert.pem'],'pem')))
        self.assertEqual(i.extensions.get_extension_for_oid(OID.BASIC_CONSTRAINTS).value,x509.BasicConstraints(False,None));self.assertEqual(i.extensions.get_extension_for_oid(OID.KEY_USAGE).value,old.extensions.get_extension_for_oid(OID.KEY_USAGE).value)
        self.assertIn('invalid ca',self.oracle(m,'peer').lower())

    def test_06_pathlen_full_chain_and_openssl(self):
        for fmt in ('pem','der'):
            _,m=self.run_case('pathlen_exceeded',fmt=fmt);f=self.files(m);names=[f'peer.{n}.cert.{fmt}' for n in ('leaf','subca','intermediate')];self.assertEqual(m['presented_chain']['peer'],names)
            c,sub,i,r=[parse(f[n],fmt) for n in (f'leaf.cert.{fmt}',f'subca.cert.{fmt}',f'intermediate.cert.{fmt}',f'trust-anchor.{fmt}')]
            c.verify_directly_issued_by(sub);sub.verify_directly_issued_by(i);i.verify_directly_issued_by(r);r.verify_directly_issued_by(r)
            self.assertTrue(all(at(x,self.t) for x in (c,sub,i,r)));self.assertEqual(i,parse(self.orig('peer')['intermediate.cert.pem'],'pem'));self.assertEqual(i.extensions.get_extension_for_oid(OID.BASIC_CONSTRAINTS).value.path_length,0);self.assertEqual(r.extensions.get_extension_for_oid(OID.BASIC_CONSTRAINTS).value.path_length,1);self.assertNotEqual(sub.subject,sub.issuer)
            self.assertIn('path length constraint exceeded',self.oracle(m,'peer').lower())
            if fmt=='pem':self.assertEqual(f['certificate-chain.pem'],b''.join(f[n.removeprefix('peer.')] for n in names))
            else:self.assertNotIn('certificate-chain.pem',f)

    def test_07_unknown_critical_exactly_one_extension(self):
        _,m=self.run_case('unknown_critical_extension');f=self.files(m);c=parse(f['leaf.cert.pem'],'pem');old=parse(self.orig('peer')['leaf.cert.pem'],'pem');i=parse(f['intermediate.cert.pem'],'pem');c.verify_directly_issued_by(i)
        a={e.oid:e for e in c.extensions};b={e.oid:e for e in old.extensions};self.assertEqual(set(a)-set(b),{UNKNOWN_OID});self.assertTrue(a[UNKNOWN_OID].critical);self.assertEqual(a.pop(UNKNOWN_OID).value.value,b'\x05\x00');self.assertEqual(a,b);self.assertEqual(dates(c),dates(old));self.assertEqual(pub(c),pub(old));self.assertIn('unhandled critical extension',self.oracle(m,'peer').lower())

    def test_08_mixed_key_export_uses_exact_generation(self):
        new=self.replacement('peer');newer=self.n.renew(new['certificate_set_id'],Renew(backdate_seconds=600));self.t=pki.now()
        for fmt in ('pem','der'):
            _,m=self.run_case('mixed_generation',fmt=fmt,parameters=self.mixed_params('peer','key',new));id=m['fault_run_id'];self.assertEqual(m['key_plan']['peer'],{'kind':'replacement','source_set_id':new['certificate_set_id']});self.assertEqual(parse(self.files(m)['leaf.cert.'+fmt],fmt),parse(self.orig('peer')['leaf.cert.pem'],'pem'))
            self.err('FORBIDDEN',self.s._private_key_bytes,OP,'lab',id,'peer');data=self.s._private_key_bytes(PRIVATE,'lab',id,'peer');load=ser.load_pem_private_key if fmt=='pem' else ser.load_der_private_key;key=load(data,PW.leaf)
            with self.normal.transaction() as tx:
                newcert=parse(tx.files(tx.record(new['certificate_set_id']))['leaf.cert.pem'],'pem');latest=parse(tx.files(tx.record(newer['certificate_set_id']))['leaf.cert.pem'],'pem')
            self.assertEqual(pub(newcert),pki.public_der(key.public_key()));self.assertNotEqual(pub(latest),pki.public_der(key.public_key()));self.assertNotEqual(pub(parse(self.orig('peer')['leaf.cert.pem'],'pem')),pki.public_der(key.public_key()))
            if fmt=='pem':
                chain=self.base/'chain.pem';kp=self.base/'key.pem';chain.write_bytes(self.files(m)['certificate-chain.pem']);kp.write_bytes(data)
                with self.assertRaises(ssl.SSLError):ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(chain),str(kp),password=PW.leaf)
        # Neither private-key bytes nor their hashes are copied into Fault Store.
        self.assertFalse(any('key' in p.name for p in self.s.store.objects.rglob('*') if p.is_file()))

    def test_09_mixed_intermediate_new_ca_generation(self):
        ca=self.n.renew_issuer('lab','ca-b',IssuerRenew(key_mode='new',backdate_seconds=600));new=self.replacement('peer');_,m=self.run_case('mixed_generation',parameters=self.mixed_params('peer','intermediate',new));f=self.files(m)
        self.assertEqual(f['leaf.cert.pem'],self.orig('peer')['leaf.cert.pem']);self.assertEqual(pki.fp(parse(f['intermediate.cert.pem'],'pem')),ca['fingerprint_sha256']);self.assertNotIn(self.orig('peer')['intermediate.cert.pem'],f.values());self.assertNotIn(self.orig('peer')['intermediate.cert.pem'],f['certificate-chain.pem']);self.oracle(m,'peer')

    def test_10_same_key_and_same_issuer_rejected(self):
        old=self.replacement('peer',reuse=True);before=self.counts()
        for component in ('key','intermediate'):
            self.err('FAULT_NOT_APPLICABLE',self.scenario,'mixed_generation',parameters=self.mixed_params('peer',component,old))
        self.assertEqual(before,self.counts())
        # Renew issuer with the same signing key: different cert, still valid
        # for original Leaf. Must not be treated as a fault.
        self.n.renew_issuer('lab','ca-b',IssuerRenew(key_mode='reuse'));next_set=self.n.renew(old['certificate_set_id'],Renew());self.err('FAULT_NOT_APPLICABLE',self.scenario,'mixed_generation',parameters=self.mixed_params('peer','intermediate',next_set))

    def test_11_direct_mode_supported_and_ca_fault_rejected(self):
        self.n.create_lab(LabCreate(lab_id='direct',hierarchy='direct'));self.n.create_root('direct',RootCreate(backdate_seconds=3600));self.dut=self.n.issue('direct',Issue(subject_id='dut',issuer_id='root',backdate_seconds=600));self.peer=self.n.issue('direct',Issue(subject_id='peer',issuer_id='root',role='server',san=[{'type':'DNS','value':'peer.lab.test'}],backdate_seconds=600));self.t=pki.now()
        for side in ('dut','peer'):
            for f in ('expired_root','invalid_signature','unknown_critical_extension'):
                _,m=self.run_case(f,side,fmt='der',lab='direct');self.assertEqual(len(m['presented_chain'][side]),1)
        for f in ('issuer_not_ca','pathlen_exceeded'):self.err('FAULT_NOT_APPLICABLE',self.scenario,f,lab='direct')
        new=self.n.renew(self.peer['certificate_set_id'],Renew(backdate_seconds=600));self.t=pki.now();_,m=self.run_case('mixed_generation',lab='direct',parameters=self.mixed_params('peer','key',new));self.err('FAULT_NOT_APPLICABLE',self.scenario,'mixed_generation',lab='direct',parameters=self.mixed_params('peer','intermediate',new))

    def test_12_external_csr_spki_preserved_and_no_key_available(self):
        key=pki.new_key();name=pki.subject_name('external',None);csr=pki.make_csr(key,name,[x509.DNSName('peer.lab.test')]);self.peer=self.n.issue('lab',Issue(subject_id='external',issuer_id='ca-b',role='server',key_source='csr',csr_pem=csr.public_bytes(ser.Encoding.PEM).decode(),backdate_seconds=600));self.t=pki.now()
        for f in ADVANCED_FAULTS-{'mixed_generation'}:
            _,m=self.run_case(f);c=parse(self.files(m)['leaf.cert.pem'],'pem');self.assertEqual(pub(c),pki.public_der(key.public_key()));self.assertEqual(m['key_plan']['peer']['kind'],'external');self.err('KEY_NOT_AVAILABLE',self.s._private_key_bytes,PRIVATE,'lab',m['fault_run_id'],'peer')
        newkey=pki.new_key();newcsr=pki.make_csr(newkey,name,[x509.DNSName('peer.lab.test')]);new=self.n.renew(self.peer['certificate_set_id'],Renew(key_mode='csr',csr_pem=newcsr.public_bytes(ser.Encoding.PEM).decode(),issuer_id='ca-a',backdate_seconds=600));self.t=pki.now();self.err('FAULT_NOT_APPLICABLE',self.scenario,'mixed_generation',parameters=self.mixed_params('peer','key',new));self.run_case('mixed_generation',parameters=self.mixed_params('peer','intermediate',new))

    def test_13_inspector_rejects_advanced_fault_erasure(self):
        for f in ADVANCED_FAULTS-{'mixed_generation'}:
            sc,snap,c=self.candidate(f);data=dict(c.files)
            if f=='expired_root':data['dut.trust-anchor.pem']=self.orig('dut')['root.cert.pem']
            elif f=='pathlen_exceeded':data.pop('peer.subca.cert.pem')
            else:
                data['peer.leaf.cert.pem']=self.orig('peer')['leaf.cert.pem'];data['peer.certificate-chain.pem']=data['peer.leaf.cert.pem']+data['peer.intermediate.cert.pem']
            self.err('FAULT_INSPECTION_FAILED',inspect,sc,snap,data,c,PW)

    def test_14_inspector_rejects_wrong_trust_metadata_and_non_target_change(self):
        sc,snap,c=self.candidate('expired_root');self.err('FAULT_INSPECTION_FAILED',inspect,sc,snap,c.files,replace(c,trust_overrides={'peer':next(iter(c.trust_overrides.values()))}),PW)
        data=dict(c.files);data['peer.trust-anchor.pem']=data['dut.trust-anchor.pem'];self.err('FAULT_INSPECTION_FAILED',inspect,sc,snap,data,c,PW)
        data=dict(c.files);data['dut.leaf.cert.pem']=self.orig('peer')['leaf.cert.pem'];data['dut.certificate-chain.pem']=data['dut.leaf.cert.pem']+data['dut.intermediate.cert.pem'];self.err('FAULT_INSPECTION_FAILED',inspect,sc,snap,data,c,PW)

    def test_15_inspector_rejects_subca_order_and_replacement_key_plan(self):
        sc,snap,c=self.candidate('pathlen_exceeded');bad=copy.deepcopy(c.presented_chain);bad['peer'][1:]=reversed(bad['peer'][1:]);data=dict(c.files);data['peer.certificate-chain.pem']=b''.join(data[n] for n in bad['peer']);self.err('FAULT_INSPECTION_FAILED',inspect,sc,snap,data,replace(c,presented_chain=bad),PW)
        new=self.replacement('peer');sc,snap,c=self.candidate('mixed_generation',parameters=self.mixed_params('peer','key',new));bad=copy.deepcopy(c.key_plan);bad['peer']={'kind':'normal','source_set_id':self.peer['certificate_set_id']};self.err('FAULT_INSPECTION_FAILED',inspect,sc,snap,c.files,replace(c,key_plan=bad),PW)

    def test_16_ca_unlock_only_for_profiles_requiring_signing(self):
        locked=FaultService(self.normal,self.s.store,enabled=True,secrets=Secrets(leaf=PW.leaf));before=self.baseline()
        for f in ('expired_root','invalid_signature'):
            sc=self.scenario(f);locked.run_scenario(OP,'lab',sc['scenario_id'])
        for f in ('issuer_not_ca','pathlen_exceeded','unknown_critical_extension'):
            sc=self.scenario(f);before_count=self.counts();self.err('CA_LOCKED',locked.run_scenario,OP,'lab',sc['scenario_id']);self.assertEqual(before_count,self.counts())
        self.assertEqual(before,self.baseline())

    def test_17_replacement_loss_replay_and_key_export(self):
        new=self.replacement('peer');sc=self.scenario('mixed_generation',parameters=self.mixed_params('peer','key',new));m=self.s.run_scenario(OP,'lab',sc['scenario_id'],idem='mixed');before=self.files(m);path=self.normal.objects/new['certificate_set_id']/'leaf.key.pem';path.unlink()
        self.assertEqual(self.s.run_scenario(OP,'lab',sc['scenario_id'],idem='mixed'),m);self.assertEqual(self.files(m),before);self.err('BASELINE_NOT_VALID',self.s.inspect_run,OP,'lab',m['fault_run_id']);self.err('KEY_NOT_AVAILABLE',self.s._private_key_bytes,PRIVATE,'lab',m['fault_run_id'],'peer')

    def test_18_advanced_inspector_rejects_alternate_signature_mutation(self):
        sc,snap,c=self.candidate('invalid_signature');data=dict(c.files);orig=parse(self.orig('peer')['leaf.cert.pem'],'pem');b=bytearray(orig.public_bytes(ser.Encoding.DER));b[-1]^=1;changed=x509.load_der_x509_certificate(bytes(b));data['peer.leaf.cert.pem']=changed.public_bytes(ser.Encoding.PEM);data['peer.certificate-chain.pem']=data['peer.leaf.cert.pem']+data['peer.intermediate.cert.pem'];self.err('FAULT_INSPECTION_FAILED',inspect,sc,snap,data,c,PW)

    def test_19_revoked_replacement_issuer_rejected_new_run(self):
        ca=self.n.renew_issuer('lab','ca-b',IssuerRenew(key_mode='new'));new=self.replacement('peer');sc=self.scenario('mixed_generation',parameters=self.mixed_params('peer','intermediate',new));m=self.s.run_scenario(OP,'lab',sc['scenario_id'],idem='existing');self.n.revoke_issuer('lab','ca-b',IssuerRevoke(reason='key-compromise',issuer_generation_id=ca['issuer_generation_id']));self.t=pki.now()
        self.assertEqual(self.s.run_scenario(OP,'lab',sc['scenario_id'],idem='existing'),m);self.assertEqual(self.s.inspect_run(OP,'lab',m['fault_run_id']),m['inspection']);sc2=self.scenario('mixed_generation',parameters=self.mixed_params('peer','intermediate',new),reference_time={'mode':'run_time'});before=self.counts();self.err('BASELINE_NOT_VALID',self.s.run_scenario,OP,'lab',sc2['scenario_id']);self.assertEqual(before,self.counts())

    def test_20_file_faults_remain_distinct_from_signature_fault(self):
        for f,fmt in (('corrupt_leaf_pem','pem'),('corrupt_leaf_der','der')):
            _,m=self.run_case(f,fmt=fmt);self.assertEqual(m['expected_malformed'],[f'peer.leaf.cert.{fmt}'])
            with self.assertRaises(ValueError):parse(self.files(m)['leaf.cert.'+fmt],fmt)
        _,m=self.run_case('invalid_signature');self.assertEqual(m['expected_malformed'],[]);parse(self.files(m)['leaf.cert.pem'],'pem');self.assertEqual(self.s.readiness(ADMIN)['status'],'OK')

    def test_21_expired_root_offset_extremes(self):
        for seconds in (1,86400):
            _,m=self.run_case('expired_root',parameters={'offset_seconds':seconds});d=timedelta(seconds=seconds);r=parse(self.files(m,'dut')['trust-anchor.pem'],'pem');l=parse(self.files(m)['leaf.cert.pem'],'pem');self.assertEqual(dates(r),(self.t-4*d,self.t-d));self.assertTrue(at(l,self.t));self.assertFalse(at(r,self.t))

    def test_22_advanced_replay_immutable_and_new_runs_distinct(self):
        sc=self.scenario('expired_root');sid=sc['scenario_id'];m=self.s.run_scenario(OP,'lab',sid,idem='a');before=self.counts();files=self.files(m);self.assertEqual(self.s.run_scenario(OP,'lab',sid,idem='a'),m);self.assertEqual(before,self.counts());new=self.s.run_scenario(OP,'lab',sid,idem='b');self.assertNotEqual(m['fault_run_id'],new['fault_run_id']);self.assertNotEqual(self.files(m,'dut')['trust-anchor.pem'],self.files(new,'dut')['trust-anchor.pem']);self.assertEqual(self.files(m),files);self.assertEqual(m['reference_at'],new['reference_at'])

    def test_23_advanced_fixed_fault_rejects_arbitrary_overrides(self):
        before=self.counts()
        for f,params in [('unknown_critical_extension',{'oid':'2.5.29.19','value':'0000'}),('invalid_signature',{'offset':100}),('issuer_not_ca',{'ca':True}),('pathlen_exceeded',{'depth':99})]:
            self.err('INVALID_REQUEST',self.scenario,f,parameters=params)
        self.assertEqual(before,self.counts())

    def test_24_direct_mode_expired_root_openssl_and_reverse_control(self):
        self.n.create_lab(LabCreate(lab_id='direct',hierarchy='direct'));self.n.create_root('direct',RootCreate(backdate_seconds=3600));self.dut=self.n.issue('direct',Issue(subject_id='dut',issuer_id='root',backdate_seconds=600));self.peer=self.n.issue('direct',Issue(subject_id='peer',issuer_id='root',role='server',san=[{'type':'DNS','value':'peer.lab.test'}],backdate_seconds=600));self.t=pki.now()
        _,m=self.run_case('expired_root',lab='direct');self.assertIn('error 10',self.oracle(m,'peer').lower());self.oracle(m,'peer',success=True,when=self.t-timedelta(seconds=61));self.oracle(m,'dut',success=True)
