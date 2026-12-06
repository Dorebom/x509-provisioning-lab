"""RA-01/02 regression, syntax boundaries, no mutation, and shared entry paths."""
import base64
from contextlib import closing
import hashlib
import ipaddress
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from fastapi.testclient import TestClient
from x509_provisioning_lab.v2 import pki, san_profile
from x509_provisioning_lab.v2.api import Access, create_app
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.launcher import main
from x509_provisioning_lab.v2.models import LabCreate, RootCreate, IssuerCreate, Issue, Verify
from x509_provisioning_lab.v2.service import Secrets, Service
from x509_provisioning_lab.v2.store import Store


class SyntaxTests(unittest.TestCase):
    def rejects(self, fn, value):
        with self.assertRaises(LabError) as cm:
            fn(value)
        self.assertEqual(cm.exception.code, 'INVALID_SAN')

    def test_N01_uri_valid_grammar_and_exact_preservation(self):
        for uri in ('urn:lab:device:001', 'urn:x509lab:test:subject:dut',
                    'https://PEER.lab.test./Path%2f%20name?q=%AB/?#fragment',
                    'http://127.0.0.1:8080/', 'https://[2001:db8::1]:443/a',
                    'coap://peer.lab.test:5683/sensor', 'https://xn--bcher-kva.example/',
                    'custom+1.0-test:opaque:ident%25', 'custom:/rootless',
                    'custom://user%40name@peer.lab.test/a', 'https://peer.lab.test',
                    "urn:lab:a!$&'()*+,;=:@-._~", 'https://peer.lab.test?#',
                    'urn:'+'a'*1020):
            with self.subTest(uri=uri):
                self.assertEqual(san_profile.uri_name(uri), uri)
                self.assertEqual(pki.sans_to_x509([{'type':'URI','value':uri}])[0].value, uri)

    def test_N02_uri_rejects_percent_encoding_and_invalid_characters(self):
        for uri in ('urn:lab:%', 'urn:lab:%0', 'urn:lab:%ZZ', 'urn:lab:%1G',
                    'urn:lab:a b', 'urn:lab:a\t', 'urn:lab:a\n', 'urn:lab:a\x00',
                    'urn:lab:a\x7f', 'urn:lab:日本語', 'urn:lab:<x>', 'urn:lab:{x}',
                    'urn:lab:"x"', 'urn:lab:\\x', 'urn:lab:[x]', 'urn:lab:x|y',
                    'urn:lab:x^y', 'urn:lab:x`y', 'urn:lab:a#x#y',
                    'https://peer.lab.test/a?x=%Q1', 'https://peer.lab.test/a#%G0',
                    'https://x%ZZ@peer.lab.test', 'urn:'+'a'*1021):
            with self.subTest(uri=uri): self.rejects(san_profile.uri_name,uri)

    def test_N03_uri_scheme_specific_part_and_authority(self):
        for uri in ('relative/path', '//peer.lab.test/a', '1urn:lab:a', 'urn:', 'urn:?q',
                    'urn:#f', 'https:peer.lab.test', 'https:/peer.lab.test',
                    'https:///a', 'https://', 'custom://?q', 'https://:443/a',
                    'https://localhost/a', 'https://a..test', 'https://peer.test..',
                    'https://*.lab.test', 'https://peer_lab.test', 'https://-peer.test',
                    'https://%70eer.test', 'https://999.1.1.1', 'https://127.0.0.01',
                    'https://[127.0.0.1]', 'https://[v1.ab]', 'https://[::1',
                    'https://[::1]x', 'https://[fe80::1%25eth0]', 'https://::1/a',
                    'https://peer.test:', 'https://peer.test:-1', 'https://peer.test:65536',
                    'https://peer.test:abc', 'https://user@x@peer.test'):
            with self.subTest(uri=uri): self.rejects(san_profile.uri_name,uri)

    def test_N04_dns_canonicalization_and_length_boundaries(self):
        long_name='.'.join(['a'*63]*3+['b'*61])
        self.assertEqual(len(long_name),253)
        for raw,expected in [('Peer.Lab.TEST.','peer.lab.test'),('localhost','localhost'),
                             ('xn--bcher-kva.Example','xn--bcher-kva.example'),
                             (long_name+'.',long_name)]:
            with self.subTest(raw=raw): self.assertEqual(san_profile.dns_name(raw),expected)
        for raw in ('.','peer.lab.test..','peer.lab.test...','peer..test','*.test',
                    '-a.test','a-.test','a_b.test','日本語.test',' a.test','a.test ',
                    'a'*64+'.test',long_name+'a'):
            with self.subTest(raw=raw): self.rejects(san_profile.dns_name,raw)

    def test_N05_ip_addresses_and_zone_rejection(self):
        for raw in ('127.0.0.1','192.0.2.1','::1','2001:0DB8:0000::1','::ffff:192.0.2.1'):
            self.assertEqual(san_profile.ip_address(raw),ipaddress.ip_address(raw))
        for raw in ('fe80::1%eth0','fe80::1%2','fe80::1%25eth0','192.0.2.1/32',
                    '2001:db8::/64','[::1]','127.0.0.1:443','127.0.0.01','256.1.1.1','::g'):
            with self.subTest(raw=raw): self.rejects(san_profile.ip_address,raw)

    def test_N06_duplicate_and_count_constraints_after_normalization(self):
        for names in ([{'type':'DNS','value':'Peer.Test.'},{'type':'DNS','value':'peer.test'}],
                      [{'type':'IP','value':'0:0:0:0:0:0:0:1'},{'type':'IP','value':'::1'}],
                      [{'type':'URI','value':'urn:lab:a'}]*2,
                      [{'type':'URI','value':f'urn:lab:{i}'} for i in range(33)]):
            self.rejects(pki.sans_to_x509,names)
        self.assertEqual(len(pki.sans_to_x509([{'type':'URI','value':f'urn:lab:{i}'} for i in range(32)])),32)

    def test_N07_independent_leaf_validation_checks_actual_signed_san(self):
        at=pki.now(); key=pki.new_key(); ca_name=pki.ca_name('test root')
        ca=pki.build_cert(ca_name,key.public_key(),key,ca_name,at,at+pki.dt.timedelta(days=1),ca=True,pathlen=0)
        leaf_key=pki.new_key(); sans=[x509.UniformResourceIdentifier('urn:lab:%ZZ')]
        # Lower-level certificate builder intentionally remains a signing primitive.
        # A correct signature and matching expected SAN do not imply valid syntax.
        leaf=pki.build_cert(pki.subject_name('dut'),leaf_key.public_key(),key,ca_name,at,at+pki.dt.timedelta(minutes=5),role='client',sans=sans)
        leaf.verify_directly_issued_by(ca)
        with self.assertRaises(LabError) as cm:
            pki.validate_cert(leaf,ca,at,role='client',sans=sans)
        self.assertEqual(cm.exception.code,'INVALID_SAN')


class EntryPathTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix='x509-san-tests-');self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name);self.repo=Store(self.root/'repo')
        self.svc=Service(self.repo,Secrets(b'san-root-test-only',b'san-ca-test-only',b'san-leaf-test-only'))
        self.svc.create_lab(LabCreate(lab_id='lab'));self.svc.create_root('lab',RootCreate());self.svc.create_issuer('lab',IssuerCreate(issuer_id='ca-a'))
        self.c=TestClient(create_app(self.svc,Access('T'*64)),raise_server_exceptions=False);self.addCleanup(self.c.close)
        self.headers={'Authorization':'Bearer '+'T'*64};self.issue_url='/api/v1/labs/lab/certificate-sets'

    def snapshot(self):
        with closing(sqlite3.connect(self.repo.db)) as conn:
            tables={t:conn.execute('SELECT * FROM '+t+' ORDER BY rowid').fetchall() for t in ('labs','objects','audit','idempotency')}
        files={str(p.relative_to(self.repo.objects)):hashlib.sha256(p.read_bytes()).hexdigest() for p in self.repo.objects.rglob('*') if p.is_file()}
        dirs={str(p.relative_to(self.repo.objects)) for p in self.repo.objects.rglob('*') if p.is_dir()}
        return tables,files,dirs

    def post(self,url,body,expected=400,key='san-test'):
        r=self.c.post(url,json=body,headers={**self.headers,'Idempotency-Key':key})
        self.assertEqual(r.status_code,expected,r.text)
        if expected==400:self.assertEqual(r.json()['reason_code'],'INVALID_SAN',r.text)
        return r.json()

    def csr(self,subject,sans,der=False):
        req=pki.make_csr(pki.new_key(),pki.subject_name(subject),sans)
        self.assertTrue(req.is_signature_valid)
        if der:return {'csr_der_b64':base64.b64encode(req.public_bytes(ser.Encoding.DER)).decode()}
        return {'csr_pem':req.public_bytes(ser.Encoding.PEM).decode()}

    def test_N08_invalid_generated_requests_leave_no_state(self):
        before=self.snapshot()
        for typ,value in [('URI','urn:lab:%ZZ'),('URI','https://:443/a'),('DNS','peer.test...'),('IP','fe80::1%eth0')]:
            with self.subTest(typ=typ,value=value):
                self.post(self.issue_url,{'subject_id':'dut','issuer_id':'ca-a','san':[{'type':typ,'value':value}]})
                self.assertEqual(self.snapshot(),before)
        # The failed key is not reserved; a corrected request with it can succeed.
        self.post(self.issue_url,{'subject_id':'dut','issuer_id':'ca-a','san':[{'type':'URI','value':'urn:lab:%20'}]},201)

    def test_N09_signed_bad_csr_pem_der_and_override_leave_no_state(self):
        before=self.snapshot()
        for typ,name in [('URI',x509.UniformResourceIdentifier('urn:lab:%ZZ')),('DNS',x509.DNSName('peer.test...'))]:
            for der in (False,True):
                for override in (None,[{'type':typ,'value':'urn:lab:good' if typ=='URI' else 'peer.test'}]):
                    with self.subTest(typ=typ,der=der,override=override):
                        req={'subject_id':'dut','issuer_id':'ca-a','key_source':'csr',**self.csr('dut',[name],der)}
                        if override:req['san']=override
                        self.post(self.issue_url,req);self.assertEqual(self.snapshot(),before)

    def test_N10_bad_csr_renewal_and_valid_retry(self):
        uri=x509.UniformResourceIdentifier('urn:lab:dut')
        a=self.post(self.issue_url,{'subject_id':'dut','issuer_id':'ca-a','key_source':'csr',**self.csr('dut',[uri])},201)
        url='/api/v1/certificate-sets/'+a['certificate_set_id']+'/renew';before=self.snapshot()
        for der in (False,True):
            self.post(url,{'key_mode':'csr',**self.csr('dut',[x509.UniformResourceIdentifier('urn:lab:%ZZ')],der)})
            self.assertEqual(self.snapshot(),before)
        b=self.post(url,{'key_mode':'csr',**self.csr('dut',[uri],True)},201)
        self.assertEqual(b['generation'],2)
        self.assertEqual(self.svc.verify(b['certificate_set_id'],Verify())['status'],'VALID_LAB')

    def test_N11_valid_dns_ip_csr_normalization_and_verify(self):
        a=self.post(self.issue_url,{'subject_id':'peer','issuer_id':'ca-a','role':'server','key_source':'csr',
            **self.csr('peer',[x509.DNSName('Peer.Lab.TEST.'),x509.IPAddress(ipaddress.ip_address('2001:db8::1'))],True),
            'san':[{'type':'DNS','value':'peer.lab.test'},{'type':'IP','value':'2001:0DB8:0:0::1'}]},201)
        self.assertEqual(a['san'],[{'type':'DNS','value':'peer.lab.test'},{'type':'IP','value':'2001:db8::1'}])
        self.assertEqual(self.svc.verify(a['certificate_set_id'],Verify())['status'],'VALID_LAB')

    def test_N12_cli_invalid_san_uses_same_policy(self):
        import contextlib,io
        body={'subject_id':'dut','issuer_id':'ca-a','san':[{'type':'IP','value':'fe80::1%eth0'}]}
        f=self.root/'request.json';f.write_text(json.dumps(body),encoding='utf-8');before=self.snapshot()
        out=io.StringIO()
        with patch('x509_provisioning_lab.v2.launcher.repository',return_value=self.repo),patch('x509_provisioning_lab.v2.launcher.Secrets.from_env',return_value=self.svc.secrets),contextlib.redirect_stdout(out):
            self.assertEqual(main(['issue','--lab','lab','--json-file',str(f)]),2)
        self.assertEqual(json.loads(out.getvalue())['reason_code'],'INVALID_SAN');self.assertEqual(self.snapshot(),before)
