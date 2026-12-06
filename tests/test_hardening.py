"""v0.2.1 boundary checks beyond the original independent assessment."""
import base64
import datetime as dt
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from pydantic import ValidationError
from x509_provisioning_lab.cli import resolve_lab_root, artifacts_directory
from x509_provisioning_lab.core import LabCAError
from x509_provisioning_lab.paths import is_link_or_reparse
from x509_provisioning_lab.v2 import pki
from x509_provisioning_lab.v2.api import Access, create_app
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.models import LabCreate, RootCreate, IssuerCreate, Issue, Renew, Export, Verify, Revoke, IssuerRevoke
from x509_provisioning_lab.v2.service import Service, Secrets
from x509_provisioning_lab.v2.store import Store, check_path

PW=Secrets(b'hardening-root-test-only',b'hardening-ca-test-only',b'hardening-leaf-test-only')
TOKEN='t'*64
P='/api/v1'

class Hardening(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'repo';self.s=Service(Store(self.path),PW)
        self.s.create_lab(LabCreate(lab_id='lab'));self.root=self.s.create_root('lab',RootCreate(),idem='root')
        self.issuer=self.s.create_issuer('lab',IssuerCreate(issuer_id='ca-a'),idem='ca')
        self.c=TestClient(create_app(self.s,Access(TOKEN)),raise_server_exceptions=False);self.addCleanup(self.c.close)
    def post(self,path,body,idem=None):
        h={'Authorization':'Bearer '+TOKEN}
        if idem:h['Idempotency-Key']=idem
        return self.c.post(P+path,json=body,headers=h)
    def issue(self,**kw):return self.s.issue('lab',Issue(subject_id='dut',issuer_id='ca-a',**kw),idem='issue')
    def artifact(self,m,name):return self.path/'objects'/(m.get('certificate_set_id') or m['id'])/name
    def test_H01_replay_hash_mismatch_no_new_generation(self):
        m=self.issue();self.assertEqual(self.issue(),m)
        self.s.revoke_set(m['certificate_set_id'],Revoke());self.assertEqual(self.issue(),m)
        p=self.artifact(m,'leaf.cert.pem');p.write_bytes(p.read_bytes()+b'\n')
        with self.assertRaises(LabError) as cm:self.issue()
        self.assertEqual(cm.exception.code,'ARTIFACT_CORRUPT');self.assertEqual(len(self.s.sets('lab')),1)
        self.assertEqual(self.c.get(P+'/ready').status_code,503)
    def test_H02_replay_pinned_ancestor_and_root(self):
        m=self.issue();self.artifact(self.issuer,'intermediate.cert.pem').unlink()
        for f in (self.issue,lambda:self.s.create_issuer('lab',IssuerCreate(issuer_id='ca-a'),idem='ca')):
            with self.assertRaises(LabError) as cm:f()
            self.assertEqual(cm.exception.code,'ARTIFACT_CORRUPT')
        self.assertEqual(len(self.s.sets('lab')),1)
    def test_H03_replay_root_hash_conflict(self):
        self.artifact(self.root,'root.cert.pem').write_bytes(b'bad')
        r=self.post('/labs/lab/root-ca',{},'root') # API actor differs; service path below tests actual replay
        self.assertEqual(r.status_code,409)
        with self.assertRaises(LabError) as cm:self.s.create_root('lab',RootCreate(),idem='root')
        self.assertEqual(cm.exception.code,'ARTIFACT_CORRUPT')
    def test_H04_external_der_renew_exact_cn_o_ou_and_mismatch(self):
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'dut'),x509.NameAttribute(NameOID.ORGANIZATION_NAME,' Lab '),x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME,' unit ')])
        def csr(n):
            return base64.b64encode(x509.CertificateSigningRequestBuilder().subject_name(n).add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier('urn:lab:dut')]),False).sign(pki.new_key(),hashes.SHA256()).public_bytes(ser.Encoding.DER)).decode()
        data=csr(name);m=self.issue(key_source='csr',csr_der_b64=data)
        s=Service(Store(self.path),PW);n=s.renew(m['certificate_set_id'],Renew(key_mode='csr',csr_der_b64=data));self.assertEqual(n['subject'],m['subject'])
        cert=x509.load_pem_x509_certificate(self.artifact(n,'leaf.cert.pem').read_bytes());self.assertEqual(cert.subject,name)
        with self.assertRaises(LabError) as cm:s.renew(n['certificate_set_id'],Renew(key_mode='csr',csr_der_b64=csr(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'other')]))))
        self.assertEqual(cm.exception.code,'CSR_IDENTITY_MISMATCH')
    def test_H05_boolean_strict_all_fields(self):
        m=self.issue();path='/certificate-sets/'+m['certificate_set_id']
        for val in ('yes','true','false',1,0,None,[],{}):
            for endpoint,field in [('export','include_private_key'),('verify','check_key'),('verify','time_untrusted')]:
                self.assertEqual(self.post(path+'/'+endpoint,{field:val}).status_code,422,(field,val))
        self.assertEqual(self.post(path+'/verify',{'check_key':False}).json()['proof_of_possession'],'NOT_REQUESTED')
        self.assertEqual(self.post(path+'/export',{'include_private_key':False}).status_code,200)
        self.assertEqual(self.post(path+'/export',{'include_private_key':True}).status_code,200)
        for cls,field in [(Export,'include_private_key'),(Verify,'check_key'),(Verify,'time_untrusted')]:
            with self.assertRaises(ValidationError):cls.model_validate_json(json.dumps({field:'yes'}))
    def test_H06_time_contract_all_models(self):
        invalid=['1760000000',1760000000,True,'2026-01-01','2026-01-01T12:00:00','2026-02-30T12:00:00Z','0001-01-01T00:00:00+01:00','9999-12-31T23:59:59-01:00','2026-01-01T12:00:00+00:60','2026-01-01T24:00:00Z']
        for val in invalid:
            for model,field in [(Verify,'at'),(RootCreate,'not_before'),(RootCreate,'not_after')]:
                with self.subTest(val=val,field=field):
                    with self.assertRaises(ValidationError):model.model_validate({field:val})
        m=self.issue();at=pki.now();stamp=at.astimezone(dt.timezone(dt.timedelta(hours=9))).isoformat();path='/certificate-sets/'+m['certificate_set_id']+'/verify'
        self.assertEqual(self.post(path,{'at':stamp}).status_code,200)
        self.assertEqual(Verify(at=stamp).model_dump(mode='json')['at'],stamp)
        self.assertEqual(self.post(path,{'at':m['not_after']}).status_code,200)
        self.assertEqual(self.post(path,{'at':pki.iso(dt.datetime.fromisoformat(m['not_after'].replace('Z','+00:00'))+dt.timedelta(seconds=1))}).status_code,400)
    def test_H07_token_bounds_and_chars(self):
        for n in (32,64,4096):
            t='x'*n;self.assertTrue(Access(t).authenticate(t).admin)
        for t in ('x'*31,'x'*4097,'x'*31+' ','x'*31+'\n','x'*31+'é'):
            with self.assertRaises(LabError):Access(t)
            with self.assertRaises(LabError):Access(TOKEN).authenticate(t)
        with self.assertRaises(LabError):Access(TOKEN,[{'token':'x'*4097,'actor':'scoped','labs':['lab'],'private_export':False}])
    def test_H08_ready_orphan_missing_file_and_restore(self):
        self.assertEqual(self.c.get(P+'/ready').status_code,200);m=self.issue()
        f=self.artifact(m,'leaf.cert.pem');data=f.read_bytes();f.unlink()
        self.assertEqual(self.c.get(P+'/ready').status_code,503);f.write_bytes(data)
        self.assertEqual(self.c.get(P+'/ready').status_code,200)
        orphan=self.path/'objects'/'orphan';orphan.mkdir();self.assertEqual(self.c.get(P+'/ready').status_code,503);orphan.rmdir()
        self.assertEqual(self.c.get(P+'/ready').status_code,200)
    def test_H09_export_issuer_revocation_metadata_and_snapshot(self):
        m=self.issue();before=self.artifact(m,'manifest.json').read_bytes()
        self.s.revoke_issuer('lab','ca-a',IssuerRevoke(issuer_generation_id=m['issuer_generation_id']))
        for fmt in ('pem','der'):
            with zipfile.ZipFile(io.BytesIO(self.s.export(m['certificate_set_id'],Export(format=fmt)))) as z:meta=json.loads(z.read('manifest.json'))
            self.assertEqual(meta['status'],'ISSUED');self.assertIsNone(meta['revoked_at']);self.assertIsNotNone(meta['export_state']['issuer_revoked_at']);self.assertFalse(meta['export_state']['chain_validation_performed'])
        self.assertEqual(self.artifact(m,'manifest.json').read_bytes(),before)
    def test_H10_reserved_relative_absolute_and_case(self):
        root=artifacts_directory()
        for name in ('v2-repository','V2-REPOSITORY','exports','ExPoRtS'):
            for value in (Path(name),Path(name)/'objects',root/name,root/name/'objects',Path('artifacts')/name):
                with self.subTest(value=value):
                    with self.assertRaises(LabCAError) as cm:resolve_lab_root(value)
                    self.assertEqual(cm.exception.code,'RESERVED_ROOT')
        self.assertEqual(resolve_lab_root(Path('regular-lab')),root.resolve()/'regular-lab')
    def test_H11_reparse_fallback_without_is_junction(self):
        path=Mock(spec=['lstat']);path.lstat.return_value=SimpleNamespace(st_mode=stat.S_IFDIR,st_file_attributes=0x400)
        self.assertTrue(is_link_or_reparse(path));path.lstat.return_value.st_file_attributes=0;self.assertFalse(is_link_or_reparse(path))
        path.lstat.return_value.st_mode=stat.S_IFLNK;self.assertTrue(is_link_or_reparse(path));path.lstat.side_effect=FileNotFoundError;self.assertFalse(is_link_or_reparse(path))
    @unittest.skipUnless(os.name=='nt','Windows-only real junction test')
    def test_H12_real_windows_junction_rejected(self):
        target=Path(self.tmp.name)/'target';target.mkdir();junction=Path(self.tmp.name)/'junction'
        from link_test_support import create_directory_junction
        marker=target/'junction-probe.bin';marker.write_bytes(b'test-only junction probe')
        create_directory_junction(junction,target)
        try:
            self.assertTrue(is_link_or_reparse(junction))
            self.assertEqual((junction/marker.name).read_bytes(),marker.read_bytes())
            with self.assertRaises(LabError) as cm:check_path(junction/'repo')
            self.assertEqual(cm.exception.code,'UNSAFE_PATH')
            with patch('x509_provisioning_lab.cli.artifacts_directory',return_value=Path(self.tmp.name)):
                with self.assertRaises(LabCAError) as cm:resolve_lab_root(Path('junction')/'legacy')
                self.assertEqual(cm.exception.code,'ROOT_LINK_REJECTED')
        finally:os.rmdir(junction)
        self.assertFalse(junction.exists())
        self.assertEqual(marker.read_bytes(),b'test-only junction probe')

if __name__=='__main__':unittest.main()
