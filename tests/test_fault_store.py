"""WS-01 storage, isolation, transaction and scope tests.

Synthetic fixture candidates test storage semantics only. No Fault Engine or
Inspector is claimed; normal source certs are generated using the real v2 API.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from x509_provisioning_lab.v2 import pki
from x509_provisioning_lab.v2.errors import LabError
from x509_provisioning_lab.v2.models import LabCreate, RootCreate, IssuerCreate, IssuerRenew, Issue, Renew, Revoke, Verify
from x509_provisioning_lab.v2.service import Service, Secrets
from x509_provisioning_lab.v2.api import Access, create_app
from fastapi.testclient import TestClient
from x509_provisioning_lab.v2.store import Store, digest, canonical
from x509_provisioning_lab.cli import resolve_lab_root, artifacts_directory
from x509_provisioning_lab.core import LabCAError
from x509_provisioning_lab.fault.models import RunDraft, Sources, json_data
from x509_provisioning_lab.fault.scope import FaultScope
from x509_provisioning_lab.fault.service import FaultService
from x509_provisioning_lab.fault.store import FaultStore, FaultLimits, FaultTx, PUBLIC_FILES

PW=Secrets(b'ws01-test-root-only-123',b'ws01-test-issuer-only-123',b'ws01-test-leaf-only-123')
ADMIN=FaultScope('admin',admin=True,private_export=True)
OP=FaultScope('operator',labs=frozenset({'lab'}),fault_access=True)
PRIVATE=FaultScope('exporter',labs=frozenset({'lab'}),fault_access=True,private_export=True)
OTHER=FaultScope('other',labs=frozenset({'other'}),fault_access=True)
PLAIN=FaultScope('normal',labs=frozenset({'lab'}),private_export=True)

class FaultStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='x509-ws01-');self.addCleanup(self.tmp.cleanup)
        self.artifacts=Path(self.tmp.name)/'artifacts';self.artifacts.mkdir()
        self.normal=Store(self.artifacts/'v2-repository');self.n=Service(self.normal,PW)
        self.n.create_lab(LabCreate(lab_id='lab'));self.n.create_root('lab',RootCreate())
        self.a=self.n.create_issuer('lab',IssuerCreate(issuer_id='ca-a'));self.b=self.n.create_issuer('lab',IssuerCreate(issuer_id='ca-b'))
        self.dut=self.n.issue('lab',Issue(subject_id='dut',issuer_id='ca-a',kind='dut'))
        self.peer=self.n.issue('lab',Issue(subject_id='peer',issuer_id='ca-b',kind='peer',role='server',san=[{'type':'DNS','value':'peer.lab.test'}]))
        self.s=FaultService.open(self.normal,self.artifacts,enabled=True);self.store=self.s.store
    def err(self,code,fn,*a,status=None,**kw):
        with self.assertRaises(LabError) as cm:fn(*a,**kw)
        self.assertEqual(cm.exception.code,code,str(cm.exception))
        if status:self.assertEqual(cm.exception.status,status)
        return cm.exception
    def req(self,**kw):return {'name':'peer test','dut_set_id':self.dut['certificate_set_id'],'peer_set_id':self.peer['certificate_set_id'],'target':'peer','fault_type':'missing_leaf',**kw}
    def scenario(self,scope=OP,lab='lab',idem=None,**kw):return self.s.create_scenario(scope,lab,self.req(**kw),idem=idem)
    def normal_snapshot(self):
        with closing(sqlite3.connect(self.normal.db)) as c, c:
            data={t:c.execute('SELECT * FROM '+t+' ORDER BY rowid').fetchall() for t in ('labs','objects','idempotency','audit')}
            ver=c.execute('PRAGMA user_version').fetchone()[0]
        return (ver,data,{p.relative_to(self.normal.objects).as_posix():digest(p.read_bytes()) for p in self.normal.objects.rglob('*') if p.is_file()})
    def fault_counts(self):
        with closing(sqlite3.connect(self.store.db)) as c, c:return tuple(c.execute('SELECT count(*) FROM '+t).fetchone()[0] for t in ('scenarios','runs','idempotency','audit'))
    def candidate(self,sc):
        """Test-only storage fixture. Never a production Inspector receipt."""
        sources=Sources.model_validate(sc['sources']);fmt=sc['recipe']['artifact_format'];target=sc['recipe']['target'];f=sc['recipe']['fault_type'];files={};present={};plans={};absent=[];malformed=[]
        with self.normal.transaction() as tx:
            for side in ('dut','peer'):
                ref=getattr(sources,side);src=tx.files(tx.record(ref.set_id))
                present[side]=[];plans[side]={'kind':'normal' if ref.key_exportable else 'external','source_set_id':ref.set_id}
                for stem,source in [('leaf.cert','leaf.cert.pem'),('intermediate.cert','intermediate.cert.pem'),('trust-anchor','root.cert.pem')]:
                    if source not in src:continue
                    name=f'{side}.{stem}.{fmt}';data=src[source] if fmt=='pem' else x509.load_pem_x509_certificate(src[source]).public_bytes(ser.Encoding.DER)
                    if side==target and ((stem=='leaf.cert' and f=='missing_leaf') or (stem=='intermediate.cert' and f=='missing_intermediate')):
                        absent.append(name);continue
                    if side==target and stem=='leaf.cert' and f in ('corrupt_leaf_pem','corrupt_leaf_der'):
                        data=b'INTENTIONAL INVALID FIXTURE BYTES';malformed.append(name)
                    files[name]=data
                    if stem!='trust-anchor':present[side].append(name)
                if side==target and f=='missing_leaf':present[side]=[]
                if fmt=='pem':
                    chain=f'{side}.certificate-chain.pem'
                    if side==target and f in ('missing_leaf','corrupt_leaf_pem'):absent.append(chain)
                    else:files[chain]=b''.join(files[n] for n in present[side])
                if side==target and f=='wrong_leaf_key':
                    key=ec.generate_private_key(ec.SECP256R1());files[f'{side}.fault-key.{fmt}']=key.private_bytes(ser.Encoding.PEM if fmt=='pem' else ser.Encoding.DER,ser.PrivateFormat.PKCS8,ser.BestAvailableEncryption(PW.leaf));plans[side]={'kind':'fault'}
        t=pki.now();reference=sc['recipe']['reference_time'].get('at',t)
        draft=RunDraft(generator_version='ws01-test-stub',reference_at=reference,snapshot_at=t,intended_changes=['Synthetic candidate for storage tests only'],expected_absent=absent,expected_malformed=malformed,presented_chain=present,key_plan=plans,inspection={'status':'INTENDED_FAULT_CONFIRMED','checks':['TEST STUB; no cryptographic fault assertion']})
        return sources,draft,files
    def publish(self,sc,scope=OP,idem=None,candidate=None):
        sources,draft,files=candidate or self.candidate(sc)
        return self.s.publish_inspected(scope,sc['lab_id'],sc['scenario_id'],draft,files,sources=sources,idem=idem)
    def test_schema_and_default_disabled_isolation(self):
        before=self.normal_snapshot()
        self.assertEqual(before[0],2)
        with closing(sqlite3.connect(self.store.db)) as c, c:
            self.assertEqual(c.execute('PRAGMA user_version').fetchone()[0],1)
            self.assertEqual({r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")},{'scenarios','runs','idempotency','audit'})
        self.assertEqual(self.store.base,self.artifacts/'fault-repository');self.assertEqual(self.normal_snapshot(),before)
        with tempfile.TemporaryDirectory() as d:
            self.err('FAULT_MODE_DISABLED',FaultService.open,self.normal,Path(d),enabled=False,status=403)
            self.assertEqual(list(Path(d).iterdir()),[])
        disabled=FaultService(self.normal,self.store)
        self.err('FAULT_MODE_DISABLED',disabled.get_catalog,ADMIN,status=403)
    def test_normal_http_isolated_from_fault_store_failure(self):
        normal_before=self.normal_snapshot();sc=self.scenario();r=self.publish(sc)
        (self.store.objects/r['fault_run_id']/'manifest.json').write_bytes(b'changed')
        self.err('FAULT_NOT_READY',self.s.readiness,ADMIN,status=503)
        with TestClient(create_app(self.n,Access('T'*40)),raise_server_exceptions=False) as client:
            self.assertEqual(client.get('/api/v1/health').status_code,200)
            self.assertEqual(client.get('/api/v1/ready').status_code,200)
            response=client.post('/api/v1/certificate-sets/'+self.dut['certificate_set_id']+'/verify',json={'check_key':False},headers={'Authorization':'Bearer '+'T'*40})
            self.assertEqual(response.status_code,200,response.text);self.assertEqual(response.json()['status'],'VALID_LAB')
            # WS-04 connects the route; normal service is still independent.
            self.assertEqual(client.get('/api/v1/fault-catalog').status_code,401)
            disabled=client.get('/api/v1/fault-catalog',headers={'Authorization':'Bearer '+'T'*40})
            self.assertEqual(disabled.status_code,403);self.assertEqual(disabled.json()['reason_code'],'FAULT_MODE_DISABLED')
        self.assertEqual(self.normal_snapshot(),normal_before)
    def test_scenario_fixed_sources_revision_pagination(self):
        sc=self.scenario(idem='original');before=self.s.get_scenario(OP,'lab',sc['scenario_id'])
        self.assertEqual(sc['sources']['dut']['generation'],1);self.assertEqual(sc['sources']['peer']['issuer_object_id'],self.b['id'])
        new=self.n.renew(self.peer['certificate_set_id'],Renew());self.assertNotEqual(new['certificate_set_id'],self.peer['certificate_set_id'])
        self.assertEqual(self.s.get_scenario(OP,'lab',sc['scenario_id']),before)
        rev=self.scenario(name='revision',revision_of=sc['scenario_id'],peer_set_id=new['certificate_set_id'])
        self.assertEqual(rev['recipe']['revision_of'],sc['scenario_id']);self.assertEqual(rev['sources']['peer']['generation'],2)
        page=self.s.scenarios(OP,'lab',limit=1);self.assertEqual(len(page['items']),1);self.assertIsNotNone(page['next_after'])
        rest=self.s.scenarios(OP,'lab',limit=1,after=page['next_after']);self.assertEqual(len(rest['items']),1);self.assertIsNone(rest['next_after'])
        self.assertEqual({page['items'][0]['scenario_id'],rest['items'][0]['scenario_id']},{sc['scenario_id'],rev['scenario_id']})
        reopened=FaultService.open(self.normal,self.artifacts,enabled=True);self.assertEqual(reopened.get_scenario(OP,'lab',sc['scenario_id']),before)
    def test_scenario_replay_conflict_and_actor_scope(self):
        sc=self.scenario(idem='same');self.assertEqual(self.scenario(idem='same'),sc)
        self.err('IDEMPOTENCY_CONFLICT',self.scenario,idem='same',name='different',status=409)
        other=self.scenario(scope=PRIVATE,idem='same');self.assertNotEqual(sc['scenario_id'],other['scenario_id'])
        self.assertEqual(self.fault_counts(),(2,0,2,2))
    def test_concurrent_scenario_and_run_replay(self):
        before=self.normal_snapshot()
        with ThreadPoolExecutor(max_workers=6) as ex:scs=list(ex.map(lambda _:self.scenario(idem='parallel'),range(6)))
        self.assertEqual(len({s['scenario_id'] for s in scs}),1);sc=scs[0]
        c=self.candidate(sc)
        with ThreadPoolExecutor(max_workers=6) as ex:runs=list(ex.map(lambda _:self.publish(sc,idem='parallel',candidate=c),range(6)))
        self.assertEqual(len({r['fault_run_id'] for r in runs}),1);self.assertEqual(self.fault_counts(),(1,1,2,2));self.assertEqual(len(list(self.store.objects.iterdir())),1)
        self.assertEqual(self.normal_snapshot(),before);self.assertEqual(self.s.readiness(ADMIN)['status'],'OK')
    def test_rc2_fault_real_journal_disappears_during_validation(self):
        from x509_provisioning_lab.fault import store
        self.scenario();journal=Path(str(self.store.db)+'-journal');original=store._regular
        for commit in (False,True):
            with self.subTest(commit=commit), closing(sqlite3.connect(self.store.db,isolation_level=None,timeout=30)) as writer:
                self.assertEqual(writer.execute('PRAGMA journal_mode=DELETE').fetchone()[0].lower(),'delete')
                writer.execute('BEGIN IMMEDIATE');writer.execute("UPDATE audit SET actor='fixture-review'")
                self.assertTrue(journal.is_file());seen=[]
                def finish(path,*args,**kwargs):
                    if path==journal and not seen:
                        self.assertTrue(journal.is_file());(writer.commit if commit else writer.rollback)()
                        self.assertFalse(journal.exists());seen.append(True)
                    return original(path,*args,**kwargs)
                with patch.object(store,'_regular',finish):
                    with self.store._connect() as c:self.assertEqual(c.execute('PRAGMA user_version').fetchone()[0],1)
                self.assertEqual(seen,[True])
            self.store.check_integrity()

    def test_rc2_fault_sidecar_real_and_dangling_links_refused(self):
        from link_test_support import redirected_file
        def check():
            with self.assertRaises(LabError) as cm:
                with self.store._connect():self.fail('Unsafe fault sidecar opened')
            self.assertEqual(cm.exception.code,'UNSAFE_PATH')
        for suffix in ('journal','wal','shm'):
            p=Path(str(self.store.db)+'-'+suffix);p.write_bytes(b'test-only-sidecar')
            try:
                with redirected_file(p,self.tmp.name,'test_fault_sidecar_'+suffix) as mode:
                    check()
                    if mode=='file_symlink':
                        target=p.resolve(strict=True);spare=target.with_name('temporarily-absent');target.rename(spare)
                        try:self.assertTrue(p.is_symlink());self.assertFalse(p.exists());check()
                        finally:spare.rename(target)
            finally:p.unlink()
        self.store.check_integrity()

    def test_rc2_fault_sidecar_file_types_io_and_missing_db(self):
        from types import SimpleNamespace
        import errno
        def check(code):
            with self.assertRaises(LabError) as cm:
                with self.store._connect():self.fail('Unsafe fault repository opened')
            self.assertEqual(cm.exception.code,code)
        target=Path(self.tmp.name)/'sidecar-target';target.write_bytes(b'test-only-sidecar')
        original=Path.lstat
        for suffix in ('journal','wal','shm'):
            p=Path(str(self.store.db)+'-'+suffix)
            os.link(target,p)
            try:check('FAULT_ARTIFACT_CORRUPT')
            finally:p.unlink()
            p.mkdir()
            try:check('FAULT_ARTIFACT_CORRUPT')
            finally:p.rmdir()
            p.write_bytes(b'test-only-sidecar');info=original(p)
            def marked(path,*args,**kwargs):
                if path==p:return SimpleNamespace(st_mode=info.st_mode,st_nlink=info.st_nlink,st_file_attributes=0x400)
                return original(path,*args,**kwargs)
            try:
                with patch.object(Path,'lstat',marked):check('UNSAFE_PATH')
            finally:p.unlink()
            for error in (PermissionError(errno.EACCES,'access denied'),OSError(errno.EIO,'I/O failure')):
                def broken(path,*args,**kwargs):
                    if path==p:raise error
                    return original(path,*args,**kwargs)
                with patch.object(Path,'lstat',broken):check('FAULT_NOT_READY')
        self.store.check_integrity();self.store.db.unlink();check('FAULT_NOT_READY');self.assertFalse(self.store.db.exists())

    def test_reruns_and_fixed_timestamp(self):
        sc=self.scenario(reference_time={'mode':'fixed','at':'2026-12-06T12:00:00+09:00'});a=self.publish(sc,idem='one');b=self.publish(sc,idem='two')
        self.assertNotEqual(a['fault_run_id'],b['fault_run_id']);self.assertEqual(a['reference_at'],'2026-12-06T03:00:00Z');self.assertEqual(a['reference_at'],b['reference_at']);self.assertEqual(a['sources'],b['sources']);self.assertEqual(self.s.replay_run(OP,'lab',sc['scenario_id'],idem='one'),a)
        first=self.s.runs(OP,'lab',sc['scenario_id'],limit=1);second=self.s.runs(OP,'lab',sc['scenario_id'],after=first['next_after'],limit=1)
        self.assertEqual({first['items'][0]['fault_run_id'],second['items'][0]['fault_run_id']},{a['fault_run_id'],b['fault_run_id']});self.assertEqual(self.fault_counts(),(1,2,2,3))
    def test_unauthorized_and_cross_lab(self):
        sc=self.scenario();r=self.publish(sc)
        self.err('UNAUTHORIZED',self.s.get_catalog,None,status=401);self.err('FORBIDDEN',self.s.get_catalog,PLAIN,status=403)
        self.err('FORBIDDEN',self.s.scenarios,OTHER,'lab',status=403)
        self.err('NOT_FOUND',self.s.get_scenario,OTHER,'lab',sc['scenario_id'],status=404)
        self.err('NOT_FOUND',self.s.get_run,OTHER,'lab',r['fault_run_id'],status=404)
        self.err('NOT_FOUND',self.s.get_run,ADMIN,'other',r['fault_run_id'],status=404)
        self.err('FORBIDDEN',self.s.readiness,OP,status=403);self.err('FORBIDDEN',self.s.audit,OP,'lab',status=403)
        self.err('FORBIDDEN',self.s.authorize_private_export,OP,'lab',r['fault_run_id'],'dut',status=403)
        self.assertEqual(self.s.authorize_private_export(PRIVATE,'lab',r['fault_run_id'],'dut')['source_set_id'],self.dut['certificate_set_id'])
        self.assertEqual(self.fault_counts(),(1,1,0,2))
    def test_cross_lab_source_and_revision_refused(self):
        sc=self.scenario();self.n.create_lab(LabCreate(lab_id='other',hierarchy='direct'));self.n.create_root('other',RootCreate())
        foreign=self.n.issue('other',Issue(subject_id='remote',issuer_id='root',role='server',san=[{'type':'DNS','value':'remote.lab.test'}]))
        self.err('NOT_FOUND',self.scenario,peer_set_id=foreign['certificate_set_id'],status=404)
        self.err('NOT_FOUND',self.s.create_scenario,ADMIN,'other',self.req(revision_of=sc['scenario_id']),status=404)
        self.assertEqual(self.fault_counts(),(1,0,0,1))
    def test_wrong_intermediate_binding_and_same_issuer_rejected(self):
        sc=self.scenario(fault_type='wrong_intermediate',parameters={'replacement_issuer_object_id':self.a['id']})
        self.assertEqual(sc['sources']['replacement_issuer']['object_id'],self.a['id'])
        self.err('FAULT_NOT_APPLICABLE',self.scenario,fault_type='wrong_intermediate',parameters={'replacement_issuer_object_id':self.b['id']})
        same=self.n.renew_issuer('lab','ca-b',IssuerRenew(key_mode='reuse'))
        self.err('FAULT_NOT_APPLICABLE',self.scenario,fault_type='wrong_intermediate',parameters={'replacement_issuer_object_id':same['id']})
    def test_mixed_generation_key_and_issuer_checks(self):
        same=self.n.renew(self.peer['certificate_set_id'],Renew(key_mode='reuse'))
        self.err('FAULT_NOT_APPLICABLE',self.scenario,fault_type='mixed_generation',parameters={'replacement_set_id':same['certificate_set_id'],'component':'key'})
        self.err('FAULT_NOT_APPLICABLE',self.scenario,fault_type='mixed_generation',parameters={'replacement_set_id':same['certificate_set_id'],'component':'intermediate'})
        new=self.n.renew(same['certificate_set_id'],Renew(issuer_id='ca-a'))
        for component in ('key','intermediate'):
            sc=self.scenario(fault_type='mixed_generation',parameters={'replacement_set_id':new['certificate_set_id'],'component':component})
            self.assertEqual(sc['sources']['replacement_set']['generation'],3)
    def test_static_role_identity_and_overlay_checks(self):
        self.err('FAULT_NOT_APPLICABLE',self.scenario,fault_type='wrong_eku',parameters={'verify_purpose':'client'})
        self.err('FAULT_NOT_APPLICABLE',self.scenario,fault_type='san_mismatch',reference_identity={'type':'DNS','value':'wrong.lab.test'})
        self.assertEqual(self.scenario(fault_type='san_mismatch',reference_identity={'type':'DNS','value':'Peer.Lab.Test.'})['recipe']['reference_identity']['value'],'peer.lab.test')
        same=self.n.renew(self.peer['certificate_set_id'],Renew(issuer_id='ca-a'))
        self.err('FAULT_NOT_APPLICABLE',self.scenario,peer_set_id=same['certificate_set_id'],fault_type='issuer_revoked_overlay')
        self.scenario(fault_type='issuer_revoked_overlay')
    def test_direct_mode_applicability(self):
        self.n.create_lab(LabCreate(lab_id='direct',hierarchy='direct'));self.n.create_root('direct',RootCreate())
        a=self.n.issue('direct',Issue(subject_id='a',issuer_id='root'));b=self.n.issue('direct',Issue(subject_id='b',issuer_id='root',role='server',san=[{'type':'DNS','value':'direct.lab.test'}]))
        req=self.req(dut_set_id=a['certificate_set_id'],peer_set_id=b['certificate_set_id'])
        sc=self.s.create_scenario(ADMIN,'direct',req);self.assertEqual(sc['sources']['dut']['chain_depth'],2);self.publish(sc,scope=ADMIN)
        for f in ('missing_intermediate','expired_intermediate','issuer_revoked_overlay','pathlen_exceeded'):
            self.err('FAULT_NOT_APPLICABLE',self.s.create_scenario,ADMIN,'direct',{**req,'fault_type':f})
    def test_external_csr_key_permission(self):
        key=ec.generate_private_key(ec.SECP256R1());csr=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'external')])).sign(key,hashes.SHA256())
        external=self.n.issue('lab',Issue(subject_id='external',issuer_id='ca-b',role='server',key_source='csr',csr_pem=csr.public_bytes(ser.Encoding.PEM).decode(),san=[{'type':'DNS','value':'external.lab.test'}]))
        self.err('FAULT_NOT_APPLICABLE',self.scenario,peer_set_id=external['certificate_set_id'],fault_type='wrong_leaf_key')
        sc=self.scenario(peer_set_id=external['certificate_set_id']);r=self.publish(sc)
        self.err('KEY_NOT_AVAILABLE',self.s.authorize_private_export,PRIVATE,'lab',r['fault_run_id'],'peer',status=409)
    def test_intentional_absence_and_added_file_corruption(self):
        sc=self.scenario();r=self.publish(sc,idem='missing');id=r['fault_run_id'];path=self.store.objects/id
        self.assertNotIn('leaf.cert.pem',self.s.public_artifacts(OP,'lab',id,'peer'));self.assertNotIn('certificate-chain.pem',self.s.public_artifacts(OP,'lab',id,'peer'));self.assertEqual(self.s.readiness(ADMIN)['status'],'OK')
        (path/'peer.leaf.cert.pem').write_bytes(b'extra');self.err('FAULT_ARTIFACT_CORRUPT',self.s.get_run,OP,'lab',id,status=409);self.err('FAULT_ARTIFACT_CORRUPT',self.s.replay_run,OP,'lab',sc['scenario_id'],idem='missing',status=409);self.err('FAULT_NOT_READY',self.s.readiness,ADMIN,status=503)
    def test_intentional_malformed_bytes_and_actual_tampering(self):
        for fmt in ('pem','der'):
            sc=self.scenario(fault_type='corrupt_leaf_'+fmt,artifact_format=fmt);r=self.publish(sc,idem='corrupt-'+fmt);id=r['fault_run_id'];public=self.s.public_artifacts(OP,'lab',id,'peer');self.assertEqual(public['leaf.cert.'+fmt],b'INTENTIONAL INVALID FIXTURE BYTES');self.assertEqual(self.s.readiness(ADMIN)['status'],'OK')
            path=self.store.objects/id/('peer.leaf.cert.'+fmt);original=path.read_bytes();path.write_bytes(b'tampered');self.err('FAULT_ARTIFACT_CORRUPT',self.s.public_artifacts,OP,'lab',id,'peer',status=409);path.write_bytes(original)
    def test_private_and_evidence_files_hash_not_public(self):
        sc=self.scenario(fault_type='wrong_leaf_key');sources,draft,files=self.candidate(sc)
        files['peer.evidence-root.cert.pem']=files['peer.trust-anchor.pem'];r=self.publish(sc,candidate=(sources,draft,files));id=r['fault_run_id'];p=self.s.public_artifacts(PRIVATE,'lab',id,'peer')
        self.assertNotIn('fault-key.pem',p);self.assertNotIn('evidence-root.cert.pem',p);self.assertNotIn('peer.fault-key.pem',r['artifact_sha256']);self.assertNotIn('peer.evidence-root.cert.pem',r['artifact_sha256'])
        with self.store.transaction() as tx:m,actual=tx.run('lab',id);self.assertIn('peer.fault-key.pem',actual)
        self.assertEqual(self.s.authorize_private_export(PRIVATE,'lab',id,'peer'),{'kind':'fault'})
        keypath=self.store.objects/id/'peer.fault-key.pem';keypath.write_bytes(b'changed');self.err('FAULT_ARTIFACT_CORRUPT',self.s.get_run,OP,'lab',id)
    def test_reject_unencrypted_and_misplaced_der_key(self):
        sc=self.scenario(fault_type='wrong_leaf_key',artifact_format='der');sources,draft,files=self.candidate(sc)
        key=ec.generate_private_key(ec.SECP256R1());plain=key.private_bytes(ser.Encoding.DER,ser.PrivateFormat.PKCS8,ser.NoEncryption())
        self.err('INVALID_ARTIFACT',self.publish,sc,candidate=(sources,draft,{**files,'peer.fault-key.der':plain}))
        self.err('INVALID_ARTIFACT',self.publish,sc,candidate=(sources,draft,{**files,'peer.leaf.cert.der':plain}))
        self.err('INVALID_ARTIFACT',self.publish,sc,candidate=(sources,draft,{**files,'peer.trust-anchor.der':files['peer.fault-key.der']}))
        self.assertEqual(self.fault_counts(),(1,0,0,1));self.publish(sc,candidate=(sources,draft,files))
    def test_missing_audit_row_and_db_corruption_detected(self):
        sc=self.scenario();self.publish(sc)
        with closing(sqlite3.connect(self.store.db)) as c,c:c.execute("DELETE FROM audit WHERE action='publish-run'")
        self.err('FAULT_NOT_READY',self.s.readiness,ADMIN)
        self.normal.check_integrity()
    def test_missing_intermediate_storage(self):
        sc=self.scenario(fault_type='missing_intermediate');r=self.publish(sc);p=self.s.public_artifacts(OP,'lab',r['fault_run_id'],'peer')
        self.assertNotIn('intermediate.cert.pem',p);self.assertEqual(p['certificate-chain.pem'],p['leaf.cert.pem']);self.assertEqual(self.s.readiness(ADMIN)['status'],'OK')
    def test_manifest_db_hash_and_source_binding_checks(self):
        sc=self.scenario();src,draft,files=self.candidate(sc);bad=src.model_copy(update={'peer':src.peer.model_copy(update={'generation':9})})
        self.err('BASELINE_NOT_VALID',self.s.publish_inspected,OP,'lab',sc['scenario_id'],draft,files,sources=bad,status=409)
        r=self.publish(sc);path=self.store.objects/r['fault_run_id']/'manifest.json';original=path.read_bytes();path.write_bytes(original+b' ');self.err('FAULT_ARTIFACT_CORRUPT',self.s.get_run,OP,'lab',r['fault_run_id']);path.write_bytes(original)
        with closing(sqlite3.connect(self.store.db)) as c, c:c.execute('UPDATE scenarios SET record_json=? WHERE id=?',('{}',sc['scenario_id']))
        self.err('FAULT_REPOSITORY_CORRUPT',self.s.get_scenario,OP,'lab',sc['scenario_id']);self.err('FAULT_NOT_READY',self.s.readiness,ADMIN)
    def test_no_normal_read_on_run_replay_after_source_removed(self):
        sc=self.scenario();r=self.publish(sc,idem='one')
        # Only test temp normal artifact is removed. Fault replay is historical.
        (self.normal.objects/self.peer['certificate_set_id']/'leaf.key.pem').unlink()
        self.assertEqual(self.s.replay_run(OP,'lab',sc['scenario_id'],idem='one'),r)
        self.assertIn('trust-anchor.pem',self.s.public_artifacts(OP,'lab',r['fault_run_id'],'peer'))
        self.err('KEY_NOT_AVAILABLE',self.s.authorize_private_export,PRIVATE,'lab',r['fault_run_id'],'peer',status=409)
        self.err('ARTIFACT_CORRUPT',self.scenario)
    def test_quota_and_request_validation(self):
        self.store.limits=FaultLimits(scenarios_per_lab=1,runs_per_lab=1)
        sc=self.scenario(idem='same');self.assertEqual(self.scenario(idem='same'),sc);self.err('FAULT_QUOTA_EXCEEDED',self.scenario,status=409)
        r=self.publish(sc,idem='one');self.assertEqual(self.publish(sc,idem='one'),r);self.err('FAULT_QUOTA_EXCEEDED',self.publish,sc,idem='two',status=409)
        self.err('FAULT_REQUEST_TOO_LARGE',self.s.parse_scenario_json,b' '*65537,status=413)
        e=self.err('INVALID_REQUEST',self.s.create_scenario,OP,'lab',self.req(unknown='sentinel-sensitive-value'),status=422);self.assertNotIn('sentinel-sensitive-value',e.detail)
        for key in ('','a b','x'*129,'あ'):
            self.err('INVALID_IDEMPOTENCY_KEY',self.scenario,idem=key)
    def test_run_byte_limit_invalid_path_and_inventory(self):
        sc=self.scenario();sources,draft,files=self.candidate(sc);before=self.fault_counts()
        self.err('INVALID_ARTIFACT',self.publish,sc,candidate=(sources,draft,{**files,'../escape':b'x'}))
        self.err('INVALID_ARTIFACT',self.publish,sc,candidate=(sources,draft,{**files,'peer.ca.key.pem':b'x'}))
        self.err('FAULT_ARTIFACT_CORRUPT',self.publish,sc,candidate=(sources,draft,{**files,'peer.leaf.cert.pem':b'x'}))
        self.store.limits=FaultLimits(run_bytes=64);self.err('FAULT_QUOTA_EXCEEDED',self.publish,sc,candidate=(sources,draft,files))
        self.assertEqual(self.fault_counts(),before);self.assertEqual(list(self.store.objects.iterdir()),[])
    def test_controlled_failure_after_stage_or_rename_rolls_back(self):
        sc=self.scenario();c=self.candidate(sc);before=self.fault_counts()
        from x509_provisioning_lab.fault import store as mod
        orig=mod.write_file;calls=[]
        def fail_second(p,data):
            calls.append(p)
            if len(calls)==2:raise OSError('synthetic disk write failure')
            return orig(p,data)
        with patch.object(mod,'write_file',side_effect=fail_second):self.err('FAULT_NOT_READY',self.publish,sc,idem='retry',candidate=c)
        self.assertEqual(self.fault_counts(),before);self.assertEqual(list(self.store.objects.iterdir()),[])
        with patch.object(FaultTx,'finish',side_effect=RuntimeError('synthetic pre-commit failure')):
            with self.assertRaises(RuntimeError):self.publish(sc,idem='retry',candidate=c)
        self.assertEqual(self.fault_counts(),before);self.assertEqual(list(self.store.objects.iterdir()),[])
        self.publish(sc,idem='retry',candidate=c);self.assertEqual(self.fault_counts(),(1,1,1,2))
    def test_process_crash_after_publish_before_db_commit(self):
        sc=self.scenario();sources,draft,files=self.candidate(sc);before=self.normal_snapshot();counts=self.fault_counts()
        # Real subprocess terminates before the SQLite transaction commits.
        payload=canonical({'scenario_id':sc['scenario_id'],'draft':json_data(draft),'files':{n:b.hex() for n,b in files.items()}})
        input_path=Path(self.tmp.name)/'crash-input.json';input_path.write_bytes(payload)
        code="""import json,os,sys
from pathlib import Path
from x509_provisioning_lab.fault.store import FaultStore
from x509_provisioning_lab.fault.models import RunDraft
s=FaultStore(Path(sys.argv[1]));p=json.loads(Path(sys.argv[2]).read_bytes())
with s.transaction(write=True) as tx:
    tx.publish('lab',p['scenario_id'],RunDraft.model_validate(p['draft']),{n:bytes.fromhex(v) for n,v in p['files'].items()})
    os._exit(73)
"""
        src=Path(__file__).resolve().parents[1]/'src';env={**os.environ,'PYTHONPATH':str(src)}
        cp=subprocess.run([sys.executable,'-c',code,str(self.artifacts),str(input_path)],env=env,capture_output=True,timeout=30);self.assertEqual(cp.returncode,73,cp.stderr.decode())
        self.assertEqual(self.fault_counts(),counts);self.assertEqual(len(list(self.store.objects.iterdir())),1)
        self.err('FAULT_NOT_READY',self.s.readiness,ADMIN,status=503);self.err('FAULT_NOT_READY',FaultStore,self.artifacts,status=503)
        self.err('FAULT_NOT_READY',self.scenario,status=503);self.assertEqual(self.normal_snapshot(),before);self.normal.check_integrity()
    def test_db_disappearance_not_reinitialized(self):
        sc=self.scenario();r=self.publish(sc);save=self.store.db.with_name('saved-db');self.store.db.rename(save)
        self.err('FAULT_NOT_READY',self.s.readiness,ADMIN,status=503);self.err('FAULT_NOT_READY',FaultStore,self.artifacts,status=503)
        self.assertFalse(self.store.db.exists());save.rename(self.store.db);self.assertEqual(self.s.readiness(ADMIN)['status'],'OK')
    def test_audit_and_replay_metadata_corruption(self):
        sc=self.scenario(idem='s');r=self.publish(sc,idem='r');audit=self.s.audit(ADMIN,'lab');self.assertEqual(len(audit['items']),2)
        for item in audit['items']:self.assertEqual(set(item),{'id','actor','lab_id','action','target_id','at'})
        for pw in (PW.root,PW.intermediate,PW.leaf):self.assertNotIn(pw,self.store.db.read_bytes())
        with closing(sqlite3.connect(self.store.db)) as c, c:c.execute('UPDATE idempotency SET response_json=? WHERE operation=?',('{}','run:'+sc['scenario_id']))
        self.err('FAULT_REPOSITORY_CORRUPT',self.s.replay_run,OP,'lab',sc['scenario_id'],idem='r');self.err('FAULT_NOT_READY',self.s.readiness,ADMIN)
    def test_legacy_reserved_root_and_normal_ids_separated(self):
        for root in ('fault-repository','FAULT-REPOSITORY','fault-repository.','fault-repository ','fault-repository/sub','artifacts/fault-repository',str(artifacts_directory()/'fault-repository'/'sub')):
            with self.subTest(root=root),self.assertRaises(LabCAError) as cm:resolve_lab_root(Path(root))
            self.assertEqual(cm.exception.code,'RESERVED_ROOT')
        sc=self.scenario();r=self.publish(sc);self.err('INVALID_ID',self.n.get_set,r['fault_run_id']);self.err('INVALID_ID',self.s.get_run,OP,'lab',self.peer['certificate_set_id'])
    def test_symlink_and_hardlink_refused(self):
        from link_test_support import redirected_file
        sc=self.scenario();r=self.publish(sc);p=self.store.objects/r['fault_run_id']/'peer.trust-anchor.pem';data=p.read_bytes()
        with redirected_file(p,self.tmp.name,'test_symlink_and_hardlink_refused'):
            self.err('UNSAFE_PATH',self.s.get_run,OP,'lab',r['fault_run_id'])
        self.s.get_run(OP,'lab',r['fault_run_id'])
        # Always exercise the independent hardlink guard, including when a
        # Windows directory Junction was required for the preceding check.
        target=Path(self.tmp.name)/'hardlink-target';target.write_bytes(data);p.unlink()
        os.link(target,p)
        self.assertGreater(p.lstat().st_nlink,1)
        self.err('FAULT_ARTIFACT_CORRUPT',self.s.get_run,OP,'lab',r['fault_run_id'])
    @unittest.skipUnless(os.name=='nt','Windows real Junction test')
    def test_windows_fault_junction_reserved(self):
        # Test the dedicated repository guard, not just an outside-root path.
        alternate=self.artifacts/'alternate';alternate.mkdir();path=alternate/'fault-repository'
        from link_test_support import create_directory_junction
        create_directory_junction(path,self.store.base)
        try:self.err('UNSAFE_PATH',FaultStore,alternate)
        finally:os.rmdir(path)
        with tempfile.TemporaryDirectory(dir=artifacts_directory(),prefix='ws01-junction-') as d:
            parent=Path(d);target=parent/'target';target.mkdir();alias=parent/'alias'
            create_directory_junction(alias,target)
            try:
                with self.assertRaises(LabCAError) as cm:resolve_lab_root(alias)
                self.assertEqual(cm.exception.code,'ROOT_LINK_REJECTED')
            finally:os.rmdir(alias)
