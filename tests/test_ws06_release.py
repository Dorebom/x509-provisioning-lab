"""Release packaging invariants; no remote service or existing lab required."""
import json
from pathlib import Path
import shutil
import subprocess
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import package_source as pkg
import verify_archive as verifier
import check_release_matrix as matrix
from test_ws06_integration_gate import synthetic_compatibility, synthetic_progress
from ws06_gate import check_inventory
from ws07_gate import check_outcomes, required_ids, JUNCTION_IDS
FIXTURE_COMMIT="a"*40
class ReleaseTests(unittest.TestCase):
    def _archive_bytes(self, directory):
        result = pkg.package(Path(directory))
        return (Path(directory) / result['archive']).read_bytes()

    def _reject_noncanonical_bytes(self, directory, raw):
        path = Path(directory) / 'modified.zip'
        path.write_bytes(raw)
        # Prove the mutation retains readable members and valid manifest.
        self.assertEqual(verifier.verify(path)['status'], 'PASS')
        with self.assertRaisesRegex(ValueError, '^NONCANONICAL_ZIP_BYTES$'):
            verifier.verify(path, canonical=True)

    def test_rc2_rejects_prepended_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            raw = self._archive_bytes(d)
            self._reject_noncanonical_bytes(d, b'non-member prefix fixture\x00' + raw)

    def test_rc2_rejects_appended_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            raw = self._archive_bytes(d)
            self._reject_noncanonical_bytes(d, raw + b'non-member suffix fixture\x00')

    def test_rc2_rejects_gap_before_central_directory(self):
        with tempfile.TemporaryDirectory() as d:
            raw = self._archive_bytes(d)
            with zipfile.ZipFile(Path(d) / f'{pkg.PACKAGE_STEM}_SOURCE.zip') as z:
                offset = z.start_dir
            gap = b'non-member gap fixture'
            mutated = bytearray(raw[:offset] + gap + raw[offset:])
            # Update EOCD central-directory offset so member parsing still
            # succeeds; the gap itself is outside all member data.
            self.assertEqual(mutated[-22:-18], b'PK\x05\x06')
            struct.pack_into('<I', mutated, len(mutated) - 6, offset + len(gap))
            self._reject_noncanonical_bytes(d, mutated)

    def test_rc2_rejects_local_header_metadata_change(self):
        with tempfile.TemporaryDirectory() as d:
            mutated = bytearray(self._archive_bytes(d))
            self.assertEqual(mutated[:4], b'PK\x03\x04')
            # Change local DOS time only, leaving central metadata untouched.
            mutated[10] ^= 1
            self._reject_noncanonical_bytes(d, mutated)

    def test_rc2_rejects_central_unchecked_metadata_change(self):
        with tempfile.TemporaryDirectory() as d:
            mutated = bytearray(self._archive_bytes(d))
            with zipfile.ZipFile(Path(d) / f'{pkg.PACKAGE_STEM}_SOURCE.zip') as z:
                offset = z.start_dir
            self.assertEqual(mutated[offset:offset+4], b'PK\x01\x02')
            # Central internal file attributes were not checked by RC1.
            mutated[offset+36] ^= 1
            self._reject_noncanonical_bytes(d, mutated)

    def test_rc2_verifies_and_hashes_one_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            raw = self._archive_bytes(d)
            path = Path(d) / f'{pkg.PACKAGE_STEM}_SOURCE.zip'
            with patch.object(Path, 'read_bytes', side_effect=[raw, b'different bytes']) as read:
                result = verifier.verify(path, canonical=True)
            self.assertEqual(read.call_count, 1)
            self.assertEqual(result['zip_sha256'], pkg.digest(raw))

    def test_rc2_cli_rejects_wrapped_archive(self):
        with tempfile.TemporaryDirectory() as d:
            raw = self._archive_bytes(d)
            path = Path(d) / 'wrapped.zip'
            path.write_bytes(b'prefix' + raw + b'suffix')
            result = subprocess.run([sys.executable, str(ROOT/'scripts'/'verify_archive.py'),
                                     str(path), '--canonical'], capture_output=True, check=False, timeout=30)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stdout), {'status':'FAIL','reason':'NONCANONICAL_ZIP_BYTES'})

    def test_canonical_order_and_zip_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            result=pkg.package(Path(d));path=Path(d)/result['archive'];v=verifier.verify(path,canonical=True)
            self.assertEqual(v['status'],'PASS')
            with zipfile.ZipFile(path) as z:
                self.assertEqual(z.namelist(),sorted(z.namelist(),key=lambda n:n.encode('utf-8')))
                self.assertTrue(all(i.compress_type==zipfile.ZIP_STORED for i in z.infolist()))
            bad=Path(d)/'reordered.zip'
            with zipfile.ZipFile(path) as source,zipfile.ZipFile(bad,'w') as dest:
                for i in reversed(source.infolist()):dest.writestr(i,source.read(i.filename))
            self.assertEqual(verifier.verify(bad)['status'],'PASS')
            with self.assertRaisesRegex(ValueError,'NONCANONICAL_ZIP_ORDER'):verifier.verify(bad,canonical=True)
    def test_collect_order_independent_of_path_enumeration(self):
        baseline=pkg.collect();original=Path.rglob
        def reverse(self,*args,**kwargs):return iter(reversed(list(original(self,*args,**kwargs))))
        with patch.object(Path,'rglob',reverse):self.assertEqual(pkg.collect(),baseline)
    def test_git_checkout_crlf_config_preserves_release_bytes(self):
        git=shutil.which('git');self.assertIsNotNone(git,'Git required for release byte verification')
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);src=base/'src';src.mkdir();entries=pkg.collect()
            for name,body in entries:
                p=src/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(body)
            def run(*args,cwd=src):return subprocess.run([git,*args],cwd=cwd,check=True,capture_output=True,timeout=30)
            run('init','-q');run('config','core.autocrlf','false');run('add','-f','--','.');run('-c','user.name=Release Test','-c','user.email=release@example.invalid','commit','-qm','fixture')
            with patch.object(pkg,'BASE',src):first=pkg.package(base/'first')
            for setting in ('true','input'):
                dest=base/setting;run('clone','-q','--config','core.autocrlf='+setting,str(src),str(dest),cwd=base)
                with patch.object(pkg,'BASE',dest):second=pkg.package(base/('out-'+setting))
                self.assertEqual(second['archive_sha256'],first['archive_sha256']);self.assertEqual(second['manifest_sha256'],first['manifest_sha256'])
                self.assertEqual((base/'first'/first['archive']).read_bytes(),(base/('out-'+setting)/second['archive']).read_bytes())
    def test_canonical_archive_rejects_extra_runtime_and_wrong_hash(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'bad.zip';file='secrets.sqlite3';body=b'disposable fixture'
            def write(content,hash_content):
                manifest=f'{pkg.digest(hash_content)}  {file}\n'.encode()
                with zipfile.ZipFile(p,'w') as z:
                    for n,b in [('MANIFEST.sha256',manifest),(file,content)]:
                        i=zipfile.ZipInfo(pkg.ROOT_NAME+'/'+n,(2026,12,6,0,0,4));i.create_system=3;i.external_attr=0o100644<<16;z.writestr(i,b)
            write(body,body)
            with self.assertRaisesRegex(ValueError,'UNEXPECTED_SOURCE_MEMBER'):verifier.verify(p,canonical=True)
            write(b'modified',body)
            with self.assertRaises(ValueError):verifier.verify(p,canonical=True)
            with zipfile.ZipFile(p,'w') as z:
                i=zipfile.ZipInfo(pkg.ROOT_NAME+'/MANIFEST.sha256',(2026,12,6,0,0,4));i.create_system=3;i.external_attr=0o100644<<16;z.writestr(i,b'')
            with self.assertRaisesRegex(ValueError,'REQUIRED_SOURCE_MISSING'):verifier.verify(p,canonical=True)
    def _matrix_fixture(self, base):
        generated = base / 'generated'
        receipt = pkg.package(generated)
        identity = {k: receipt[k] for k in matrix.IDENTITY}
        for (os, py), folder in matrix.EXPECTED.items():
            directory = base / folder
            directory.mkdir()
            shutil.copyfile(generated / matrix.ARCHIVE, directory / matrix.ARCHIVE)
            shutil.copyfile(generated / matrix.RECEIPT, directory / matrix.RECEIPT)
            r = {'work_package': 'WS-02C-FIX01', 'revision': matrix.REVISION, 'source_commit': FIXTURE_COMMIT, 'status': 'PASS', 'errors': [], 'require_real_symlinks': True,
                 'python': py + '.1', 'platform': 'Windows-11' if os.startswith('windows') else 'Linux-test',
                 'tests': {'total': matrix.MIN_TESTS, 'skipped': [] if os.startswith('windows') else sorted(matrix.JUNCTIONS)},
                 'link_checks': dict.fromkeys(matrix.LINKS, 'file_symlink'),
                 'checks': {k: {'exit_code': 0} for k in ('openssl', 'tests', 'compatibility', 'package', 'archive-validation')},
                 'archive_identity': identity.copy()}
            r['checks']['tests'].update(timed_out=False, timeout_seconds=1200 if os.startswith('windows') else 600)
            r['test_progress'] = {'valid': True, 'started': matrix.MIN_TESTS, 'finished': matrix.MIN_TESTS, 'in_flight': None}
            progress=directory/'test-progress.txt'
            ids=sorted(required_ids());skip=set() if os.startswith('windows') else JUNCTION_IDS
            progress.write_text(''.join(json.dumps({'event':'START','test':t})+'\n'+json.dumps({'event':'FINISH','test':t,'seconds':0.1,'outcome':'SKIP' if t in skip else 'PASS'})+'\n' for t in ids),encoding='utf-8')
            count=len(ids)
            r['final_outcomes']=check_outcomes(progress,count,os.startswith('windows'))
            r['test_inventory']=check_inventory(directory/'test-progress.txt',count)
            r['compatibility']=synthetic_compatibility()
            (directory/'compatibility.txt').write_text(json.dumps(r['compatibility']),encoding='utf-8')
            path = directory / 'integration-ci.json'
            path.write_text(json.dumps(r), encoding='utf-8')
        return path, r

    def test_matrix_gate_rejects_mismatch_and_missing_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            path, r = self._matrix_fixture(base)
            self.assertEqual(matrix.check(base, expected_source_commit=FIXTURE_COMMIT)['jobs'], 4)
            r['source_commit']='b'*40;path.write_text(json.dumps(r), encoding='utf-8')
            with self.assertRaisesRegex(ValueError,'source commit mismatch'):
                matrix.check(base, expected_source_commit=FIXTURE_COMMIT)
            r['source_commit']=FIXTURE_COMMIT;path.write_text(json.dumps(r), encoding='utf-8')
            for revision in ('RC1', 'RC2', 'RELEASE_ASSESSMENT_RC1', 'RELEASE_ASSESSMENT_RC2', 'RELEASE_FINALIZATION', 'FINAL', 'FOUNDATION', 'FOUNDATION_FIX01', 'VALIDITY_GENERATION', 'CERTIFICATE_RENEWAL', 'FAILURE_ROLLBACK', 'FAILURE_ROLLBACK_FIX01', 'SCENARIO_API', 'INTEGRATION_COMPATIBILITY', 'INTEGRATION_COMPATIBILITY_FIX01'):
                r['revision'] = revision
                path.write_text(json.dumps(r), encoding='utf-8')
                with self.assertRaisesRegex(ValueError, 'Invalid job evidence'):
                    matrix.check(base, expected_source_commit=FIXTURE_COMMIT)
            r['revision'] = matrix.REVISION; r['tests']['total'] = matrix.MIN_TESTS-1
            path.write_text(json.dumps(r), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Test evidence incomplete'):
                matrix.check(base, expected_source_commit=FIXTURE_COMMIT)
            r['tests']['total'] = matrix.MIN_TESTS
            for key, value in [('timed_out', True), ('timeout_seconds', 1)]:
                original = r['checks']['tests'][key]
                r['checks']['tests'][key] = value
                path.write_text(json.dumps(r), encoding='utf-8')
                with self.assertRaisesRegex(ValueError, 'progress or timeout'):
                    matrix.check(base, expected_source_commit=FIXTURE_COMMIT)
                r['checks']['tests'][key] = original
            r['test_progress']['finished'] -= 1
            path.write_text(json.dumps(r), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'progress or timeout'):
                matrix.check(base, expected_source_commit=FIXTURE_COMMIT)
            r['test_progress']['finished'] += 1
            r['archive_identity']['archive_sha256'] = 'c'*64
            path.write_text(json.dumps(r), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'mismatch'):
                matrix.check(base, expected_source_commit=FIXTURE_COMMIT)
            del r['archive_identity']['archive_sha256']
            path.write_text(json.dumps(r), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'incomplete'):
                matrix.check(base, expected_source_commit=FIXTURE_COMMIT)
            path.unlink()
            with self.assertRaises(OSError):
                matrix.check(base, expected_source_commit=FIXTURE_COMMIT)

    def test_final_receipt_is_build_metadata_not_approval(self):
        with tempfile.TemporaryDirectory() as d:
            r = pkg.package(Path(d))
            self.assertEqual(r['archive'], matrix.ARCHIVE)
            self.assertEqual(r['work_package'], 'WS02C_FIX01_DURABLE_STOP')
            self.assertEqual(r['review_status'], 'DEVELOPMENT_BUILD')
            self.assertEqual(r['usage'], 'TEST_ONLY')
            self.assertEqual(json.loads((Path(d) / matrix.RECEIPT).read_text(encoding='utf-8'))['archive_sha256'], r['archive_sha256'])

    def test_matrix_gate_requires_actual_archive_receipt_and_checkout_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            path, r = self._matrix_fixture(base)
            manifest = r['archive_identity']['manifest_sha256']
            self.assertTrue(matrix.check(base, expected_source_commit=FIXTURE_COMMIT, expected_manifest_sha256=manifest)['actual_archive_bytes_compared'])
            with self.assertRaisesRegex(ValueError, 'checked-out source manifest'):
                matrix.check(base, expected_source_commit=FIXTURE_COMMIT, expected_manifest_sha256='f'*64)
            archive = path.parent / matrix.ARCHIVE
            raw = archive.read_bytes()
            archive.write_bytes(raw + b'outside-archive')
            with self.assertRaisesRegex(ValueError, 'Archive bytes differ'):
                matrix.check(base, expected_source_commit=FIXTURE_COMMIT)
            archive.unlink()
            with self.assertRaises(OSError):
                matrix.check(base, expected_source_commit=FIXTURE_COMMIT)
            archive.write_bytes(raw)
            receipt = path.parent / matrix.RECEIPT
            metadata = json.loads(receipt.read_text(encoding='utf-8'))
            metadata['work_package'] = 'WS06_RC2'
            receipt.write_text(json.dumps(metadata), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Invalid final receipt'):
                matrix.check(base, expected_source_commit=FIXTURE_COMMIT)
