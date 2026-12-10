"""Validate all four strict WS-07 final jobs, actual canonical ZIPs and receipts."""
import hashlib
import json
import re
import sys
import zipfile
from pathlib import Path

if __package__:
    from .ci_diagnostics import test_timeout_seconds
    from .ws06_gate import check_inventory, check_compatibility
    from .verify_archive import verify
    from .package_source import VERSION, TARGET_RELEASE, WORK_PACKAGE, PACKAGE_STEM, REVIEW_STATUS
else:
    from ci_diagnostics import test_timeout_seconds
    from ws06_gate import check_inventory, check_compatibility
    from verify_archive import verify
    from package_source import VERSION, TARGET_RELEASE, WORK_PACKAGE, PACKAGE_STEM, REVIEW_STATUS

if __package__:
    from .ws07_gate import MIN_TESTS, REVISION, check_commit, check_outcomes, checked_out_commit
else:
    from ws07_gate import MIN_TESTS, REVISION, check_commit, check_outcomes, checked_out_commit
ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {(os, py): f'x509lab-v050-ws02c-fix01-{os}-py{py}' for os in ('ubuntu-latest', 'windows-latest') for py in ('3.11', '3.13')}
LINKS = {'test_symlink_and_hardlink_refused', 'test_T19_paths_and_no_secret_export', 'test_25_symlink_key_rejected','test_lifecycle_real_link','test_lifecycle_sidecar_journal','test_lifecycle_sidecar_wal','test_lifecycle_sidecar_shm','test_fault_sidecar_journal','test_fault_sidecar_wal','test_fault_sidecar_shm','test_lifecycle_init_lock_real_link','test_communication_db_real_link','test_communication_lock_real_link','test_communication_sidecar_journal','test_communication_sidecar_wal','test_communication_sidecar_shm'}
JUNCTIONS = {'test_windows_fault_junction_reserved', 'test_H12_real_windows_junction_rejected'}
ARCHIVE = PACKAGE_STEM+'_SOURCE.zip'
RECEIPT = PACKAGE_STEM+'_SOURCE_RECEIPT.json'
IDENTITY = {'archive', 'archive_bytes', 'archive_sha256', 'manifest_sha256', 'file_count', 'archive_format', 'version', 'review_status'}


def check(base, *, expected_source_commit, expected_manifest_sha256=None):
    check_commit(expected_source_commit,expected_source_commit)
    identities = []
    for (os, py), folder in EXPECTED.items():
        r = json.loads((base / folder / 'integration-ci.json').read_text(encoding='utf-8'))
        if not (r['work_package'] == 'WS-02C-FIX01' and r['revision'] == REVISION and r['status'] == 'PASS' and not r['errors'] and r['require_real_symlinks'] is True and r['python'].startswith(py + '.') and r['platform'].startswith('Windows' if os.startswith('windows') else 'Linux')):
            raise ValueError('Invalid job evidence: ' + folder)
        check_commit(r.get('source_commit'),expected_source_commit)
        if not (r['tests']['total'] >= MIN_TESTS and set(r['tests']['skipped']) == (set() if os.startswith('windows') else JUNCTIONS) and r['link_checks'] == dict.fromkeys(LINKS, 'file_symlink') and all(r['checks'][k]['exit_code'] == 0 for k in ('openssl', 'tests', 'compatibility', 'package', 'archive-validation'))):
            raise ValueError('Test evidence incomplete: ' + folder)
        progress = r['test_progress']
        execution = r['checks']['tests']
        if not (execution['timed_out'] is False and execution['timeout_seconds'] == test_timeout_seconds('nt' if os.startswith('windows') else 'posix')
                and progress['valid'] is True and progress['started'] == progress['finished'] == r['tests']['total']
                and progress['in_flight'] is None):
            raise ValueError('Test progress or timeout evidence incomplete: ' + folder)
        directory=base/folder
        if check_inventory(directory/'test-progress.txt',r['tests']['total'])!=r['test_inventory']:
            raise ValueError('Test inventory evidence differs: '+folder)
        if check_outcomes(directory/'test-progress.txt',r['tests']['total'],os.startswith('windows'))!=r['final_outcomes']:
            raise ValueError('Final test outcome evidence differs: '+folder)
        compatibility=json.loads((directory/'compatibility.txt').read_text(encoding='utf-8'))
        if check_compatibility(compatibility)!=r['compatibility']:
            raise ValueError('Compatibility evidence differs: '+folder)
        a = r['archive_identity']
        if (set(a) != IDENTITY or a['version'] != VERSION or a['archive_format'] != 'canonical-stored-v1' or a['review_status'] != REVIEW_STATUS or a['archive'] != ARCHIVE
                or any(not isinstance(a[k], str) or not re.fullmatch(r'[0-9a-f]{64}', a[k]) for k in ('archive_sha256', 'manifest_sha256'))
                or type(a['archive_bytes']) is not int or a['archive_bytes'] <= 0 or type(a['file_count']) is not int or a['file_count'] < 124):
            raise ValueError('Wrong or incomplete archive identity: ' + folder)
        identities.append(a)
    if any(a != identities[0] for a in identities[1:]):
        raise ValueError('Cross-environment archive mismatch')
    identity = identities[0]
    if expected_manifest_sha256 is not None and identity['manifest_sha256'] != expected_manifest_sha256:
        raise ValueError('Archive manifest differs from checked-out source manifest')
    baseline = None
    for folder in EXPECTED.values():
        directory = base / folder
        receipt = json.loads((directory / RECEIPT).read_text(encoding='utf-8'))
        if (any(receipt[k] != identity[k] for k in IDENTITY)
                or receipt['schema'] != 'x509lab.public-release/v1' or receipt['product'] != 'x509-provisioning-lab'
                or receipt['target_release'] != TARGET_RELEASE or receipt['work_package'] != WORK_PACKAGE
                or receipt['usage'] != 'TEST_ONLY' or receipt['private_keys_included'] is not False
                or receipt['runtime_artifacts_included'] is not False):
            raise ValueError('Invalid final receipt: ' + folder)
        path = directory / ARCHIVE
        raw = path.read_bytes()
        if len(raw) != identity['archive_bytes'] or hashlib.sha256(raw).hexdigest() != identity['archive_sha256']:
            raise ValueError('Archive bytes differ from job evidence: ' + folder)
        if baseline is not None and raw != baseline:
            raise ValueError('Cross-environment archive bytes mismatch: ' + folder)
        baseline = raw
        validated = verify(path, canonical=True)
        if validated['zip_sha256'] != identity['archive_sha256'] or validated['member_count'] != identity['file_count']:
            raise ValueError('Archive verification differs from job evidence: ' + folder)
        with zipfile.ZipFile(path) as z:
            if hashlib.sha256(z.read('x509-provisioning-lab/MANIFEST.sha256')).hexdigest() != identity['manifest_sha256']:
                raise ValueError('Archive manifest differs from job evidence: ' + folder)
    return {'status': 'PASS', 'jobs': len(identities), 'archive_identity': identity, 'actual_archive_bytes_compared': True, 'historical_compatibility_jobs':len(identities), 'required_test_ids_verified':True, 'source_commit':expected_source_commit,'final_outcomes_verified':True,'independent_approval': 'CHATGPT_REVIEW_AND_OWNER_APPROVAL_REQUIRED'}


if __name__ == '__main__':
    try:
        manifest_hash = hashlib.sha256((ROOT / 'MANIFEST.sha256').read_bytes()).hexdigest()
        commit=checked_out_commit(sys.argv[2])
        print(json.dumps(check(Path(sys.argv[1]), expected_source_commit=commit, expected_manifest_sha256=manifest_hash), indent=2))
    except (OSError, ValueError, KeyError, TypeError, IndexError, zipfile.BadZipFile) as e:
        print(json.dumps({'status': 'FAIL', 'detail': str(e)}))
        sys.exit(1)
