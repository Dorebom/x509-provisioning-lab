"""Run v0.5.0 WS-02C-FIX01 platform-local suite with explicit skip policy and source packaging.

This is a CI evidence producer, not an independent release approval. A Windows
job must actually exercise both Junction tests. OpenSSL CLI must be version 3+.
Keep output outside the checkout so packaging cannot include CI artifacts.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sqlite3
import ssl
import sys
import tempfile
from datetime import datetime, timezone

from package_source import VERSION, PACKAGE_STEM, WORK_PACKAGE, REVIEW_STATUS
from ci_diagnostics import run_logged, summarize_progress, test_timeout_seconds
from ws06_gate import check_inventory, check_compatibility
from ws07_gate import MIN_TESTS, REVISION, check_outcomes, checked_out_commit
ROOT=Path(__file__).resolve().parents[1]
REQUIRED_JUNCTION=('test_H12_real_windows_junction_rejected','test_windows_fault_junction_reserved')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True)
    parser.add_argument('--require-real-symlinks', action='store_true',
                        help='Require real file symlinks even on Windows (formal matrix gate)')
    parser.add_argument('--baseline-v030',type=Path,help='Offline extracted, pinned v0.3.0 source')
    parser.add_argument('--baseline-ws05',type=Path,help='Offline extracted, pinned WS-05 source')
    parser.add_argument('--baseline-rc2',type=Path,help='Offline extracted, pinned RC2 source')
    parser.add_argument('--baseline-v040',type=Path,help='Offline extracted, pinned v0.4.0 source')
    parser.add_argument('--baseline-v041',type=Path,help='Offline extracted pinned v0.4.1 source')
    parser.add_argument('--source-commit', help='Expected Git checkout SHA (required for official CI evidence)')
    args=parser.parse_args();out=args.out_dir.resolve()
    if out==ROOT or out.is_relative_to(ROOT):parser.error('Evidence must be outside checkout')
    out.mkdir(parents=True,exist_ok=True)
    result={'schema':'x509lab.integration-ci/v1','work_package':'WS-02C-FIX01','revision':REVISION,'at':datetime.now(timezone.utc).isoformat(),
            'python':platform.python_version(),'platform':platform.platform(),'ssl':ssl.OPENSSL_VERSION,
            'sqlite':sqlite3.sqlite_version,'status':'FAIL','checks':{},'limitations':['WS-02C-FIX01 internal native TLS safety candidate. WS-00 v1.1.0 CT-11..17 mapped; 4-environment CI, R2 and owner approval still required for completion. Parent-loss recovery is scoped to cooperative local processes; OS hard hangs and physical disk failure are not guaranteed.']}
    errors=[]
    # Timestamp-based pyc caches can survive an overlay extraction of a
    # reproducible ZIP when both mtime and source length match. A fresh cache
    # prefix is inherited by every Python child; -B alone would still read old pyc.
    cache=tempfile.TemporaryDirectory(prefix='x509lab-ci-pycache-')
    env=os.environ.copy()
    env['PYTHONPYCACHEPREFIX']=cache.name
    # Writes are safe inside the fresh private cache and avoid repeated imports.
    env.pop('PYTHONDONTWRITEBYTECODE', None)
    env['PYTHONUTF8']='1'
    progress_path=out/'test-progress.txt'
    progress_path.unlink(missing_ok=True)
    env['X509LAB_CI_TEST_PROGRESS']=str(progress_path)
    env['X509LAB_TEST_REQUIRE_REAL_SYMLINKS']='1' if args.require_real_symlinks else '0'
    result['checks']['bytecode']={'mode':'fresh_isolated_prefix','encoding':'UTF-8'}
    result['require_real_symlinks']=args.require_real_symlinks
    def record(name,cmd,timeout):
        path=out/(name+'.txt')
        evidence=run_logged(cmd,cwd=ROOT,env=env,path=path,timeout=timeout)
        log=path.read_text(encoding='utf-8',errors='replace');print(log,end='',flush=True)
        result['checks'][name]=evidence
        return evidence['exit_code'],log
    try:
        result['source_commit']=checked_out_commit(args.source_commit) if args.source_commit else None
        executable=shutil.which('openssl')
        if executable is None:raise RuntimeError('OpenSSL CLI unavailable')
        rc,version=record('openssl',[executable,'version'],20)
        if rc!=0 or re.match(r'OpenSSL\s+([3-9]|[1-9]\d+)\.',version) is None:raise RuntimeError('OpenSSL CLI version 3 or newer required')
        result['openssl_cli']=version.strip()
        rc,log=record('tests',[sys.executable,'-u','run_tests.py'],test_timeout_seconds(os.name))
        ran=re.search(r'^Ran (\d+) tests? in ([\d.]+)s',log,re.M)
        skips=re.findall(r'^(\S+) \([^\n]*\) \.\.\. skipped ',log,re.M)
        result['tests']={'total':int(ran[1]) if ran else None,'seconds':float(ran[2]) if ran else None,'skipped':skips}
        progress=summarize_progress(progress_path)
        result['test_progress']=progress
        if result['checks']['tests']['timed_out']:
            errors.append('Regression suite timed out; incomplete tests and evidence are not accepted')
        if rc or not ran or int(ran[1])<MIN_TESTS:errors.append('Regression tests failed or expected suite missing')
        if not (progress['valid'] and ran and progress['started']==progress['finished']==int(ran[1]) and progress['in_flight'] is None):
            errors.append('Test progress incomplete or invalid')
        # Fallback is a real directory junction exercising the same guard, not
        # evidence that a file symlink was exercised. Report each variant.
        variants=re.findall(r'^WS05 LINK TEST: (\S+) mode=(file_symlink|directory_junction)$',log,re.M)
        required_links={'test_symlink_and_hardlink_refused','test_T19_paths_and_no_secret_export','test_25_symlink_key_rejected','test_lifecycle_real_link','test_lifecycle_sidecar_journal','test_lifecycle_sidecar_wal','test_lifecycle_sidecar_shm','test_fault_sidecar_journal','test_fault_sidecar_wal','test_fault_sidecar_shm','test_lifecycle_init_lock_real_link','test_communication_db_real_link','test_communication_lock_real_link','test_communication_sidecar_journal','test_communication_sidecar_wal','test_communication_sidecar_shm'}
        variants=[(name,mode) for name,mode in variants if name in required_links]
        result['link_checks']={name:mode for name,mode in variants}
        if set(result['link_checks'])!=required_links or len(variants)!=len(required_links):
            errors.append('Required link-check evidence missing or duplicate')
        fallback=[name for name,mode in variants if mode=='directory_junction']
        if fallback:
            result['limitations'].append('Real Windows directory Junction fallback used; file symlink coverage requires a capable Windows session.')
        if fallback and (os.name!='nt' or args.require_real_symlinks):
            errors.append('Real file symlinks required for this execution: '+str(fallback))
        if os.name=='nt':
            for name in REQUIRED_JUNCTION:
                if not re.search(r'^'+name+r' \([^\n]*\) \.\.\. ok$',log,re.M):errors.append('Required Windows Junction not passed: '+name)
            allowed=set()
        else:allowed=set(REQUIRED_JUNCTION)
        if set(skips)!=allowed:errors.append('Unexpected skip set: '+str(skips))
        if not errors:
            result['test_inventory']=check_inventory(progress_path,int(ran[1]))
            result['final_outcomes']=check_outcomes(progress_path,int(ran[1]),os.name=='nt')
            cmd=[sys.executable,'scripts/check_lifecycle_compatibility.py']
            for flag,path in (('--v030',args.baseline_v030),('--ws05',args.baseline_ws05),('--rc2',args.baseline_rc2),('--v040',args.baseline_v040),('--v041',args.baseline_v041)):
                if path is not None:cmd += [flag,str(path.resolve())]
            rc,compat=record('compatibility',cmd,300)
            if rc:errors.append('Actual historical compatibility evaluation failed')
            else:result['compatibility']=check_compatibility(json.loads(compat))
        if not errors:
            rc,_=record('package',[sys.executable,'scripts/package_source.py','--out-dir',str(out)],60)
            if rc:errors.append('Source packaging failed')
            else:
                receipt_files=list(out.glob('*_SOURCE_RECEIPT.json'))
                if len(receipt_files)!=1:errors.append('Expected one source receipt')
                else:
                    receipt=json.loads(receipt_files[0].read_text(encoding='utf-8'))
                    rc,_=record('archive-validation',[sys.executable,'scripts/verify_archive.py',str(out/receipt['archive']),'--canonical'],60)
                    if rc:errors.append('Source archive verification failed')
                    else:
                        result['archive_identity']={k:receipt[k] for k in ('archive','archive_bytes','archive_sha256','manifest_sha256','file_count','archive_format','version','review_status')}
                        if (result['archive_identity']['version']!=VERSION or
                            receipt['archive']!=PACKAGE_STEM+'_SOURCE.zip' or
                            receipt.get('work_package')!=WORK_PACKAGE or
                            receipt.get('review_status')!=REVIEW_STATUS):
                            errors.append('Wrong WS-02C-FIX01 build metadata')
                        import hashlib
                        if hashlib.sha256((ROOT/'MANIFEST.sha256').read_bytes()).hexdigest()!=receipt['manifest_sha256']:
                            errors.append('Committed source manifest differs from generated manifest')
        if not errors:result['status']='PASS'
    except (RuntimeError,OSError,ValueError,KeyError,TypeError) as exc:errors.append(str(exc))
    finally:
        result['errors']=errors
        (out/'integration-ci.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
        print(json.dumps(result,indent=2))
        cache.cleanup()
    return 0 if result['status']=='PASS' else 1

if __name__=='__main__':raise SystemExit(main())
