"""WS-06 evidence validators: exact required test IDs and actual historical runs."""
import hashlib
import json
from pathlib import Path
if __package__:
    from .ci_diagnostics import summarize_progress
    from .package_source import VERSION
else:
    from ci_diagnostics import summarize_progress
    from package_source import VERSION

ROOT=Path(__file__).resolve().parents[1]

BASELINES={
    'v030':{'commit':'cddf11a22e0cb08a417dde63d24309d08d851f7a','manifest':'e6507765cef92eca75fcfe154479dd5ce9de58e06ad0c03e6b9a492e85fc1fa0','version':'0.3.0'},
    'ws05':{'commit':'ac8d96245be53f691f28d4ed9f047a4ab6ee84d7','manifest':'b80c82dabe3b8a044b6afe172dcc8c245758b767c98e0b2741fd1a194ed11958','version':'0.4.0.dev5'},
    'rc2':{'commit':'51361d06ace32d69ae084dd02a809d33a87d2ea8','manifest':'b5dda3258e07a5a8317af12d6d11a73e13f610cdab21861007dc9777075e7b09','version':'0.4.0rc2'},
    'v041':{'commit':'b94984006b0449c09e8da2fb9429f16a41059898','manifest':'1a909fc1f1ffe6f3e47c9ae88efdc02804fd2de47198dcb16ccf3a81e27ac711','version':'0.4.1'},
    'v040':{'commit':'9fad991adef4dd80e30a285f246eab287fab354a','manifest':'f181c2fe47225a4b4127b91f3709ec068060bf42d90c165b46be4cc895c83aa7','version':'0.4.0'},
}


def inventory():
    d=json.loads((ROOT/'docs/V040_WS06_REQUIRED_TESTS.json').read_text(encoding='utf-8'))
    old,previous,added,fix=(d[k] for k in ('v030_tests','ws05_tests','ws06_added_tests','ws06_fix01_added_tests'))
    if not (d['schema']=='x509lab.ws06-test-inventory/v1' and d['v030_commit']==BASELINES['v030']['commit'] and d['ws05_commit']==BASELINES['ws05']['commit']
            and d['ws06_commit']=='e499898c56312fb3065bbc89a708d48e9f2b9132'
            and all(type(a) is list and all(type(s) is str and s for s in a) and len(set(a))==len(a) for a in (old,previous,added,fix))
            and len(old)==285 and len(previous)==479 and len(added)==15 and len(fix)==7
            and set(old)<=set(previous) and not set(previous)&set(added) and not (set(previous)|set(added))&set(fix)):
        raise ValueError('Invalid pinned test inventory')
    return d


def check_inventory(path,total):
    progress=summarize_progress(path);d=inventory()
    required=set(d['ws05_tests'])|set(d['ws06_added_tests'])|set(d['ws06_fix01_added_tests'])
    if not (type(total) is int and progress['valid'] and progress['started']==progress['finished']==total and progress['in_flight'] is None):
        raise ValueError('Invalid test inventory progress')
    with path.open(encoding='utf-8') as f:done={r['test'] for r in map(json.loads,f) if r['event']=='FINISH'}
    missing=sorted(required-done)
    if missing:raise ValueError('Required test IDs missing: '+', '.join(missing))
    return {'status':'PASS','v030_retained':285,'ws05_retained':479,'ws06_required':15,'ws06_fix01_required':7,'required_total':len(required),
            'progress_sha256':hashlib.sha256(path.read_bytes()).hexdigest()}


def check_compatibility(r):
    a=r['v030'];b=r['ws05']
    if not (r['schema']=='x509lab.v050-ws01-compatibility/v1' and r['status']=='PASS' and r['baselines']==BASELINES and a['status']=='PASS'
            and a['source']=='v0.3.0 actual source' and a['target']=='WS-07'
            and a['runs_replayed_and_inspected']==24 and a['public_bundles_verified']==48 and a['private_exports_verified_and_audited']==48
            and a['old_private_export_audit_rows_retained']==48 and a['normal_schema']==2 and a['fault_schema']==1
            and all(a[k] is True for k in ('normal_unchanged','old_fault_rows_and_files_unchanged','no_implicit_lifecycle_registration'))
            and a['schema_migration_required'] is False and b['source_version']=='0.4.0.dev5' and b['target_version']==VERSION and b['schema']==5
            and b['tables_preserved_before_resume']==20 and type(b['rows_preserved_before_resume']) is int and b['rows_preserved_before_resume']>=48
            and type(b['normal_files_preserved_before_resume']) is int and b['normal_files_preserved_before_resume']>=22
            and b['historical_receipt_replay'] is True and b['resumed_report']=='PASS' and b['rollback'] is True):
        raise ValueError('Incomplete or wrong historical compatibility evidence')
    c=r.get('rc2')
    if not (isinstance(c,dict) and c.get('source_version')==BASELINES['rc2']['version']
            and c.get('target_version')==VERSION and c.get('schema')==5
            and c.get('tables_preserved_before_resume')==20
            and type(c.get('rows_preserved_before_resume')) is int and c['rows_preserved_before_resume']>=48
            and type(c.get('normal_files_preserved_before_resume')) is int and c['normal_files_preserved_before_resume']>=22
            and c.get('historical_receipt_replay') is True and c.get('resumed_report')=='PASS' and c.get('rollback') is True):
        raise ValueError('Incomplete or wrong RC2 compatibility evidence')
    d=r.get('v040')
    if not (isinstance(d,dict) and d.get('source_version')==BASELINES['v040']['version']
            and d.get('target_version')==VERSION and d.get('schema')==5
            and d.get('tables_preserved_before_resume')==20
            and type(d.get('rows_preserved_before_resume')) is int and d['rows_preserved_before_resume']>=48
            and type(d.get('normal_files_preserved_before_resume')) is int and d['normal_files_preserved_before_resume']>=22
            and d.get('historical_receipt_replay') is True and d.get('resumed_report')=='PASS' and d.get('rollback') is True
            and d.get('init_lock_created') is True):
        raise ValueError('Incomplete or wrong v0.4.0 compatibility evidence')
    e=r.get('v041')
    if not (isinstance(e,dict) and e.get('source_version')==BASELINES['v041']['version']
            and e.get('target_version')==VERSION and e.get('schema')==5
            and e.get('tables_preserved_before_resume')==20
            and type(e.get('rows_preserved_before_resume')) is int and e['rows_preserved_before_resume']>=48
            and type(e.get('normal_files_preserved_before_resume')) is int and e['normal_files_preserved_before_resume']>=22
            and e.get('historical_receipt_replay') is True and e.get('resumed_report')=='PASS' and e.get('rollback') is True
            and e.get('existing_init_lock_preserved') is True and e.get('communication_off_unchanged') is True
            and e.get('communication_on_old_repositories_unchanged') is True):
        raise ValueError('Incomplete or wrong v0.4.1 compatibility evidence')
    return r
