"""Final release outcome, acceptance and source provenance gates (not approval)."""
import hashlib
import json
import re
import subprocess
from pathlib import Path
if __package__:
    from .ws06_gate import inventory, check_inventory
else:
    from ws06_gate import inventory, check_inventory
ROOT=Path(__file__).resolve().parents[1]
BASELINE='288c647fd2d38430b8be2d3677a22bfe2ec7cbc2'
MIN_TESTS=650
REVISION='COMMUNICATION_NATIVE_TLS_WS02C_FIX01'
JUNCTION_IDS={
    'test_fault_store.FaultStoreTests.test_windows_fault_junction_reserved',
    'test_hardening.Hardening.test_H12_real_windows_junction_rejected',
}

def rc1_required_ids():
    d=inventory(); old=set(d['ws05_tests'])|set(d['ws06_added_tests'])|set(d['ws06_fix01_added_tests'])
    new=json.loads((ROOT/'docs/V040_WS07_REQUIRED_TESTS.json').read_text(encoding='utf-8'))
    ids=new['added_tests']
    if not (new['schema']=='x509lab.ws07-test-inventory/v1' and new['baseline_commit']==BASELINE
            and new['baseline_required']==len(old)==501 and type(ids) is list
            and len(ids)==len(set(ids))==5 and not old.intersection(ids)
            and all(type(s) is str and s for s in ids)):
        raise ValueError('Invalid RC1 test inventory')
    return old|set(ids)


def rc2_required_ids():
    old=rc1_required_ids()
    d=json.loads((ROOT/'docs/V040_WS07_RC2_REQUIRED_TESTS.json').read_text(encoding='utf-8'))
    ids=d['added_tests']
    if not (d['schema']=='x509lab.ws07-rc2-test-inventory/v1' and d['baseline_commit']=='078894de76363638ae5cb58ba25cbc69292edbed'
            and d['baseline_required']==len(old)==506 and type(ids) is list
            and all(type(s) is str and s for s in ids) and len(ids)==len(set(ids))==26
            and not old.intersection(ids)):
        raise ValueError('Invalid RC2 test inventory')
    return old|set(ids)

def v040_required_ids():
    old=rc2_required_ids()
    d=json.loads((ROOT/'docs/V040_FINAL_REQUIRED_TESTS.json').read_text(encoding='utf-8'))
    ids=d['added_tests']
    if not (d['schema']=='x509lab.ws07-final-test-inventory/v1'
            and d['baseline_commit']=='51361d06ace32d69ae084dd02a809d33a87d2ea8'
            and d['baseline_required']==len(old)==532 and type(ids) is list
            and all(type(s) is str and s for s in ids) and len(ids)==len(set(ids))==3
            and not old.intersection(ids)):
        raise ValueError('Invalid final test inventory')
    return old|set(ids)

def v041_required_ids():
    old=v040_required_ids()
    d=json.loads((ROOT/'docs/V041_REQUIRED_TESTS.json').read_text(encoding='utf-8'))
    ids=d['added_tests']
    if not (d['schema']=='x509lab.v041-test-inventory/v1'
            and d['baseline_commit']=='9fad991adef4dd80e30a285f246eab287fab354a'
            and d['baseline_required']==len(old)==535 and type(ids) is list
            and all(type(s) is str and s for s in ids) and len(ids)==len(set(ids))==20
            and not old.intersection(ids)):
        raise ValueError('Invalid v0.4.1 test inventory')
    return old|set(ids)

def ws01_required_ids():
    old=v041_required_ids()
    d=json.loads((ROOT/'docs/V050_WS01_REQUIRED_TESTS.json').read_text(encoding='utf-8'))
    ids=d['added_tests']
    if not (d['schema']=='x509lab.v050-ws01-test-inventory/v1' and d['baseline_commit']=='b94984006b0449c09e8da2fb9429f16a41059898'
            and d['baseline_required']==len(old)==555 and type(ids) is list
            and all(type(s) is str and s for s in ids) and len(ids)==len(set(ids))==30
            and not old.intersection(ids)):
        raise ValueError('Invalid Communication foundation inventory')
    return old|set(ids)

def fix01_required_ids():
    old=ws01_required_ids()
    d=json.loads((ROOT/'docs/V050_WS01_FIX01_REQUIRED_TESTS.json').read_text(encoding='utf-8'))
    ids=d['added_tests']
    if not (d['schema']=='x509lab.v050-ws01-fix01-test-inventory/v1'
            and d['baseline_commit']=='fd6c09cc07814280357d4235ea06f5e7eb373ac2'
            and d['baseline_required']==len(old)==585 and type(ids) is list
            and all(type(s) is str and s for s in ids) and len(ids)==len(set(ids))==8
            and not old.intersection(ids) and len(old)+len(ids)==593):
        raise ValueError('Invalid FIX01 recovery capacity test inventory')
    return old|set(ids)


def ci01_required_ids():
    old=fix01_required_ids()
    d=json.loads((ROOT/'docs/V050_WS01_FIX01_CI01_REQUIRED_TESTS.json').read_text(encoding='utf-8'))
    ids=d['added_tests']
    if not (d['schema']=='x509lab.v050-ws01-fix01-ci01-test-inventory/v1'
            and d['baseline_commit']=='586b075f1ac365e1714de6a0e4bac2bb37548a3b'
            and d['baseline_required']==len(old)==593 and type(ids) is list
            and all(type(s) is str and s for s in ids) and len(ids)==len(set(ids))==5
            and not old.intersection(ids) and len(old)+len(ids)==598):
        raise ValueError('Invalid FIX01-CI01 sidecar race test inventory')
    return old|set(ids)


def ws02a_required_ids():
    old=ci01_required_ids()
    d=json.loads((ROOT/'docs/V050_WS02A_REQUIRED_TESTS.json').read_text(encoding='utf-8'))
    ids=d['added_tests']
    if not (d['schema']=='x509lab.v050-ws02a-test-inventory/v1'
            and d['baseline_commit']=='98eebac488b86d114ac89e1cc3f5f14b2c308fc0'
            and d['baseline_required']==len(old)==598 and type(ids) is list
            and all(type(s) is str and s for s in ids) and len(ids)==len(set(ids))==12
            and not old.intersection(ids) and len(old)+len(ids)==610):
        raise ValueError('Invalid WS-02A native TLS inventory')
    return old|set(ids)


def ws02b_required_ids():
    old=ws02a_required_ids()
    d=json.loads((ROOT/'docs/V050_WS02B_REQUIRED_TESTS.json').read_text(encoding='utf-8'))
    ids=d['added_tests']
    if not (d['schema']=='x509lab.v050-ws02b-test-inventory/v1'
            and d['baseline_commit']=='71cd833d2521947f9f1948437d1934c156beb552'
            and d['baseline_required']==len(old)==610 and type(ids) is list
            and all(type(s) is str and s for s in ids) and len(ids)==len(set(ids))==13
            and not old.intersection(ids) and len(old)+len(ids)==623):
        raise ValueError('Invalid WS-02B safety inventory')
    return old|set(ids)


def ws02c_required_ids():
    old=ws02b_required_ids()
    d=json.loads((ROOT/'docs/V050_WS02C_REQUIRED_TESTS.json').read_text(encoding='utf-8'))
    ids=d['added_tests']; mapping=d['ct_mapping']
    if not (d['schema']=='x509lab.v050-ws02c-test-inventory/v1'
            and d['baseline_commit']=='f037a69cd9b8ed5c9e21f14547afa8e728b4b56d'
            and d['baseline_required']==len(old)==623 and d['design_revision']=='1.1.0'
            and type(ids) is list and all(type(s) is str and s for s in ids)
            and len(ids)==len(set(ids))==16 and not old.intersection(ids)
            and len(old)+len(ids)==639
            and set(mapping)=={f'CT-{i:02d}' for i in range(11,18)}|{'CT-07','CT-09','CT-10'}
            and all(type(v) is list and v and set(v)<=set(ids) for v in mapping.values())
            and set().union(*map(set,mapping.values()))==set(ids)):
        raise ValueError('Invalid WS-02C CT traceability or test inventory')
    return old|set(ids)


def required_ids():
    old=ws02c_required_ids()
    d=json.loads((ROOT/'docs/V050_WS02C_FIX01_REQUIRED_TESTS.json').read_text(encoding='utf-8'))
    ids=d['added_tests']; mapping=d['finding_mapping']
    if not (d['schema']=='x509lab.v050-ws02c-fix01-test-inventory/v1'
            and d['baseline_commit']=='9db152290ca26a298a106cbff270414b97b90f6b'
            and d['baseline_required']==len(old)==639
            and type(ids) is list and all(type(s) is str and s for s in ids)
            and len(ids)==len(set(ids))==11 and not old.intersection(ids)
            and len(old)+len(ids)==MIN_TESTS
            and set(mapping)=={'R2-WS02-006','R2-WS02-007'}
            and all(type(v) is list and v and set(v)<=set(ids) for v in mapping.values())
            and set().union(*map(set,mapping.values()))==set(ids)):
        raise ValueError('Invalid WS-02C-FIX01 review traceability or inventory')
    return old|set(ids)


def check_acceptance(cases, required):
    if cases['schema']!='x509lab.ws06-acceptance/v1':raise ValueError('Invalid acceptance mapping schema')
    rows=cases['cases'];seen=set()
    for row in rows:
        name=row['id'];ids=row['tests']
        if name in seen:raise ValueError('Duplicate acceptance case')
        seen.add(name)
        if name=='LT-45':
            if row['priority']!='P1' or ids:raise ValueError('Deferred native TLS mapping changed')
        elif name=='LT-48':
            if row['priority']!='P0' or ids or row.get('additional_gate')!='compatibility':
                raise ValueError('Historical compatibility mapping changed')
        elif row['priority']!='P0' or not ids or not set(ids)<=required:
            raise ValueError('Incomplete P0 acceptance mapping: '+name)
    if seen!={f'LT-{i:02d}' for i in range(1,51)}:raise ValueError('Acceptance case missing')
    return {'mapped_p0':49,'deferred_p1':1,'independent_approval':'CHATGPT_REVIEW_AND_OWNER_APPROVAL_REQUIRED'}

def check_outcomes(path,total,windows):
    prior=check_inventory(path,total)
    required=required_ids()
    with path.open(encoding='utf-8') as f:rows=[json.loads(line) for line in f]
    done={r['test']:r.get('outcome') for r in rows if r['event']=='FINISH'}
    if not required<=set(done) or len(done)!=total or total<MIN_TESTS:raise ValueError('Missing required final test IDs')
    expected_skips=set() if windows else JUNCTION_IDS
    if {k for k,v in done.items() if v=='SKIP'}!=expected_skips or any(v!='PASS' and not (v=='SKIP' and k in expected_skips) for k,v in done.items()):
        raise ValueError('Unexpected test outcome or skip ID')
    acceptance=check_acceptance(json.loads((ROOT/'docs/V040_WS06_ACCEPTANCE.json').read_text(encoding='utf-8')),required)
    return {'status':'PASS','required_total':len(required),'passed':total-len(expected_skips),'skipped_ids':sorted(expected_skips),
            'previous_inventory':prior,'acceptance_mapping':acceptance,'progress_sha256':hashlib.sha256(path.read_bytes()).hexdigest()}

def check_commit(value,expected):
    if type(value) is not str or re.fullmatch(r'[0-9a-f]{40}',value) is None or value!=expected:
        raise ValueError('CI source commit mismatch or missing')
    return value

def checked_out_commit(expected):
    # GitHub Actions explicitly passes its immutable head SHA. Offline ZIP tests
    # may omit it and cannot be used as official commit-bound evidence.
    try:
        actual=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True,timeout=20).strip()
    except (OSError,subprocess.SubprocessError) as exc:
        raise ValueError('Cannot establish CI checkout commit') from exc
    return check_commit(actual,expected)
