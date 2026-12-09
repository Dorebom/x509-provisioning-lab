"""Regression tests for identity and historical compatibility gating."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import ws06_gate as gate


def synthetic_compatibility():
    """Unit-test fixture only. Never substitute for historical execution."""
    return {'schema':'x509lab.v050-ws01-compatibility/v1','status':'PASS','baselines':copy.deepcopy(gate.BASELINES),
            'v030':{'status':'PASS','source':'v0.3.0 actual source','target':'WS-07','runs_replayed_and_inspected':24,
                    'public_bundles_verified':48,'private_exports_verified_and_audited':48,'old_private_export_audit_rows_retained':48,
                    'normal_schema':2,'fault_schema':1,'normal_unchanged':True,'old_fault_rows_and_files_unchanged':True,
                    'no_implicit_lifecycle_registration':True,'schema_migration_required':False},
            'ws05':{'source_version':'0.4.0.dev5','target_version':gate.VERSION,'schema':5,'tables_preserved_before_resume':20,
                    'rows_preserved_before_resume':48,'normal_files_preserved_before_resume':22,'historical_receipt_replay':True,
                    'resumed_report':'PASS','rollback':True},
            'rc2':{'source_version':'0.4.0rc2','target_version':gate.VERSION,'schema':5,'tables_preserved_before_resume':20,
                    'rows_preserved_before_resume':48,'normal_files_preserved_before_resume':22,'historical_receipt_replay':True,
                    'resumed_report':'PASS','rollback':True},
            'v040':{'source_version':'0.4.0','target_version':gate.VERSION,'schema':5,'tables_preserved_before_resume':20,
                    'rows_preserved_before_resume':48,'normal_files_preserved_before_resume':22,'historical_receipt_replay':True,
                    'resumed_report':'PASS','rollback':True,'init_lock_created':True},
            'v041':{'source_version':'0.4.1','target_version':gate.VERSION,'schema':5,'tables_preserved_before_resume':20,
                    'rows_preserved_before_resume':48,'normal_files_preserved_before_resume':22,'historical_receipt_replay':True,
                    'resumed_report':'PASS','rollback':True,'existing_init_lock_preserved':True,'communication_off_unchanged':True,'communication_on_old_repositories_unchanged':True}}


def synthetic_progress(path,*,substitute=False,substitute_fix=False):
    d=gate.inventory();ids=d['ws05_tests']+d['ws06_added_tests']+d['ws06_fix01_added_tests']
    if substitute:ids[0]='test_other.SameCount.test_replacement'
    if substitute_fix:ids[-1]='test_other.SameCount.test_replacement_fix'
    path.write_text(''.join(json.dumps({'event':'START','test':t})+'\n'+json.dumps({'event':'FINISH','test':t,'seconds':0.1})+'\n' for t in ids),encoding='utf-8')
    return len(ids)


class WS06GateTests(unittest.TestCase):
    def test_same_test_count_cannot_replace_required_test(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'progress.txt';n=synthetic_progress(p);self.assertEqual(gate.check_inventory(p,n)['required_total'],501)
            self.assertEqual(synthetic_progress(p,substitute=True),n)
            with self.assertRaisesRegex(ValueError,'Required test IDs missing'):gate.check_inventory(p,n)
            self.assertEqual(synthetic_progress(p,substitute_fix=True),n)
            with self.assertRaisesRegex(ValueError,'Required test IDs missing'):gate.check_inventory(p,n)

    def test_historical_receipt_must_bind_both_baselines(self):
        r=synthetic_compatibility();self.assertEqual(gate.check_compatibility(r),r)
        for mutate in (lambda r:r['baselines']['v030'].update(commit='0'*40),lambda r:r['baselines']['ws05'].update(manifest='0'*64),lambda r:r['ws05'].update(target_version='0.4.0.dev5')):
            changed=copy.deepcopy(r);mutate(changed)
            with self.assertRaises(ValueError):gate.check_compatibility(changed)

    def test_historical_compatibility_requires_all_preservation_and_resume(self):
        for part,field,value in [('v030','runs_replayed_and_inspected',23),('v030','old_private_export_audit_rows_retained',47),('v030','no_implicit_lifecycle_registration',False),('ws05','historical_receipt_replay',False),('ws05','resumed_report','UNKNOWN'),('ws05','rollback',False)]:
            r=synthetic_compatibility();r[part][field]=value
            with self.assertRaises(ValueError):gate.check_compatibility(r)
