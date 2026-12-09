"""Finalization-only negative controls; synthetic evidence is never release approval."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
import test_ws06_release as release_tests
from test_ws06_integration_gate import synthetic_compatibility
import ws06_gate
import ws07_gate
import check_release_matrix as matrix


class FinalGateTests(unittest.TestCase):
    def test_final_inventory_retains_rc2_and_requires_added_ids(self):
        old=ws07_gate.rc2_required_ids();new=ws07_gate.v040_required_ids()
        self.assertEqual(len(old),532);self.assertEqual(len(new),535);self.assertTrue(old<new)
        missing=sorted(new-old)[0]
        ids=sorted((ws07_gate.required_ids()-{missing})|{'test_substitute.not_final'})
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'progress.txt'
            p.write_text(''.join(json.dumps({'event':'START','test':t})+'\n'+json.dumps({'event':'FINISH','test':t,'seconds':0.1,'outcome':'PASS'})+'\n' for t in ids),encoding='utf-8')
            with self.assertRaisesRegex(ValueError,'Missing required final test IDs'):
                ws07_gate.check_outcomes(p,len(ids),True)

    def test_rc2_compatibility_is_required_and_pinned(self):
        good=synthetic_compatibility();self.assertEqual(ws06_gate.check_compatibility(good),good)
        mutations=(lambda x:x.pop('rc2'),lambda x:x['baselines'].pop('rc2'),
                   lambda x:x['baselines']['rc2'].update(commit='0'*40),
                   lambda x:x['baselines']['rc2'].update(manifest='0'*64),
                   lambda x:x['rc2'].update(source_version='0.4.0rc1'),
                   lambda x:x['rc2'].update(target_version='0.4.0rc2'),
                   lambda x:x['rc2'].update(rows_preserved_before_resume=47),
                   lambda x:x['rc2'].update(normal_files_preserved_before_resume=21),
                   lambda x:x['rc2'].update(historical_receipt_replay=False),
                   lambda x:x['rc2'].update(rollback=False),lambda x:x['rc2'].update(resumed_report='UNKNOWN'))
        for mutate in mutations:
            changed=copy.deepcopy(good);mutate(changed)
            with self.assertRaises(ValueError):ws06_gate.check_compatibility(changed)

    def test_final_matrix_rejects_candidate_or_missing_rc2_receipt(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);fixture=release_tests.ReleaseTests()
            path,r=fixture._matrix_fixture(base)
            self.assertEqual(matrix.check(base,expected_source_commit=release_tests.FIXTURE_COMMIT)['jobs'],4)
            compat=path.parent/'compatibility.txt'
            good=copy.deepcopy(r['compatibility']);r['compatibility'].pop('rc2')
            compat.write_text(json.dumps(r['compatibility']),encoding='utf-8');path.write_text(json.dumps(r),encoding='utf-8')
            with self.assertRaisesRegex(ValueError,'RC2 compatibility'):
                matrix.check(base,expected_source_commit=release_tests.FIXTURE_COMMIT)
            r['compatibility']=good;compat.write_text(json.dumps(good),encoding='utf-8');r['revision']='RELEASE_ASSESSMENT_RC2'
            path.write_text(json.dumps(r),encoding='utf-8')
            with self.assertRaisesRegex(ValueError,'Invalid job evidence'):
                matrix.check(base,expected_source_commit=release_tests.FIXTURE_COMMIT)
