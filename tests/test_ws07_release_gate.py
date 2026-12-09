"""RC1 assessment: exercise negative outcome, acceptance and provenance gates."""
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import ws07_gate as gate
import package_source as pkg
from ci_diagnostics import run_with_progress
from x509_provisioning_lab import __version__
from x509_provisioning_lab.lifecycle import SCHEMA, WORK_PACKAGE

class RC1GateTests(unittest.TestCase):
    def evidence(self,path,windows=True,alter=None):
        ids=sorted(gate.required_ids())
        rows=[]
        for t in ids:
            rows += [{'event':'START','test':t},{'event':'FINISH','test':t,'seconds':0.1,'outcome':'SKIP' if not windows and t in gate.JUNCTION_IDS else 'PASS'}]
        if alter:alter(rows)
        path.write_text(''.join(json.dumps(r)+'\n' for r in rows),encoding='utf-8')
        return len(ids)

    def test_progress_rejects_failed_or_missing_outcome(self):
        class Fixture(unittest.TestCase):
            def test_ok(self):pass
            def test_fail(self):self.fail('fixture')
            def test_error(self):raise RuntimeError('fixture')
            @unittest.skip('fixture')
            def test_skip(self):pass
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'trace.txt'
            r=run_with_progress(unittest.defaultTestLoader.loadTestsFromTestCase(Fixture),p,stream=io.StringIO())
            self.assertFalse(r.wasSuccessful())
            outcomes={x['test'].rsplit('.',1)[-1]:x['outcome'] for x in map(json.loads,p.read_text().splitlines()) if x['event']=='FINISH'}
            self.assertEqual(outcomes,{'test_ok':'PASS','test_fail':'FAIL','test_error':'ERROR','test_skip':'SKIP'})
            n=self.evidence(p);self.assertEqual(gate.check_outcomes(p,n,True)['required_total'],gate.MIN_TESTS)
            for outcome in ('FAIL','ERROR','EXPECTED_FAILURE','UNEXPECTED_SUCCESS',None):
                self.evidence(p,alter=lambda rows:rows[1].update(outcome=outcome))
                with self.assertRaisesRegex(ValueError,'Unexpected test outcome'):gate.check_outcomes(p,n,True)
            self.evidence(p,alter=lambda rows:rows[1].pop('outcome'))
            with self.assertRaisesRegex(ValueError,'Unexpected test outcome'):gate.check_outcomes(p,n,True)

    def test_progress_requires_exact_skip_ids(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'trace.txt';n=self.evidence(p,False)
            self.assertEqual(gate.check_outcomes(p,n,False)['passed'],gate.MIN_TESTS-2)
            def swap(rows):
                a=next(r for r in rows if r.get('outcome')=='SKIP');b=next(r for r in rows if r.get('outcome')=='PASS');a['outcome'],b['outcome']='PASS','SKIP'
            self.evidence(p,False,swap)
            with self.assertRaisesRegex(ValueError,'skip ID'):gate.check_outcomes(p,n,False)
            self.evidence(p,False)
            with self.assertRaisesRegex(ValueError,'skip ID'):gate.check_outcomes(p,n,True)

    def test_acceptance_requires_all_p0_and_known_ids(self):
        d=json.loads((ROOT/'docs/V040_WS06_ACCEPTANCE.json').read_text(encoding='utf-8'));ids=gate.required_ids()
        self.assertEqual(gate.check_acceptance(d,ids)['mapped_p0'],49)
        for mutate in (lambda x:x['cases'].pop(), lambda x:x['cases'][0].update(tests=['missing.test']),lambda x:x['cases'][0].update(priority='P1'),lambda x:x['cases'][47].update(additional_gate=None),lambda x:x['cases'].append(x['cases'][0])):
            m=copy.deepcopy(d);mutate(m)
            with self.assertRaises(ValueError):gate.check_acceptance(m,ids)

    def test_commit_provenance_rejects_wrong_or_missing_sha(self):
        sha='a'*40
        self.assertEqual(gate.check_commit(sha,sha),sha)
        for invalid in (None,'b'*40,'a'*39,'x'*40):
            with self.assertRaisesRegex(ValueError,'commit mismatch'):gate.check_commit(invalid,sha)
        with patch.object(gate.subprocess,'check_output',return_value=sha+'\n'):
            self.assertEqual(gate.checked_out_commit(sha),sha)
            with self.assertRaises(ValueError):gate.checked_out_commit('b'*40)

    def test_candidate_identity_consistent(self):
        self.assertEqual(__version__,pkg.VERSION)
        self.assertEqual((__version__,SCHEMA,WORK_PACKAGE),('0.5.0.dev3',5,'WS07'))
        self.assertEqual((pkg.PACKAGE_STEM,pkg.WORK_PACKAGE,pkg.REVIEW_STATUS),('x509-provisioning-lab_v0.5.0_WS01_FIX01_CI01','WS01_FIX01_CI01_SIDECAR_RACE','DEVELOPMENT_BUILD'))
        self.assertIn('version = "0.5.0.dev3"',(ROOT/'pyproject.toml').read_text(encoding='utf-8'))

    def test_rc2_required_ids_cannot_be_replaced_by_equal_count(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'trace.txt'
            old=gate.rc1_required_ids();new=gate.rc2_required_ids()
            self.assertEqual(len(old),506);self.assertTrue(old<new)
            missing=next(iter(sorted(new-old)))
            def replace_id(rows):
                for r in rows:
                    if r['test']==missing:r['test']='test_substitute.not_the_required_test'
            n=self.evidence(p,alter=replace_id)
            self.assertEqual(n,gate.MIN_TESTS)
            with self.assertRaisesRegex(ValueError,'Missing required final test IDs'):gate.check_outcomes(p,n,True)
