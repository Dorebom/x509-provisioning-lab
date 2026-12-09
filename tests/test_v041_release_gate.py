"""v0.4.1 patch release proof; synthetic evidence is only a negative control."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
import ws07_gate
import ws06_gate
from test_ws06_integration_gate import synthetic_compatibility

class PatchGateTests(unittest.TestCase):
    def test_v040_ids_retained_and_patch_id_substitution_refused(self):
        old=ws07_gate.v040_required_ids();v041=ws07_gate.v041_required_ids();new=ws07_gate.required_ids()
        self.assertEqual(len(old),535);self.assertEqual(len(v041),555);self.assertTrue(old<v041<new)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'progress.txt'
            missing=sorted(v041-old)[0]
            for ids,valid in ((new,True),((new-{missing})|{'test_substitute.not_patch'},False)):
                p.write_text(''.join(json.dumps({'event':'START','test':t})+'\n'+json.dumps({'event':'FINISH','test':t,'seconds':0.1,'outcome':'PASS'})+'\n' for t in sorted(ids)),encoding='utf-8')
                if valid:self.assertEqual(ws07_gate.check_outcomes(p,len(ids),True)['required_total'],ws07_gate.MIN_TESTS)
                else:
                    with self.assertRaisesRegex(ValueError,'Missing required final test IDs'):
                        ws07_gate.check_outcomes(p,len(ids),True)

    def test_actual_v040_compatibility_evidence_required(self):
        good=synthetic_compatibility();self.assertEqual(ws06_gate.check_compatibility(good),good)
        for mutate in (lambda x:x.pop('v040'),lambda x:x['baselines'].pop('v040'),
                       lambda x:x['baselines']['v040'].update(commit='0'*40),
                       lambda x:x['baselines']['v040'].update(manifest='0'*64),
                       lambda x:x['v040'].update(source_version='0.4.0rc2'),
                       lambda x:x['v040'].update(target_version='0.4.0'),
                       lambda x:x['v040'].update(init_lock_created=False),
                       lambda x:x['v040'].update(rows_preserved_before_resume=47),
                       lambda x:x['v040'].update(resumed_report='UNKNOWN')):
            changed=copy.deepcopy(good);mutate(changed)
            with self.assertRaises(ValueError):ws06_gate.check_compatibility(changed)
