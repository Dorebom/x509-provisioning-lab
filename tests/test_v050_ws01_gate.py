"""WS-01 CI inventory and 5th-baseline evidence negative controls."""
import copy,json,tempfile,unittest
from pathlib import Path
import ws06_gate,ws07_gate
from test_ws06_integration_gate import synthetic_compatibility

class CommunicationGateTests(unittest.TestCase):
    def test_previous_555_and_new_ids_cannot_be_substituted(self):
        old=ws07_gate.v041_required_ids();required=ws07_gate.required_ids()
        prior=ws07_gate.ws01_required_ids();self.assertEqual(len(old),555);self.assertEqual(len(prior),585);self.assertEqual(len(required),ws07_gate.MIN_TESTS);fix01=ws07_gate.fix01_required_ids();self.assertEqual(len(fix01),593);ci01=ws07_gate.ci01_required_ids();self.assertEqual(len(ci01),598);ws02a=ws07_gate.ws02a_required_ids();self.assertEqual(len(ws02a),610);ws02b=ws07_gate.ws02b_required_ids();self.assertEqual(len(ws02b),623);ws02c=ws07_gate.ws02c_required_ids();self.assertEqual(len(ws02c),639);self.assertTrue(old<prior<fix01<ci01<ws02a<ws02b<ws02c<required)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'progress.txt'
            for ids,ok in [(required,True),((required-{sorted(prior-old)[0]})|{'test_other.substitute'},False),((required-{sorted(fix01-prior)[0]})|{'test_other.substitute'},False),((required-{sorted(ci01-fix01)[0]})|{'test_other.substitute'},False),((required-{sorted(ws02a-ci01)[0]})|{'test_other.substitute'},False),((required-{sorted(ws02b-ws02a)[0]})|{'test_other.substitute'},False),((required-{sorted(ws02c-ws02b)[0]})|{'test_other.substitute'},False),((required-{sorted(required-ws02c)[0]})|{'test_other.substitute'},False)]:
                path.write_text(''.join(json.dumps({'event':'START','test':t})+'\n'+json.dumps({'event':'FINISH','test':t,'seconds':.1,'outcome':'PASS'})+'\n' for t in sorted(ids)),encoding='utf-8')
                if ok:self.assertEqual(ws07_gate.check_outcomes(path,len(ids),True)['required_total'],len(required))
                else:
                    with self.assertRaises(ValueError):ws07_gate.check_outcomes(path,len(ids),True)
    def test_v041_compatibility_and_off_on_retention_required(self):
        good=synthetic_compatibility();self.assertEqual(ws06_gate.check_compatibility(good),good)
        for mutation in (lambda x:x.pop('v041'),lambda x:x['baselines']['v041'].update(commit='0'*40),lambda x:x['v041'].update(existing_init_lock_preserved=False),lambda x:x['v041'].update(communication_off_unchanged=False),lambda x:x['v041'].update(communication_on_old_repositories_unchanged=False)):
            r=copy.deepcopy(good);mutation(r)
            with self.assertRaises(ValueError):ws06_gate.check_compatibility(r)
