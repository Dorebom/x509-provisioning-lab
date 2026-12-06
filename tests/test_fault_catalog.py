"""WS-01 model/catalog tests, independent of fault generation."""
import json
import unittest
from datetime import datetime, timezone
from pydantic import ValidationError
from x509_provisioning_lab.fault.catalog import catalog, FAULT_TYPES, expected_for, TIME_FAULTS, CORE_FAULTS, ADVANCED_FAULTS
from x509_provisioning_lab.fault.models import ScenarioCreate, RunCreate, json_data, KeyPlan, Inspection
from x509_provisioning_lab.fault.scope import FaultScope, fault_enabled
from x509_provisioning_lab.v2.errors import LabError

DUT='cset-'+'1'*32; PEER='cset-'+'2'*32

def recipe(**kw):
    return {'name':'fixture scenario','dut_set_id':DUT,'peer_set_id':PEER,'target':'peer','fault_type':'expired_leaf',**kw}

class FaultCatalogTests(unittest.TestCase):
    def test_catalog_complete_and_implementation_status(self):
        c=catalog();self.assertEqual(c['catalog_version'],1);self.assertTrue(c['generator_available'])
        self.assertEqual({e['fi_id'] for e in c['entries']},{f'FI-{i:02}' for i in range(1,18)})
        self.assertEqual(len(c['entries']),24);self.assertEqual({e['fault_type'] for e in c['entries']},set(FAULT_TYPES))
        self.assertEqual({e['fi_id'] for e in c['deferred']},{'FI-18','FI-19'})
        self.assertEqual({e['fault_type'] for e in c['entries'] if e['implementation_status']=='IMPLEMENTED'},set(FAULT_TYPES))
        self.assertEqual({e['fault_type'] for e in c['entries'] if e['implementation_status']=='PLANNED'},set())
        self.assertEqual(len(CORE_FAULTS),18);self.assertEqual(len(ADVANCED_FAULTS),6)
        c['entries'][0]['parameters']['offset_seconds']['maximum']=0
        self.assertEqual(catalog()['entries'][0]['parameters']['offset_seconds']['maximum'],86400)
        self.assertEqual(expected_for('expired_root')['outcome'],'policy_dependent')
    def test_all_catalog_types_have_typed_params(self):
        for f in FAULT_TYPES:
            with self.subTest(f=f):
                extra={}
                if f=='wrong_intermediate':extra['parameters']={'replacement_issuer_object_id':'ca-'+'a'*32}
                elif f=='mixed_generation':extra['parameters']={'replacement_set_id':'cset-'+'3'*32,'component':'key'}
                elif f=='wrong_eku':extra['parameters']={'verify_purpose':'server'}
                elif f=='san_mismatch':extra['reference_identity']={'type':'DNS','value':'peer.lab.test'}
                elif f=='corrupt_leaf_der':extra['artifact_format']='der'
                m=ScenarioCreate.model_validate(recipe(fault_type=f,**extra))
                self.assertEqual(json_data(ScenarioCreate.model_validate_json(json.dumps(json_data(m)))),json_data(m))
    def test_strict_offset_and_default(self):
        for f in TIME_FAULTS:
            self.assertEqual(ScenarioCreate.model_validate(recipe(fault_type=f)).parameters.offset_seconds,60)
        for value in (1,86400):
            self.assertEqual(ScenarioCreate.model_validate(recipe(parameters={'offset_seconds':value})).parameters.offset_seconds,value)
        for value in (0,86401,True,False,'60',60.0,None):
            with self.subTest(value=value),self.assertRaises(ValidationError):
                ScenarioCreate.model_validate(recipe(parameters={'offset_seconds':value}))
    def test_extra_fields_and_wrong_parameter_type(self):
        cases=[recipe(unsafe=True),recipe(expected={'outcome':'pass'}),recipe(parameters={'variant':'empty_extension'}),recipe(parameters=None),recipe(parameters=[]),recipe(fault_type='missing_leaf',parameters={'offset_seconds':1}),recipe(fault_type='mixed_generation'),recipe(fault_type='wrong_intermediate',parameters={'replacement_issuer_object_id':PEER}),recipe(fault_type='wrong_eku',parameters={'verify_purpose':'dual'}),recipe(fault_type='invalid_san',parameters={'variant':'arbitrary'}),recipe(fault_type='FI-18')]
        for case in cases:
            with self.subTest(case=case),self.assertRaises(ValidationError):ScenarioCreate.model_validate(case)
        with self.assertRaises(ValidationError):RunCreate.model_validate({'target':'dut'})
    def test_ids_target_and_format(self):
        for case in (recipe(dut_set_id=PEER),recipe(dut_set_id='../'+DUT),recipe(peer_set_id='CA-'+'1'*32),recipe(revision_of=DUT),recipe(target='both'),recipe(name='\n'),recipe(name='a'*129),recipe(fault_type='corrupt_leaf_der'),recipe(fault_type='corrupt_leaf_pem',artifact_format='der')):
            with self.subTest(case=case),self.assertRaises(ValidationError):ScenarioCreate.model_validate(case)
    def test_reference_time_canonical_utc_and_strict(self):
        t=ScenarioCreate.model_validate(recipe(reference_time={'mode':'fixed','at':'2026-12-06T12:00:00+09:00'}))
        self.assertEqual(json_data(t)['reference_time']['at'],'2026-12-06T03:00:00Z')
        for rt in ({'mode':'fixed'},{'mode':'run_time','at':None},{'mode':'run_time','at':'2026-12-06T12:00:00Z'}, {'mode':'fixed','at':'1760000000'}, {'mode':'fixed','at':'2026-12-06T12:00:00'}, {'mode':'fixed','at':'0001-01-01T00:00:00+01:00'}, {'mode':'fixed','at':'2026-12-06T12:00:00.1Z'},{'mode':'fixed','at':1}):
            with self.subTest(rt=rt),self.assertRaises(ValidationError):ScenarioCreate.model_validate(recipe(reference_time=rt))
    def test_reference_identity_strict(self):
        with self.assertRaises(ValidationError):ScenarioCreate.model_validate(recipe(fault_type='san_mismatch'))
        for ref in ({'type':'URI','value':'urn:bad:%ZZ'},{'type':'IP','value':'fe80::1%eth0'},{'type':'DNS','value':'a..b'},{'type':'EMAIL','value':'a@b'}):
            with self.subTest(ref=ref),self.assertRaises(ValidationError):ScenarioCreate.model_validate(recipe(reference_identity=ref))
        m=ScenarioCreate.model_validate(recipe(reference_identity={'type':'DNS','value':'Peer.Lab.TEST.'}))
        self.assertEqual(m.reference_identity.value,'peer.lab.test')
    def test_mode_and_trusted_scope_strict(self):
        self.assertFalse(fault_enabled());self.assertFalse(fault_enabled('0'));self.assertTrue(fault_enabled('1'))
        for val in ('true','',1,True,' 1','2'):
            with self.subTest(val=val),self.assertRaises(LabError):fault_enabled(val)
        for fields in ({'admin':1},{'fault_access':'yes'},{'private_export':1},{'labs':['lab']}):
            with self.subTest(fields=fields),self.assertRaises(LabError):FaultScope('actor',**fields)
        with self.assertRaises(ValidationError):KeyPlan(kind='external')
        with self.assertRaises(ValidationError):Inspection(status='INTENDED_FAULT_CONFIRMED',dut_test_performed=True,checks=['test'])
