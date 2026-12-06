"""Closed catalog of single-fault operations.

Descriptions are expectations, not DUT test results. Return copies to callers.
"""
from copy import deepcopy
from . import CATALOG_VERSION

# fault_type: (FI, priority, stage, outcome, prerequisites, parameter schema)
_TIME = {'offset_seconds': {'type': 'integer', 'minimum': 1, 'maximum': 86400, 'default': 60}}
_ENTRIES = {
    'expired_leaf': ('FI-01','P0','certificate_path_validation','reject',('reference_time_matches','new_handshake'),_TIME),
    'expired_intermediate': ('FI-02','P0','certificate_path_validation','reject',('reference_time_matches','original_root_trusted','new_handshake'),_TIME),
    'expired_root': ('FI-03','P1','trust_anchor_validation','policy_dependent',('reference_time_matches','explicit_shadow_root_trust','trust_anchor_expiry_policy'),_TIME),
    'future_leaf': ('FI-04','P0','certificate_path_validation','reject',('reference_time_matches','new_handshake'),_TIME),
    'future_intermediate': ('FI-04','P0','certificate_path_validation','reject',('reference_time_matches','original_root_trusted'),_TIME),
    'missing_intermediate': ('FI-05','P0','path_building','reject',('original_root_trusted','no_cached_issuer_or_aia'),{}),
    'wrong_root': ('FI-06','P0','path_building','reject',('original_root_only_trusted',),{}),
    'wrong_intermediate': ('FI-07','P0','path_building','reject',('no_cached_issuer_or_aia',),{'replacement_issuer_object_id':{'type':'ca-id','required':True}}),
    'wrong_leaf_key': ('FI-08','P0','key_load_or_possession','reject',('private_export_authorized',),{}),
    'invalid_signature': ('FI-09','P1','signature_validation','reject',('original_root_trusted',),{}),
    'wrong_ku': ('FI-10','P0','purpose_validation','reject',('digital_signature_usage_enforced',),{}),
    'wrong_eku': ('FI-10','P0','purpose_validation','reject',('requested_purpose_enforced',),{'verify_purpose':{'enum':['client','server'],'required':True}}),
    'san_mismatch': ('FI-11','P0','identity_validation','reject',('reference_identity_checked',),{}),
    'invalid_san': ('FI-11','P0','normal_profile_validation','reject',('normal_san_profile_enforced',),{'variant':{'enum':['malformed_uri','empty_extension'],'default':'malformed_uri'}}),
    'issuer_not_ca': ('FI-12','P1','certificate_path_validation','reject',('ca_constraints_enforced',),{}),
    'pathlen_exceeded': ('FI-12','P1','certificate_path_validation','reject',('path_length_enforced',),{}),
    'unknown_critical_extension': ('FI-13','P1','certificate_path_validation','reject',('unknown_critical_extension_enforced',),{}),
    'leaf_revoked_overlay': ('FI-14','P0','overlay_revocation','reject',('run_overlay_applied',),{}),
    'issuer_revoked_overlay': ('FI-15','P0','overlay_revocation','reject',('run_overlay_applied','different_intermediate_issuers'),{}),
    'mixed_generation': ('FI-16','P1','key_or_path_validation','reject',('actual_component_mismatch',),{'replacement_set_id':{'type':'cset-id','required':True},'component':{'enum':['key','intermediate'],'required':True}}),
    'corrupt_leaf_pem': ('FI-17','P0','certificate_parse','reject',('raw_fixture_bytes_used',),{}),
    'corrupt_leaf_der': ('FI-17','P0','certificate_parse','reject',('raw_fixture_bytes_used',),{}),
    'missing_leaf': ('FI-17','P0','certificate_load','reject',('no_alternate_leaf_file',),{}),
    'corrupt_leaf_key': ('FI-17','P1','key_load','reject',('private_export_authorized',),{}),
}
FAULT_TYPES = tuple(_ENTRIES)
# Keep the WS-02/WS-03 groups stable for traceability.
ADVANCED_FAULTS = frozenset(('expired_root','invalid_signature','issuer_not_ca','pathlen_exceeded','unknown_critical_extension','mixed_generation'))
CORE_FAULTS = frozenset(FAULT_TYPES)-ADVANCED_FAULTS
IMPLEMENTED_FAULTS = frozenset(FAULT_TYPES)
TIME_FAULTS = frozenset(k for k,v in _ENTRIES.items() if v[0] in ('FI-01','FI-02','FI-03','FI-04'))
INTERMEDIATE_FAULTS = frozenset(('expired_intermediate','future_intermediate','missing_intermediate','wrong_intermediate','issuer_not_ca','pathlen_exceeded','issuer_revoked_overlay'))
KEY_FAULTS = frozenset(('wrong_leaf_key','corrupt_leaf_key'))


def expected_for(fault_type):
    _,_,stage,outcome,conditions,_ = _ENTRIES[fault_type]
    return {'stage':stage, 'outcome':outcome, 'conditions':list(conditions)}


def catalog():
    return {'catalog_version': CATALOG_VERSION, 'test_only': True,
            'generator_available': True,
            'entries': [{'fault_type':k,'fi_id':v[0],'priority':v[1],
                         'parameters':deepcopy(v[5]),'expected':expected_for(k),
                         'requires_intermediate':k in INTERMEDIATE_FAULTS,
                         'requires_lab_key':k in KEY_FAULTS,
                         'requires_reference_identity':k=='san_mismatch',
                         'required_format':{'corrupt_leaf_pem':'pem','corrupt_leaf_der':'der'}.get(k),
                         'targets':['dut','peer'],'implementation_status':'IMPLEMENTED' if k in IMPLEMENTED_FAULTS else 'PLANNED'}
                        for k,v in _ENTRIES.items()],
            'deferred':[{'fi_id':'FI-18','reason':'RTC control deferred'},
                        {'fi_id':'FI-19','reason':'Network disruption deferred'}]}
