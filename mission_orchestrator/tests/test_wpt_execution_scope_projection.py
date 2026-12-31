from copy import deepcopy
import pytest
from mission_orchestrator.governance_binding import build_governance_scope_payload


def project(rules):
    capability = dict(capability_id='web_technology_fingerprinting',
        subject_component='PENTEST-SUB01', action_class='TARGET_RECON',
        action_name='web_technology_fingerprinting', authorization_mode='REQUIRED',
        resource_types=['URL'], max_risk_level='LOW', requires_human_approval=False,
        constraints={'max_requests':6}, source_allowlist=[])
    scope = dict(scope={'targets':[]}, roe={},
        identity=dict(mission_scope_contract_id='scope-one',contract_version=1,snapshot_id='snap-one'),
        integrity={'canonical_sha256':'a'*64},
        metadata={'gss_scope_sync':{'action_constraints':rules}})
    result=build_governance_scope_payload(mission_id='mission-one',
        scope_record={'contract':scope}, binding_request=dict(capabilities=[capability],
        metadata={},policy_set_id='default-policy',actor='test'),operation_id='op-one',request_sha256='b'*64)
    return [r for r in result['action_constraints'] if r['action_name']=='AUTHORIZE_TARGET_EXECUTION']


RULE=dict(action_class='TARGET_RECON',action_name='AUTHORIZE_TARGET_EXECUTION',
    effect='ALLOW',requires_approval=False,
    constraints={'allowed_techniques':['WEB_TECHNOLOGY_FINGERPRINT','TCP_CONNECT_SCAN'],
                 'max_network_requests':20})


def test_projects_exact_wpt_execution_route_without_other_techniques():
    rules=project([deepcopy(RULE)])
    assert len(rules)==1
    assert rules[0]['constraints']['allowed_techniques']==['WEB_TECHNOLOGY_FINGERPRINT']
    assert rules[0]['constraints']['max_network_requests']==20
    assert rules[0]['constraints']['max_requests']==6


@pytest.mark.parametrize('change',[{'effect':'DENY'}, {'effect':'REVIEW'},
    {'requires_approval':True}, {'constraints':{'allowed_techniques':['TCP_CONNECT_SCAN']}},
    {'constraints':{'allowed_techniques':['WEB_TECHNOLOGY_FINGERPRINT'],
                    'prohibited_techniques':['WEB_TECHNOLOGY_FINGERPRINT']}}])
def test_does_not_expand_source_permissions(change):
    assert project([{**deepcopy(RULE),**change}])==[]


def test_missing_source_permission_and_explicit_deny_fail_closed():
    assert project([])==[]
    assert project([deepcopy(RULE),{**deepcopy(RULE),'effect':'DENY'}])==[]


# WS-DISC (live 2026-12-30): a source scope that explicitly permits
# BOUNDED_WEB_SURFACE_DISCOVERY must reach the bound execution route, otherwise
# GSS fresh authorization denies round 1 with EXECUTION_CHECK_FAILED:TECHNIQUE.
STAGE_WS_DISC_BINDING_PROJECTION_ACCEPTANCE = "STAGE_WS_DISC_BINDING_PROJECTION_ACCEPTANCE"
DISC = 'BOUNDED_WEB_SURFACE_DISCOVERY'
WPT3 = ['WEB_TECHNOLOGY_FINGERPRINT', 'BOUNDED_WEB_SURFACE_ENUMERATION', DISC]


def _cap(capability_id, max_requests):
    return dict(capability_id=capability_id, subject_component='PENTEST-SUB01',
        action_class='TARGET_RECON', action_name=capability_id, authorization_mode='REQUIRED',
        resource_types=['URL'], max_risk_level='LOW', requires_human_approval=False,
        constraints={'max_requests': max_requests}, source_allowlist=[])


def project_caps(rules, caps):
    scope = dict(scope={'targets': []}, roe={},
        identity=dict(mission_scope_contract_id='scope-one', contract_version=1, snapshot_id='snap-one'),
        integrity={'canonical_sha256': 'a' * 64},
        metadata={'gss_scope_sync': {'action_constraints': rules}})
    result = build_governance_scope_payload(mission_id='mission-one', scope_record={'contract': scope},
        binding_request=dict(capabilities=caps, metadata={}, policy_set_id='default-policy', actor='test'),
        operation_id='op-one', request_sha256='b' * 64)
    return [r for r in result['action_constraints'] if r['action_name'] == 'AUTHORIZE_TARGET_EXECUTION']


def _rule(techniques):
    return dict(action_class='TARGET_RECON', action_name='AUTHORIZE_TARGET_EXECUTION', effect='ALLOW',
                requires_approval=False, constraints={'allowed_techniques': techniques,
                                                      'max_network_requests': 12})


ALL_CAPS = [_cap('web_technology_fingerprinting', 6), _cap('web_surface_enumeration', 5),
            _cap('web_surface_discovery', 24)]


def test_discovery_projected_when_source_and_capability_permit():
    rules = project_caps([_rule(WPT3)], deepcopy(ALL_CAPS))
    assert len(rules) == 1
    assert rules[0]['constraints']['allowed_techniques'] == WPT3
    # tighten-only: the shared route keeps the smallest per-profile cap and the source budget
    assert rules[0]['constraints']['max_requests'] == 5
    assert rules[0]['constraints']['max_network_requests'] == 12


def test_discovery_not_projected_without_source_permission():
    rules = project_caps([_rule(WPT3[:2])], deepcopy(ALL_CAPS))
    assert DISC not in rules[0]['constraints']['allowed_techniques']


def test_discovery_not_projected_without_bound_capability():
    rules = project_caps([_rule(WPT3)], deepcopy(ALL_CAPS[:2]))
    assert DISC not in rules[0]['constraints']['allowed_techniques']


def test_discovery_prohibited_fails_closed():
    rule = _rule(WPT3)
    rule['constraints']['prohibited_techniques'] = [DISC]
    rules = project_caps([rule], deepcopy(ALL_CAPS))
    assert all(DISC not in r['constraints']['allowed_techniques'] for r in rules)


from mission_orchestrator.mission_routing_handoff_automation import wpt_followup_capabilities


def test_routing_handoff_adds_discovery_capability_only_when_named():
    ids = lambda rules: [c['capability_id'] for c in wpt_followup_capabilities(rules)]
    assert ids([_rule(WPT3)]) == ['web_surface_enumeration', 'web_surface_discovery']
    assert ids([_rule(WPT3[:2])]) == ['web_surface_enumeration']      # older scopes unchanged
    assert ids([_rule(['WEB_TECHNOLOGY_FINGERPRINT'])]) == []
    assert ids([]) == []
    review = {**_rule(WPT3), 'requires_approval': True}
    assert ids([review]) == []
    disc = next(c for c in wpt_followup_capabilities([_rule(WPT3)])
                if c['capability_id'] == 'web_surface_discovery')
    assert disc['constraints'] == {'execution_profile': 'wpt.bounded-surface-discovery.v1',
                                   'max_requests': 24, 'allowed_methods': ['GET'],
                                   'state_changing_requests': False}
    assert disc['requires_human_approval'] is False and disc['max_risk_level'] == 'LOW'


def test_live_mission_scope_shape_binds_and_projects_discovery():
    # Exact GSS rule shape of mission-gmo-a8aaa444 (live 2026-12-30): workflow_profile,
    # max_requests=12, no execution_profile. A binding built from it must carry the
    # discovery capability so GSS can ALLOW the TECHNIQUE check (was DENY).
    live = {'action_class': 'TARGET_RECON', 'action_name': 'AUTHORIZE_TARGET_EXECUTION',
            'effect': 'ALLOW', 'requires_approval': False, 'max_risk_level': 'LOW',
            'constraints': {'allowed_methods': ['GET'], 'allowed_techniques': WPT3,
                            'max_network_requests': 12, 'max_requests': 12, 'read_only': True,
                            'state_changing_requests': False,
                            'workflow_profile': 'WPT_FINGERPRINT_AUTONOMOUS_V1'}}
    caps = [c['capability_id'] for c in wpt_followup_capabilities([live])]
    assert caps == ['web_surface_enumeration', 'web_surface_discovery']
