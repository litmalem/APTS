"""S5: console write path for STANDING_CTI scopes (docs/CTI_STANDING_SCOPE_DESIGN.md)."""
from datetime import datetime, timedelta, timezone

from app.governance_service import GovernanceError
from test_web_console import console, scope_body  # noqa: F401  (fixture reuse)


def _standing_body(**contract_overrides):
    contract = {
        'mission_id': 'standing-cti-public', 'name': 'Standing CTI', 'created_by': 'forged', 'approved_by': 'forged',
        'binding_mode': 'STANDING_CTI', 'mission_id_prefix': 'auto-cti-',
        'valid_until': (datetime.now(timezone.utc) + timedelta(days=30)).isoformat(),
        'sources': [{'source_id': 'nvd-cve', 'source_type': 'CTI', 'allowed': True, 'constraints': {'read_only': True}}],
        'action_constraints': [{'action_class': 'CTI_SOURCE_READ', 'action_name': 'INCREMENTAL_FETCH',
                                'effect': 'ALLOW', 'max_risk_level': 'LOW'}],
    }
    contract.update(contract_overrides)
    return {'contract': contract, 'reason': 'Standing CTI read for adaptive sync', 'workflow_profile': 'NONE'}


def test_console_creates_standing_scope_with_authenticated_approver(console):
    client, service, _ = console
    response = client.post('/api/governance/console/scopes', json=_standing_body())
    assert response.status_code == 200, response.text
    created = service.created[-1]
    assert created.binding_mode.value == 'STANDING_CTI' and created.mission_id_prefix == 'auto-cti-'
    assert created.approved_by == 'person-01' and created.created_by == 'person-01'


def test_console_rejects_invalid_standing_scope(console):
    client, service, _ = console
    body = _standing_body(valid_until=None)
    response = client.post('/api/governance/console/scopes', json=body)
    assert response.status_code == 422 and 'STANDING_VALID_UNTIL_REQUIRED' in response.text
    assert not service.created


def test_console_revision_must_keep_binding_mode(console):
    client, service, _ = console  # fixture predecessor is mission-bound
    body = _standing_body(mission_id='mission-test')
    body.update(previous_id='scope-old', expected_version=1)
    response = client.post('/api/governance/console/scopes', json=body)
    assert response.status_code == 422 and 'binding mode' in response.text
    assert service.db.old['status'] == 'ACTIVE' and not service.created


def test_console_maps_service_governance_error_to_422(console):
    client, service, _ = console

    def refuse(*_a, **_k):
        raise GovernanceError('Standing scope requires the sql/05 standing CTI scope migration')
    service.create_scope_contract = refuse
    response = client.post('/api/governance/console/scopes', json=_standing_body())
    assert response.status_code == 422 and 'sql/05' in response.text
