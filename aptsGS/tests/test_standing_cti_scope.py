"""STANDING_CTI scope acceptance gate (docs/CTI_STANDING_SCOPE_DESIGN.md, S1-S4).

Runs against an isolated real SQLite governance database built from the shipped
schema + seed + 05 migration, so repository SQL, hashing and gates are exercised
end to end. Legacy mission-bound behaviour must remain byte-identical.
"""
from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.db import Db
from app.governance_service import GovernanceError, GovernanceService
from app.models import AuthorizationRequest, PolicyDecisionRevalidationRequest, ScopeContractCreate
from app.repositories import GovernanceRepository
from app.scope_binding import scope_mission_binding, standing_scope_problems
from app.utils import sha256_json

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "auto-cti-"
NOW = datetime.now(timezone.utc)


def _build_db(path: Path, *, migrate: bool) -> GovernanceRepository:
    with closing(sqlite3.connect(path)) as conn:
        conn.executescript((ROOT / "sql/03_governance_sqlite_schema.sql").read_text(encoding="utf-8"))
        conn.executescript((ROOT / "sql/04_seed_default_policies_sqlite.sql").read_text(encoding="utf-8"))
        if migrate:
            conn.executescript((ROOT / "sql/05_standing_cti_scope_sqlite.sql").read_text(encoding="utf-8"))
        conn.commit()
    return GovernanceRepository(Db({"driver": "sqlite", "path": str(path)}))


@pytest.fixture
def service(tmp_path):
    return GovernanceService(repo=_build_db(tmp_path / "governance.sqlite3", migrate=True))


@pytest.fixture
def legacy_service(tmp_path):
    return GovernanceService(repo=_build_db(tmp_path / "legacy.sqlite3", migrate=False))


def _source(source_id="nvd-cve", **overrides):
    item = {"source_id": source_id, "source_type": "CTI", "allowed": True, "constraints": {"read_only": True}}
    item.update(overrides)
    return item


def _standing_payload(**overrides):
    payload = {
        "mission_id": "standing-cti-public",
        "binding_mode": "STANDING_CTI",
        "mission_id_prefix": PREFIX,
        "name": "Standing CTI public source read",
        "valid_from": NOW - timedelta(minutes=1),
        "valid_until": NOW + timedelta(days=30),
        "created_by": "operator-01",
        "approved_by": "approver-01",
        "targets": [],
        "sources": [_source("nvd-cve"), _source("nvd-cpe")],
        "action_constraints": [{
            "action_class": "CTI_SOURCE_READ", "action_name": "INCREMENTAL_FETCH", "effect": "ALLOW",
            "max_risk_level": "LOW", "requires_approval": False,
            "constraints": {"read_only": True, "target_actuation": False},
        }],
    }
    payload.update(overrides)
    return payload


def _mission_payload(**overrides):
    payload = _standing_payload(mission_id="mission-cti-001", binding_mode="MISSION", mission_id_prefix=None)
    payload.update(overrides)
    return payload


def _cti_request(scope_id, mission_id="auto-cti-nvd-cve-20261231-abc12345", **overrides):
    body = {
        "mission_id": mission_id, "scope_contract_id": scope_id, "subject_component": "CTI-A02",
        "action_class": "CTI_SOURCE_READ", "action_name": "INCREMENTAL_FETCH",
        "resource_type": "CTI_SOURCE", "resource_value": "nvd-cve", "requested_by": "CTI-A02",
    }
    body.update(overrides)
    return AuthorizationRequest(**body)


def _revalidation(decision, request: AuthorizationRequest):
    return PolicyDecisionRevalidationRequest(
        decision_id=decision["decision_id"], request_id=decision["request_id"], mission_id=request.mission_id,
        scope_contract_id=decision["scope_contract_id"], scope_version=decision["scope_version"],
        policy_set_id=decision["policy_set_id"], policy_version=decision["policy_version"],
        decision_hash=decision["decision_hash"], subject_component=request.subject_component,
        action_class=request.action_class, action_name=request.action_name,
        resource_type=request.resource_type, resource_value=request.resource_value,
    )


# ---------------------------------------------------------------- S1 schema/repo

def test_migration_adds_columns_with_mission_default(service):
    columns = {r["name"]: r for r in service.repo.db.fetch_all('PRAGMA table_info("gov_scope_contracts")')}
    assert {"binding_mode", "mission_id_prefix"} <= set(columns)
    scope = service.create_scope_contract(ScopeContractCreate(**_mission_payload()))
    assert scope["binding_mode"] == "MISSION" and scope["mission_id_prefix"] is None


def test_corrupt_binding_mode_fails_closed(service):
    scope = service.create_scope_contract(ScopeContractCreate(**_mission_payload()))
    with pytest.raises(sqlite3.IntegrityError):
        service.repo.db.execute("UPDATE gov_scope_contracts SET binding_mode='ANY' WHERE scope_contract_id=%(id)s",
                                {"id": scope["scope_contract_id"]})


def test_unmigrated_database_reads_scopes_as_mission_bound(legacy_service):
    scope = legacy_service.create_scope_contract(ScopeContractCreate(**_mission_payload()))
    assert scope["binding_mode"] == "MISSION"
    with pytest.raises(GovernanceError, match="sql/05"):
        legacy_service.create_scope_contract(ScopeContractCreate(**_standing_payload()))
    rows = legacy_service.repo.db.fetch_all("SELECT scope_contract_id FROM gov_scope_contracts")
    assert [r["scope_contract_id"] for r in rows] == [scope["scope_contract_id"]]


def test_standing_scope_is_never_resolved_implicitly(service):
    scope = service.create_scope_contract(ScopeContractCreate(**_standing_payload()))
    assert service.repo.find_active_scope_for_mission("standing-cti-public") is None
    assert service.repo.get_scope_contract(scope["scope_contract_id"])["binding_mode"] == "STANDING_CTI"


# ---------------------------------------------------------------- S2 create rules/hash

@pytest.mark.parametrize("overrides, code", [
    ({"mission_id_prefix": None}, "STANDING_PREFIX_INVALID"),
    ({"mission_id_prefix": "Auto CTI"}, "STANDING_PREFIX_INVALID"),
    ({"mission_id_prefix": "auto-cti"}, "STANDING_PREFIX_INVALID"),
    ({"targets": [{"target_type": "HOST", "target_value": "127.0.0.1"}]}, "STANDING_TARGETS_FORBIDDEN"),
    ({"sources": []}, "STANDING_SOURCES_REQUIRED"),
    ({"sources": [_source("*")]}, "STANDING_SOURCE_ID_INVALID"),
    ({"sources": [_source(source_type="FEED")]}, "STANDING_SOURCE_TYPE_NOT_CTI"),
    ({"sources": [_source(allowed=False)]}, "STANDING_SOURCE_NOT_ALLOWED"),
    ({"sources": [_source(constraints={})]}, "STANDING_SOURCE_NOT_READ_ONLY"),
    ({"action_constraints": []}, "STANDING_ACTION_CONSTRAINTS_REQUIRED"),
    ({"action_constraints": [{"action_class": "TARGET_RECON", "effect": "ALLOW"}]}, "STANDING_ACTION_CLASS_FORBIDDEN"),
    ({"valid_until": None}, "STANDING_VALID_UNTIL_REQUIRED"),
    ({"valid_until": NOW - timedelta(days=1)}, "STANDING_VALIDITY_INTERVAL_INVALID"),
    ({"valid_until": NOW + timedelta(days=91)}, "STANDING_VALIDITY_EXCEEDS_90_DAYS"),
    ({"approved_by": None}, "STANDING_APPROVER_REQUIRED"),
    ({"approved_by": "CTI-A02"}, "STANDING_APPROVER_NOT_HUMAN"),
])
def test_standing_create_rules_reject(overrides, code):
    with pytest.raises(ValidationError, match=code):
        ScopeContractCreate(**_standing_payload(**overrides))


def test_mission_scope_must_not_set_prefix():
    with pytest.raises(ValidationError, match="MISSION_SCOPE_MUST_NOT_SET_PREFIX"):
        ScopeContractCreate(**_mission_payload(mission_id_prefix=PREFIX))


def test_problem_codes_are_deterministic():
    kwargs = dict(binding_mode="STANDING_CTI", mission_id_prefix=None, valid_from=NOW, valid_until=None,
                  approved_by=None, targets=[{"x": 1}], sources=[], action_constraints=[], now=NOW)
    assert standing_scope_problems(**kwargs) == standing_scope_problems(**kwargs) == sorted(standing_scope_problems(**kwargs))


def test_mission_scope_hash_core_is_unchanged(service):
    scope = service.create_scope_contract(ScopeContractCreate(**_mission_payload()))
    core = {
        "scope_contract_id": scope["scope_contract_id"], "mission_id": scope["mission_id"], "name": scope["name"],
        "policy_set_id": scope["policy_set_id"], "version": scope["version"],
        "valid_from": _iso(scope["valid_from"]), "valid_until": _iso(scope["valid_until"]),
        "created_by": scope["created_by"], "approved_by": scope["approved_by"],
        "targets": [], "sources": [ScopeContractCreate(**_mission_payload()).sources[i].model_dump(mode="json") for i in range(2)],
        "action_constraints": [_constraint_dump(c) for c in scope["action_constraints"]],
        "metadata": scope["metadata"],
    }
    assert sha256_json(core) == scope["contract_hash"]


def test_standing_scope_hash_binds_binding_fields(service):
    first = service.create_scope_contract(ScopeContractCreate(**_standing_payload()))
    core = {
        "scope_contract_id": first["scope_contract_id"], "mission_id": first["mission_id"], "name": first["name"],
        "policy_set_id": first["policy_set_id"], "version": first["version"],
        "valid_from": _iso(first["valid_from"]), "valid_until": _iso(first["valid_until"]),
        "created_by": first["created_by"], "approved_by": first["approved_by"], "targets": [],
        "sources": [ScopeContractCreate(**_standing_payload()).sources[i].model_dump(mode="json") for i in range(2)],
        "action_constraints": [_constraint_dump(c) for c in first["action_constraints"]],
        "metadata": first["metadata"],
    }
    assert sha256_json(core) != first["contract_hash"]
    core.update(binding_mode="STANDING_CTI", mission_id_prefix=PREFIX,
                hash_schema="gss-scope-contract-hash-v2-standing-cti")
    assert sha256_json(core) == first["contract_hash"]


def _iso(value):
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _constraint_dump(row):
    return {"action_class": row["action_class"], "action_name": row["action_name"], "effect": row["effect"],
            "max_risk_level": row["max_risk_level"], "requires_approval": bool(row["requires_approval"]),
            "constraints": row["constraints"]}


# ---------------------------------------------------------------- S3 gate

def test_standing_scope_allows_prefixed_cti_missions(service):
    scope = service.create_scope_contract(ScopeContractCreate(**_standing_payload()))
    for mission in ("auto-cti-nvd-cve-20261231-aaaa1111", "auto-cti-nvd-cpe-20270101-bbbb2222"):
        req = _cti_request(scope["scope_contract_id"], mission, resource_value="nvd-cve")
        decision = service.evaluate_authorization(req)
        assert decision["decision"] == "ALLOW", decision["reason_codes"]
        assert decision["mission_id"] == mission and decision["scope_contract_id"] == scope["scope_contract_id"]
        result = service.revalidate_policy_decision(_revalidation(decision, req))
        assert result["status"] == "VALID", result


@pytest.mark.parametrize("overrides, code", [
    ({"mission_id": "mission-other-1"}, "STANDING_SCOPE_MISSION_PREFIX_MISMATCH"),
    ({"mission_id": "auto-cti-"}, "STANDING_SCOPE_MISSION_PREFIX_MISMATCH"),
    ({"subject_component": "APTS-MO01"}, "STANDING_SCOPE_SUBJECT_FORBIDDEN"),
    ({"resource_type": "HOST"}, "STANDING_SCOPE_RESOURCE_TYPE_FORBIDDEN"),
    ({"action_class": "TARGET_RECON", "resource_type": "HOST", "resource_value": "127.0.0.1"},
     "STANDING_SCOPE_ACTION_CLASS_FORBIDDEN"),
])
def test_standing_scope_denies_out_of_contract_requests(service, overrides, code):
    scope = service.create_scope_contract(ScopeContractCreate(**_standing_payload()))
    decision = service.evaluate_authorization(_cti_request(scope["scope_contract_id"], **overrides))
    assert decision["decision"] == "DENY" and code in decision["reason_codes"]


def test_standing_scope_source_allowlist_still_applies(service):
    scope = service.create_scope_contract(ScopeContractCreate(**_standing_payload()))
    decision = service.evaluate_authorization(_cti_request(scope["scope_contract_id"], resource_value="mitre-attack"))
    assert decision["decision"] == "DENY" and "SOURCE_NOT_ALLOWLISTED" in decision["reason_codes"]


def test_standing_scope_requires_explicit_id():
    scope = {"scope_contract_id": "scope-standing", "binding_mode": "STANDING_CTI", "mission_id_prefix": PREFIX}
    result = scope_mission_binding(scope, mission_id="auto-cti-x-1", action_class="CTI_SOURCE_READ",
                                   subject_component="CTI-A02", resource_type="CTI_SOURCE",
                                   named_scope_contract_id=None)
    assert not result.matched and result.reasons == ("STANDING_SCOPE_REQUIRES_EXPLICIT_ID",)


def test_mission_scope_behaviour_unchanged(service):
    scope = service.create_scope_contract(ScopeContractCreate(**_mission_payload()))
    ok = service.evaluate_authorization(_cti_request(scope["scope_contract_id"], "mission-cti-001"))
    assert ok["decision"] == "ALLOW", ok["reason_codes"]
    bad = service.evaluate_authorization(_cti_request(scope["scope_contract_id"], "auto-cti-nvd-cve-1"))
    # Legacy shape: mismatch code, then the CTI source-match reason (unchanged).
    assert bad["decision"] == "DENY" and bad["reason_codes"] == ["SCOPE_MISSION_MISMATCH", "SOURCE_ALLOWLIST_MATCH"]


def test_revoked_standing_scope_blocks_revalidation(service):
    scope = service.create_scope_contract(ScopeContractCreate(**_standing_payload()))
    req = _cti_request(scope["scope_contract_id"])
    decision = service.evaluate_authorization(req)
    assert decision["decision"] == "ALLOW"
    service.repo.db.execute("UPDATE gov_scope_contracts SET status='REVOKED' WHERE scope_contract_id=%(id)s",
                            {"id": scope["scope_contract_id"]})
    result = service.revalidate_policy_decision(_revalidation(decision, req))
    assert result["status"] != "VALID" and "CURRENT_SCOPE_NOT_ACTIVE" in result["reason_codes"]
    assert service.evaluate_authorization(_cti_request(scope["scope_contract_id"]))["decision"] == "DENY"


def test_expired_standing_scope_denies(service):
    scope = service.create_scope_contract(ScopeContractCreate(**_standing_payload()))
    service.repo.db.execute("UPDATE gov_scope_contracts SET valid_until=%(t)s WHERE scope_contract_id=%(id)s",
                            {"t": NOW - timedelta(seconds=1), "id": scope["scope_contract_id"]})
    decision = service.evaluate_authorization(_cti_request(scope["scope_contract_id"]))
    assert decision["decision"] == "DENY" and "NO_ACTIVE_SCOPE_CONTRACT" in decision["reason_codes"]


def test_emergency_stop_overrides_standing_scope(service):
    scope = service.create_scope_contract(ScopeContractCreate(**_standing_payload()))
    service.repo.db.execute("UPDATE gov_emergency_state SET active=1, reason='test' WHERE singleton_id=1")
    assert service.repo.get_emergency_state()["active"]
    decision = service.evaluate_authorization(_cti_request(scope["scope_contract_id"]))
    assert decision["decision"] == "DENY"


def test_service_rejects_standing_scope_after_profiles(service):
    request = ScopeContractCreate(**_standing_payload())
    # Simulate a profile/path that would widen the rules: service re-check must refuse.
    with pytest.raises(GovernanceError, match="STANDING_ACTION_CLASS_FORBIDDEN"):
        _create_with_extra_rule(service, request)
    assert service.repo.db.fetch_all("SELECT 1 FROM gov_scope_contracts") == []


def _create_with_extra_rule(service, request):
    import app.governance_service as gs
    original = gs.apply_workflow_profile

    def widened(constraints, profile):
        rules, meta = original(constraints, profile)
        return rules + [{"action_class": "TARGET_RECON", "action_name": "*", "effect": "ALLOW",
                         "max_risk_level": "LOW", "requires_approval": False, "constraints": {}}], meta
    gs.apply_workflow_profile = widened
    try:
        return service.create_scope_contract(request)
    finally:
        gs.apply_workflow_profile = original
