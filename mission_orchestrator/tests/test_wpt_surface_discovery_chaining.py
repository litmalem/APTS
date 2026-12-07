"""WS-DISC Phase 3 — surface-discovery auto-chaining acceptance.

STAGE_6_WPT_DISCOVERY_CHAINING_ACCEPTANCE asserts:
  * A round-1 discovery intake is the exact deterministic projection of a sealed
    WPT enumeration result (``wptreq-disc1-*``), and a round-2 intake is the exact
    projection of the sealed round-1 discovery result (``wptreq-disc2-*``) — the
    ``wptreq-enum-* <- wptreq-auto-*`` pattern, extended one more hop.
  * The discovery_context is self-sealing: any hand-edit is rejected by the intake
    contract (determinism / hash-chain invariants 1 & 2).
  * Discovery intakes reserve exactly the bounded plan length of their round and
    draw down the same per-(mission,task) budget as fingerprint/enumeration, and a
    replay is idempotent (no second reservation).
  * ``WPTIntakeAuthoritySource.resolve`` re-derives the follow-up from the
    authoritative sealed parent and fails closed on any divergence or missing
    parent (governance never trusts a caller-supplied discovery projection).
  * Auto-chaining defaults to LAB-only; the env flag overrides either way.

No governance path is loosened and no target I/O is performed anywhere here.
"""
from __future__ import annotations

from copy import deepcopy

import pytest

from adapters.surface_discovery_contract import validate_discovery
from adapters.surface_discovery_engine import (
    derive_discovery_context, normalize_discovery, _target_prefix,
)
from execution_subsystem.discovery_followup_contract import (
    build_discovery_round1_intake, build_discovery_round2_intake,
)
from execution_subsystem.execution_contract import (
    ExecutionRequestConflict, ExecutionRequestIntegrityError, ExecutionRequestValidationError,
)
from execution_subsystem.wpt_intake_contract import normalize_wpt_intake
from execution_subsystem.wpt_intake_repository import WPTIntakeRepository, _seal, _seal_result
from execution_subsystem.wpt_intake_service import WPTIntakeService

TARGET = {"target_type": "URL", "target_value": "http://127.0.0.1:3000/"}
MISSION, TASK = "mission-gmo-disc", "ptask-disc"


def _enum_intake():
    return {"schema_version": "apts-wpt-governed-intake-v4", "intake_id": "wptreq-enum-seed",
            "idempotency_key": "idem-wpt-enum-seed", "mission_id": MISSION, "task_id": TASK,
            "target": deepcopy(TARGET), "profile": "enumeration"}


def _enum_observation():
    return {"schema_version": "web-technology-observation-v5", "mode": "enumeration",
            "target": TARGET["target_value"],
            "observations": [
                {"url": "http://127.0.0.1:3000/", "status_code": 200,
                 "script_sources": ["/main.js", "/runtime.js"]},
                {"url": "http://127.0.0.1:3000/robots.txt", "status_code": 200}]}


def _enum_result_record(observation=None, result_sha="a" * 64):
    return {"result": {"observation": observation or _enum_observation(), "result_sha256": result_sha},
            "profile_id": "wpt.bounded-enumeration.v1", "intake_id": "wptreq-enum-seed",
            "mission_id": MISSION, "task_id": TASK, "target": deepcopy(TARGET)}


def _round1_result(context):
    # A minimal, strictly-valid web-surface-discovery-v1 round-1 document.
    result = normalize_discovery(TARGET["target_value"], 1, context, [])
    return validate_discovery(result)


def test_round1_and_round2_are_deterministic_projections_of_sealed_parents():
    enum_intake, enum_result = _enum_intake(), _enum_result_record()
    disc1 = build_discovery_round1_intake(enum_intake, enum_result)
    assert disc1["intake_id"].startswith("wptreq-disc1-")
    assert disc1["profile"] == "discovery" and disc1["discovery_round"] == 1
    assert disc1["discovery_source_intake_id"] == enum_intake["intake_id"]
    assert disc1["discovery_context"]["script_paths"] == ["/main.js", "/runtime.js"]
    # Deterministic and round-trips through the strict intake contract unchanged.
    assert build_discovery_round1_intake(enum_intake, _enum_result_record()) == disc1
    assert normalize_wpt_intake(disc1) == disc1

    r1 = _round1_result(disc1["discovery_context"])
    disc1_result_record = {"result": {"observation": r1, "result_sha256": "b" * 64},
                           "profile_id": "wpt.bounded-surface-discovery.v1",
                           "intake_id": disc1["intake_id"], "mission_id": MISSION,
                           "task_id": TASK, "target": deepcopy(TARGET)}
    disc2 = build_discovery_round2_intake(disc1, disc1_result_record)
    assert disc2["intake_id"].startswith("wptreq-disc2-")
    assert disc2["discovery_round"] == 2
    assert disc2["discovery_source_intake_id"] == disc1["intake_id"]
    assert disc2["discovery_round1_result"] == r1
    assert normalize_wpt_intake(disc2) == disc2
    assert build_discovery_round2_intake(disc1, disc1_result_record) == disc2


def test_discovery_context_is_self_sealing_and_tamper_evident():
    disc1 = build_discovery_round1_intake(_enum_intake(), _enum_result_record())
    tampered = deepcopy(disc1)
    tampered["discovery_context"]["script_paths"] = ["/evil.js"]
    with pytest.raises(ExecutionRequestValidationError):
        normalize_wpt_intake(tampered)
    # A context digest that does not re-seal is rejected even if structurally sane.
    tampered2 = deepcopy(disc1)
    tampered2["discovery_context"]["discovery_context_sha256"] = "f" * 64
    with pytest.raises(ExecutionRequestValidationError):
        normalize_wpt_intake(tampered2)


def test_round1_requires_a_sealed_enumeration_observation():
    # Non-URL target, wrong parent profile, and a non-enumeration observation all fail.
    with pytest.raises(ValueError):
        build_discovery_round1_intake({**_enum_intake(), "profile": "fingerprinting"}, _enum_result_record())
    bad = _enum_result_record()
    bad["profile_id"] = "wpt.fingerprinting.v1"
    with pytest.raises(ValueError):
        build_discovery_round1_intake(_enum_intake(), bad)
    bad2 = _enum_result_record(observation={**_enum_observation(), "mode": "fingerprinting"})
    with pytest.raises(ValueError):
        build_discovery_round1_intake(_enum_intake(), bad2)


def test_round2_requires_the_matching_sealed_round1_discovery_result():
    disc1 = build_discovery_round1_intake(_enum_intake(), _enum_result_record())
    r1 = _round1_result(disc1["discovery_context"])
    # A round-2 observation (wrong round) cannot seed round 2.
    wrong_round = {**r1, "round": 2}
    record = {"result": {"observation": wrong_round, "result_sha256": "b" * 64},
              "profile_id": "wpt.bounded-surface-discovery.v1", "intake_id": disc1["intake_id"],
              "mission_id": MISSION, "task_id": TASK, "target": deepcopy(TARGET)}
    with pytest.raises(ValueError):
        build_discovery_round2_intake(disc1, record)


_ENUM_ACTION = {"action_class": "TARGET_RECON", "capability_id": "web_technology_enumeration",
                "technique": "BOUNDED_WEB_ENUMERATION"}


def _seed_parent(repo, *, budget=12, enum_limit=5):
    """Seed a sealed enumeration intake + VALIDATED result so resolve()/append re-derive."""
    enum_intake = _enum_intake()
    authority = {"mission_id": MISSION, "task_id": TASK, "profile_id": "wpt.bounded-enumeration.v1",
                 "action": deepcopy(_ENUM_ACTION), "limits": {"max_requests": enum_limit},
                 "mission_network_request_budget": budget}
    repo.append(_seal({"schema_version": "apts-wpt-governed-intake-record-v1",
                       "status": "ACCEPTED_PENDING_STAGE6", "intake": deepcopy(enum_intake),
                       "authority_snapshot": authority}))
    # A sealed, successful enumeration result record (shape mirrors submit_stage6_result).
    result_record = {"schema_version": "apts-wpt-stage6-result-record-v1", "status": "VALIDATED_AND_STORED",
                     "intake_id": enum_intake["intake_id"], "mission_id": MISSION, "task_id": TASK,
                     "target": deepcopy(TARGET), "profile_id": "wpt.bounded-enumeration.v1",
                     "action": deepcopy(_ENUM_ACTION), "execution_id": "exec-enum-1",
                     "attempt_id": "xattempt-enum-1",
                     "evidence": {"evidence_id": "evid-enum-1", "manifest_sha256": "e" * 64,
                                  "capture_status": "SEALED"},
                     "result": {"status": "SUCCEEDED", "reason_codes": [],
                                "observation": _enum_observation(), "result_sha256": "a" * 64}}
    repo.append_result(_seal_result(result_record))
    return enum_intake


def test_discovery_intakes_reserve_bounded_budget_and_replay_is_idempotent(tmp_path, monkeypatch):
    db = tmp_path / "wpt-disc.db"
    monkeypatch.setenv("APTS_WPT_INTAKE_DB", str(db))
    repo = WPTIntakeRepository(db)
    enum_intake = _seed_parent(repo, budget=12)
    disc1 = build_discovery_round1_intake(enum_intake, repo.get_result(enum_intake["intake_id"])["record"])

    class Authority:
        def __init__(self):
            self.calls = 0

        def resolve(self, normalized):
            self.calls += 1
            from adapters.surface_discovery_engine import plan_discovery_requests
            reserved = len(plan_discovery_requests(normalized["target"]["target_value"],
                           normalized["discovery_round"], normalized["discovery_context"],
                           normalized.get("discovery_round1_result")))
            return {"mission_id": MISSION, "task_id": TASK, "pentest_task_id": "pt",
                    "pentest_id": "p", "target": deepcopy(normalized["target"]),
                    "profile_id": "wpt.bounded-surface-discovery.v1",
                    "action": {"action_class": "TARGET_RECON", "capability_id": "web_surface_discovery",
                               "technique": "BOUNDED_WEB_SURFACE_DISCOVERY"},
                    "limits": {"max_requests": min(reserved, 8)},
                    "mission_network_request_budget": 12,
                    "task_lifecycle_state": "RUNNING", "orchestration_status": "ACTIVE",
                    "execution_status": "EXECUTABLE"}

    authority = Authority()
    service = WPTIntakeService(repo, authority, token="t" * 40)
    first = service.submit(deepcopy(disc1))
    assert first["created"] is True
    # Round-1 plan = 3 well-known + 1 SPA baseline + 2 scripts = 6 requests reserved.
    assert first["record"]["authority_snapshot"]["limits"]["max_requests"] == 6
    replay = service.submit(deepcopy(disc1))
    assert replay["created"] is False and authority.calls == 1  # no second reservation


def test_resolve_re_derives_from_sealed_parent_and_fails_closed(tmp_path, monkeypatch):
    from execution_subsystem.wpt_intake_source import WPTIntakeAuthoritySource
    db = tmp_path / "wpt-disc.db"
    monkeypatch.setenv("APTS_WPT_INTAKE_DB", str(db))
    repo = WPTIntakeRepository(db)
    enum_intake = _seed_parent(repo)
    disc1 = normalize_wpt_intake(
        build_discovery_round1_intake(enum_intake, repo.get_result(enum_intake["intake_id"])["record"]))

    class _Mission:
        def current_context(self, mission_id):
            raise RuntimeError("REACHED_MISSION_RESOLUTION")

    class _Pentest:
        sqlite_path = ":memory:"

    source = WPTIntakeAuthoritySource(pentest_source=_Pentest(), mission_source=_Mission())

    # Authoritative follow-up passes the discovery guard and reaches mission resolution.
    with pytest.raises(RuntimeError, match="REACHED_MISSION_RESOLUTION"):
        source.resolve(disc1)

    # A tampered follow-up (same identity, different context) fails closed before mission.
    tampered = deepcopy(disc1)
    tampered["discovery_context"] = build_discovery_round1_intake(
        enum_intake, _enum_result_record(
            observation={**_enum_observation(),
                         "observations": [{"url": "http://127.0.0.1:3000/", "status_code": 200,
                                           "script_sources": ["/other.js"]}]}))["discovery_context"]
    with pytest.raises(ExecutionRequestIntegrityError):
        source.resolve(tampered)

    # A follow-up whose parent result is absent fails closed.
    orphan = deepcopy(disc1)
    orphan["discovery_source_intake_id"] = "wptreq-enum-missing"
    with pytest.raises(ExecutionRequestIntegrityError):
        source.resolve(orphan)


def test_auto_chaining_defaults_to_lab_only_with_env_override(monkeypatch):
    from mission_orchestrator.mission_surface_discovery_wpt_delivery import enabled
    monkeypatch.delenv("APTS_WPT_SURFACE_DISCOVERY", raising=False)
    assert enabled("LAB") is True
    assert enabled("PROD") is False
    assert enabled(None) is False
    monkeypatch.setenv("APTS_WPT_SURFACE_DISCOVERY", "1")
    assert enabled("PROD") is True
    monkeypatch.setenv("APTS_WPT_SURFACE_DISCOVERY", "0")
    assert enabled("LAB") is False


STAGE_6_WPT_DISCOVERY_CHAINING_ACCEPTANCE = True
