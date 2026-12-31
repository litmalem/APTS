"""S4 — autonomous worker + operator UI wired to the sealed surface supplement
(docs/RANCANGAN_CELAH_PERMUKAAN_SEED_CWE.md).

Acceptance gate: STAGE_5_4_SURFACE_SUPPLEMENT_WIRING_ACCEPTANCE
  * worker and UI build weakness items with the verified supplement and send request v2
    + ``surface_supplement`` ONLY when an emitted endpoint relies on it; the real Stage-5.4
    server verifies it and records OPEN/UNVALIDATED candidate hypotheses
    (dimension ``surface_endpoint``) — end to end against a real repository;
  * no supplement -> unchanged behaviour (v1 / NO_APPLICABLE_KNOWLEDGE);
  * endpoints satisfiable by the run's own surface -> no reference (request stays v1);
  * supplement build failure is non-fatal (fail-open to previous behaviour).
"""
from __future__ import annotations

import pytest

from pentest_subsystem import surface_supplement_contract as sc
from pentest_subsystem import surface_supplement_service as ss
from pentest_subsystem.knowledge_packs.generic_weakness_catalog import CANDIDATE_SOURCE_REF_PREFIX
from pentest_subsystem.surface_supplement_repository import repository_for
from pentest_subsystem.vulnerability_hypothesis import (
    SURFACE_SUPPLEMENT_MATCH_DIMENSION,
    VULNERABILITY_HYPOTHESIS_RUN_REQUEST_SCHEMA_VERSION,
    VULNERABILITY_HYPOTHESIS_RUN_REQUEST_SCHEMA_VERSION_V2,
    verify_vulnerability_hypothesis_output,
)
from tests.test_stage5_4_vulnerability_hypothesis_agent import _start_repo

STAGE_5_4_SURFACE_SUPPLEMENT_WIRING_ACCEPTANCE = "STAGE_5_4_SURFACE_SUPPLEMENT_WIRING_ACCEPTANCE"

ENDPOINTS = [
    {"path": "/rest/basket/:param", "methods": ["GET"], "parameters": ["param"],
     "object_reference_candidate": False, "verification": "UNVERIFIED_PARAMETERIZED"},
    {"path": "/rest/basket/:param/checkout", "methods": ["POST"], "parameters": ["param"],
     "object_reference_candidate": False, "verification": "UNVERIFIED_PARAMETERIZED"},
]


class _Pentest:
    """Thin adapter: worker/UI service surface over a real Stage-5.4 repository."""

    def __init__(self, repo, orch, enum):
        self.repository, self.orch, self.enum = repo, orch, enum
        self.payloads = []

    def list_enumeration_runs(self, **kw):
        return [{"run_status": "COMPLETED", "enumeration_run_id": self.enum["enumeration_run_id"],
                 "orchestration_id": self.orch["orchestration_id"]}]

    def get_enumeration_run(self, eid):
        return self.repository.get_enumeration_run(eid)

    def get_orchestration_vulnerability_hypothesis_run(self, oid):
        return self.repository.get_orchestration_vulnerability_hypothesis_run(oid)

    def run_vulnerability_hypothesis(self, oid, payload):
        self.payloads.append(payload)
        run, created = self.repository.run_vulnerability_hypothesis(oid, payload)
        return {"status": "completed" if created else "replayed", "created": created, "run": run}


class _Mission:
    def get_mission_state(self, mid):
        return {"mission_state": {"state": "RUNNING"}}


def _supplement(task, orch, enum, endpoints=ENDPOINTS):
    return sc.build_supplement(
        mission_id=task["mission_id"], orchestration_id=orch["orchestration_id"],
        enumeration_run_id=enum["enumeration_run_id"], enumeration_request_sha256=enum["request_sha256"],
        output_sha256=enum["output"]["integrity"]["canonical_sha256"], enumeration_result_sha256="6" * 64,
        target="lab-a.internal",
        sources=[{"intake_id": "wptreq-disc1-s4", "round": 1, "record_sha256": "3" * 64,
                  "discovery_context_sha256": "5" * 64}],
        elements=sc.normalize_server_endpoints(endpoints))


@pytest.fixture
def env(tmp_path, monkeypatch):
    from mission_orchestrator import mission_cti_hypothesis_correlation as corr
    from pentest_subsystem import cti_hypothesis_adapter as cti
    repo, boundary, task, orch, recon, enum, *_ = _start_repo(tmp_path)
    p = _Pentest(repo, orch, enum)
    monkeypatch.setattr(cti, "build_knowledge_items", lambda run: [])
    monkeypatch.setattr(cti, "_attach_attack_chain", lambda result, **kw: result)
    monkeypatch.delenv("APTS_CTI_HYPOTHESIS_CORRELATION_MODE", raising=False)
    return corr, p, task, orch, enum, monkeypatch


def _use_supplement(monkeypatch, p, record):
    """Persist the record (as ensure_for_run would) and make the builder return it."""
    def fake_ensure(pentest, run, **kw):
        repository_for(pentest).save(record)
        return record
    monkeypatch.setattr(ss, "ensure_for_run", fake_ensure)


def _deliver(corr, p):
    return corr.deliver(_Mission(), p.orch["mission_id"] if "mission_id" in p.orch else "m", pentest=p,
                        discovery_readiness=lambda s, m: "READY", enrich=lambda run: run)


def _assert_candidate_run(p, sup, run):
    (payload,) = p.payloads
    assert payload["schema_version"] == VULNERABILITY_HYPOTHESIS_RUN_REQUEST_SCHEMA_VERSION_V2
    assert payload["surface_supplement"] == {"supplement_id": sup["supplement_id"],
                                             "canonical_sha256": sup["integrity"]["canonical_sha256"]}
    out = run["output"]
    assert verify_vulnerability_hypothesis_output(out)
    hyps = out["vulnerability_hypotheses"]
    assert hyps, "verified supplement must anchor candidate hypotheses"
    for h in hyps:
        assert h["status"] == "OPEN" and h["validation_status"] == "UNVALIDATED"
        assert h["knowledge"]["source"]["source_ref"].startswith(CANDIDATE_SOURCE_REF_PREFIX)
        assert SURFACE_SUPPLEMENT_MATCH_DIMENSION in h["correlation"]["matched_dimensions"]
        assert h["correlation"]["surface_supplement"]["supplement_id"] == sup["supplement_id"]
        assert h["confidence"]["knowledge"] == 0.3


def test_worker_end_to_end_with_supplement(env):
    corr, p, task, orch, enum, mp = env
    sup = _supplement(task, orch, enum)
    _use_supplement(mp, p, sup)
    out = _deliver(corr, p)
    assert out[0]["status"] == "completed" and out[0]["surface_supplement_id"] == sup["supplement_id"]
    assert out[0]["authorization_minted"] is False and out[0]["target_actuation"] is False
    _assert_candidate_run(p, sup, p.repository.get_orchestration_vulnerability_hypothesis_run(orch["orchestration_id"]))
    assert _deliver(corr, p)[0]["status"] == "replayed"  # idempotent per orchestration


def test_worker_without_supplement_is_unchanged(env):
    corr, p, task, orch, enum, mp = env
    mp.setattr(ss, "ensure_for_run", lambda pentest, run, **kw: None)
    out = _deliver(corr, p)
    assert out[0]["status"] == "no_knowledge" and p.payloads == []


def test_worker_supplement_failure_is_non_fatal(env):
    corr, p, task, orch, enum, mp = env
    mp.setattr(ss, "ensure_for_run", lambda pentest, run, **kw: (_ for _ in ()).throw(RuntimeError("boom")))
    assert _deliver(corr, p)[0]["status"] == "no_knowledge"


def test_ui_end_to_end_with_supplement(env):
    corr, p, task, orch, enum, mp = env
    from pentest_subsystem import web_ui
    import pentest_subsystem.wpt_profile_source as wps
    mp.setattr(wps, "enrich_run_with_sealed_profiles", lambda run: run)
    sup = _supplement(task, orch, enum)
    _use_supplement(mp, p, sup)
    code, body = web_ui.analyze_vulnerability_hypothesis_from_ui(
        p, {"orchestration_id": orch["orchestration_id"], "enumeration_run_id": enum["enumeration_run_id"]})
    assert code == 201 and body["created"] is True and body["hypothesis_count"] > 0
    assert body["target_io_performed"] is False
    _assert_candidate_run(p, sup, p.repository.get_orchestration_vulnerability_hypothesis_run(orch["orchestration_id"]))


def test_ref_only_when_supplement_is_needed(env):
    corr, p, task, orch, enum, mp = env
    sup = _supplement(task, orch, enum)
    run = p.get_enumeration_run(enum["enumeration_run_id"])
    own = [{"match": {"endpoints": ["/status"]}}]          # stored Stage-5.3 endpoint
    needs = [{"match": {"endpoints": ["/rest/basket/:param"]}}]
    assert ss.supplement_ref_if_used(run, own, sup) is None
    assert ss.supplement_ref_if_used(run, needs, None) is None
    assert ss.supplement_ref_if_used(run, needs, sup)["supplement_id"] == sup["supplement_id"]
    assert ss.supplement_ref_if_used(run, [{"match": {"technologies": ["x"]}}], sup) is None


def test_cve_only_payload_stays_v1(env):
    corr, p, task, orch, enum, mp = env
    from pentest_subsystem import cti_hypothesis_adapter as cti
    from tests.test_stage5_4_vulnerability_hypothesis_agent import knowledge_item
    mp.setattr(cti, "build_knowledge_items", lambda run: [knowledge_item("s4cve")])
    mp.setattr(ss, "ensure_for_run", lambda pentest, run, **kw: None)
    _deliver(corr, p)
    (payload,) = p.payloads
    assert payload["schema_version"] == VULNERABILITY_HYPOTHESIS_RUN_REQUEST_SCHEMA_VERSION
    assert "surface_supplement" not in payload
