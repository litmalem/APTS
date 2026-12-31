"""Stage 5.4 — autonomous correlation worker also projects CWE weakness seeds.

Acceptance gate: STAGE_5_4_AUTO_WEAKNESS_SEED_ACCEPTANCE
  * the autonomous worker (mission_cti_hypothesis_correlation.deliver) uses the same
    weakness-seed source as the operator UI path (knowledge_packs.weakness_seeds +
    cti_hypothesis_adapter.build_weakness_knowledge_items);
  * a CVE-less run exposing a matching surface (e.g. POST form without anti-CSRF
    token) now runs a hypothesis instead of sealing NO_APPLICABLE_KNOWLEDGE;
  * CVE-only payloads stay byte-identical (no weakness metadata keys added);
  * a run with neither CVE nor matching surface still seals NO_APPLICABLE_KNOWLEDGE;
  * weakness items never duplicate a knowledge_id already present.
"""
from __future__ import annotations

import copy

import pytest

STAGE_5_4_AUTO_WEAKNESS_SEED_ACCEPTANCE = "STAGE_5_4_AUTO_WEAKNESS_SEED_ACCEPTANCE"
OID, EID, MID = "paorch-weak", "enumrun-weak", "mission-gmo-weak"
SHA = "f" * 64


def _run(with_form):
    out = {
        "integrity": {"canonical_sha256": SHA},
        "enumerated_assets": [{"technologies": [{"technology": "OWASP Juice Shop"}], "versions": []}],
        "forms": [],
    }
    if with_form:
        out["forms"] = [{"endpoint": "/profile", "method": "POST",
                         "state_changing": True, "anti_csrf_token": False}]
    return {"enumeration_run_id": EID, "output": out,
            "request": {"boundary": {"b": 1}},
            "evidence_bundle": {"integrity": {"canonical_sha256": "a" * 64}}}


class _Repo:
    def __init__(self, path):
        self.sqlite_path = str(path)


class _Pentest:
    def __init__(self, path, run):
        self.repository = _Repo(path)
        self.run = run
        self.payloads = []

    def list_enumeration_runs(self, **kw):
        return [{"run_status": "COMPLETED", "enumeration_run_id": EID, "orchestration_id": OID}]

    def get_orchestration_vulnerability_hypothesis_run(self, oid):
        return None

    def get_enumeration_run(self, eid):
        return copy.deepcopy(self.run)

    def run_vulnerability_hypothesis(self, oid, payload):
        self.payloads.append(payload)
        return {"status": "COMPLETED", "created": True,
                "run": {"vulnerability_hypothesis_run_id": "vhrun-1",
                        "output": {"vulnerability_hypotheses": [{}] * len(payload["knowledge_items"])}}}


class _Mission:
    def get_mission_state(self, mid):
        return {"mission_state": {"state": "RUNNING"}}


CVE_ITEM = {"knowledge_id": "CVE-2099-0001", "knowledge_type": "CVE"}


@pytest.fixture
def corr(monkeypatch):
    from mission_orchestrator import mission_cti_hypothesis_correlation as corr
    from pentest_subsystem import cti_hypothesis_adapter as cti
    # Attack-chain enrichment is a fail-open VulnDesk read; keep the test offline.
    monkeypatch.setattr(cti, "_attach_attack_chain", lambda result, **kw: result)
    monkeypatch.delenv("APTS_CTI_HYPOTHESIS_CORRELATION_MODE", raising=False)
    return corr, cti


def _deliver(corr, pentest):
    return corr.deliver(_Mission(), MID, pentest=pentest,
                        discovery_readiness=lambda s, m: "READY", enrich=lambda run: run)


def test_cve_less_surface_runs_hypothesis_with_weakness_seed(tmp_path, corr, monkeypatch):
    corr_mod, cti = corr
    monkeypatch.setattr(cti, "build_knowledge_items", lambda run: [])
    p = _Pentest(tmp_path / "pentest.db", _run(with_form=True))
    out = _deliver(corr_mod, p)
    assert out[0]["status"] == "COMPLETED" and out[0]["authorization_minted"] is False
    (payload,) = p.payloads
    ids = [it["knowledge_id"] for it in payload["knowledge_items"]]
    # registry v3: the POST form is also a state-changing CWE-862 surface candidate.
    assert ids == ["weakness-generic-csrf", "weakness-candidate-state-change-authz"]
    from pentest_subsystem.knowledge_packs import WEAKNESS_SEED_REGISTRY_VERSION, weakness_seeds
    assert payload["metadata"]["weakness_seed_registry"] == WEAKNESS_SEED_REGISTRY_VERSION
    assert payload["metadata"]["weakness_item_count"] == 2
    # Same projection as the operator UI path (shared adapter + seed registry).
    assert payload["knowledge_items"] == cti.build_weakness_knowledge_items(_run(True), weakness_seeds())


def test_cve_only_payload_is_byte_identical(tmp_path, corr, monkeypatch):
    corr_mod, cti = corr
    monkeypatch.setattr(cti, "build_knowledge_items", lambda run: [dict(CVE_ITEM)])
    p = _Pentest(tmp_path / "pentest.db", _run(with_form=False))
    _deliver(corr_mod, p)
    (payload,) = p.payloads
    assert payload["knowledge_items"] == [CVE_ITEM]
    assert payload["metadata"] == {"source": "mission_auto_cti_hypothesis", "bridge": "vulndesk_resolve_cpe"}


def test_no_cve_no_surface_still_seals_absence(tmp_path, corr, monkeypatch):
    corr_mod, cti = corr
    monkeypatch.setattr(cti, "build_knowledge_items", lambda run: [])
    p = _Pentest(tmp_path / "pentest.db", _run(with_form=False))
    out = _deliver(corr_mod, p)
    assert out[0]["status"] == "no_knowledge" and p.payloads == []


def test_weakness_items_do_not_duplicate_ids(tmp_path, corr, monkeypatch):
    corr_mod, cti = corr
    dup = {"knowledge_id": "weakness-generic-csrf", "knowledge_type": "PRESET"}
    monkeypatch.setattr(cti, "build_knowledge_items", lambda run: [dict(dup)])
    p = _Pentest(tmp_path / "pentest.db", _run(with_form=True))
    _deliver(corr_mod, p)
    (payload,) = p.payloads
    ids = [it["knowledge_id"] for it in payload["knowledge_items"]]
    assert ids == ["weakness-generic-csrf", "weakness-candidate-state-change-authz"]
    assert payload["knowledge_items"][0] == dup  # existing id kept, seed duplicate dropped
    assert payload["metadata"]["weakness_item_count"] == 1
