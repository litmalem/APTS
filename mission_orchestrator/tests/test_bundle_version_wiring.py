"""AV-W — wiring the governed surface-discovery driver into the autonomous pipeline
(docs/RANCANGAN_VERSI_ANGULAR_DARI_BUNDLE_JS.md §11).

Acceptance gate: STAGE_5_4_DISCOVERY_WIRING_ACCEPTANCE
  * automatic_pip runs the discovery sweep after WPT enumeration delivery and
    BEFORE Stage-5.4 correlation;
  * Stage-5.4 waits (bounded, fail-open) while round 1 is pending, then correlates;
  * the autonomous worker uses the same EPHEMERAL AEP seam as the UI path while the
    request still binds the authoritative stored enumeration run;
  * a version known only from the AEP selects on the technology dimension, so the
    server-side Stage-5.4 match against the stored (version-less) asset succeeds.

Hermetic: fakes only, no network, no target I/O.
"""
from __future__ import annotations

import re
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from execution_subsystem.discovery_followup_contract import build_discovery_round1_intake
from mission_orchestrator import mission_cti_hypothesis_correlation as corr
from mission_orchestrator import mission_surface_discovery_wpt_delivery as disc
from pentest_subsystem import cti_hypothesis_adapter as cti
from pentest_subsystem.asset_evidence_package import enrich_enumeration_run
from pentest_subsystem.vulnerability_hypothesis import _match_asset, _normalize_match

STAGE_5_4_DISCOVERY_WIRING_ACCEPTANCE = "STAGE_5_4_DISCOVERY_WIRING_ACCEPTANCE"
ROOT = Path(__file__).resolve().parents[1]
TARGET = {"target_type": "URL", "target_value": "http://127.0.0.1:3000/"}
MISSION, TASK = "mission-av-wire", "ptask-av-wire"
NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)


# --------------------------------------------------------------------------- fakes
def _enum_intake():
    return {"schema_version": "apts-wpt-governed-intake-v4", "intake_id": "wptreq-enum-av",
            "idempotency_key": "idem-wpt-enum-av", "mission_id": MISSION, "task_id": TASK,
            "target": deepcopy(TARGET), "profile": "enumeration"}


def _enum_result_record():
    obs = {"schema_version": "web-technology-observation-v5", "mode": "enumeration",
           "target": TARGET["target_value"],
           "observations": [{"url": "http://127.0.0.1:3000/", "status_code": 200,
                             "script_sources": ["/main.js"]}]}
    return {"result": {"observation": obs, "result_sha256": "a" * 64},
            "profile_id": "wpt.bounded-enumeration.v1", "intake_id": "wptreq-enum-av",
            "mission_id": MISSION, "task_id": TASK, "target": deepcopy(TARGET)}


class _Repo:
    def __init__(self, enum_age_s=60, disc1_sealed=False):
        self.enum_stored = (NOW - timedelta(seconds=enum_age_s)).isoformat()
        self.disc1_id = build_discovery_round1_intake(_enum_intake(), _enum_result_record())["intake_id"]
        self.disc1_sealed = disc1_sealed

    def list_for_mission(self, mission_id, limit=500):
        return [{"stored_at": self.enum_stored, "record": {"intake": _enum_intake()}}]

    def get_result(self, intake_id):
        if intake_id == "wptreq-enum-av":
            return {"stored_at": self.enum_stored, "record": _enum_result_record()}
        if intake_id == self.disc1_id and self.disc1_sealed:
            return {"stored_at": NOW.isoformat(), "record": {}}
        return None


class _Wpt:
    def __init__(self, repo):
        self.repository = repo


class _Service:
    def __init__(self, env="LAB", state="RUNNING"):
        self.env, self.state = env, state

    def get_mission_state(self, mission_id):
        return {"mission_state": {"state": self.state}}

    def get_mission_scope_contract(self, mission_id):
        return {"contract": {"scope": {"targets": [{"target_value": TARGET["target_value"],
                                                    "environment": self.env}]}}}


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in ("APTS_WPT_SURFACE_DISCOVERY", "APTS_VH_DISCOVERY_WAIT_SECONDS"):
        monkeypatch.delenv(k, raising=False)


# --------------------------------------------------------------------------- readiness
class TestRound1Readiness:
    def test_pending_while_round1_unsealed_within_window(self):
        assert disc.round1_readiness(_Service(), MISSION, wpt=_Wpt(_Repo(60)), now=NOW) == "PENDING"

    def test_ready_once_round1_sealed(self):
        assert disc.round1_readiness(_Service(), MISSION, wpt=_Wpt(_Repo(60, True)), now=NOW) == "READY"

    def test_window_elapsed_is_not_applicable(self, monkeypatch):
        assert disc.round1_readiness(_Service(), MISSION, wpt=_Wpt(_Repo(901)), now=NOW) == "NOT_APPLICABLE"
        monkeypatch.setenv("APTS_VH_DISCOVERY_WAIT_SECONDS", "0")
        assert disc.round1_readiness(_Service(), MISSION, wpt=_Wpt(_Repo(1)), now=NOW) == "NOT_APPLICABLE"

    def test_non_lab_mission_is_not_applicable_unless_env_enables(self, monkeypatch):
        assert disc.round1_readiness(_Service("PROD"), MISSION, wpt=_Wpt(_Repo(60)), now=NOW) == "NOT_APPLICABLE"
        monkeypatch.setenv("APTS_WPT_SURFACE_DISCOVERY", "1")
        assert disc.round1_readiness(_Service("PROD"), MISSION, wpt=_Wpt(_Repo(60)), now=NOW) == "PENDING"

    # Race close (live 2026-12-30): Stage-5.4 ran while the follow-up enumeration
    # intake was still in flight, so round 1 was not derivable and it never waited.
    def test_pending_while_enumeration_intake_has_no_result_yet(self):
        class InFlight(_Repo):
            def get_result(self, intake_id):
                return None
        assert disc.round1_readiness(_Service(), MISSION, wpt=_Wpt(InFlight(60)), now=NOW) == "PENDING"
        assert disc.round1_readiness(_Service(), MISSION, wpt=_Wpt(InFlight(901)), now=NOW) == "NOT_APPLICABLE"

    def test_binding_without_discovery_capability_does_not_wait(self):
        class Bound(_Service):
            def __init__(self, caps):
                super().__init__()
                class R:
                    def get_current_governance_binding(self, mission_id):
                        return {"binding": {"capabilities": [{"capability_id": c} for c in caps]}}
                self.repository = R()
        old = Bound(["pentest.recon", "web_technology_fingerprinting", "web_surface_enumeration"])
        new = Bound(["pentest.recon", "web_surface_enumeration", "web_surface_discovery"])
        assert disc.round1_readiness(old, MISSION, wpt=_Wpt(_Repo(60)), now=NOW) == "NOT_APPLICABLE"
        assert disc.round1_readiness(new, MISSION, wpt=_Wpt(_Repo(60)), now=NOW) == "PENDING"

    def test_fails_open(self):
        class Broken(_Service):
            def get_mission_scope_contract(self, mission_id):
                raise RuntimeError("boom")
        assert disc.round1_readiness(Broken(), MISSION, wpt=_Wpt(_Repo(60)), now=NOW) == "NOT_APPLICABLE"


# --------------------------------------------------------------------------- automatic_pip ordering
def test_sweep_order_enumeration_then_discovery_then_correlation():
    src = (ROOT / "mission_orchestrator" / "automatic_pip.py").read_text(encoding="utf-8")
    order = [src.index(n) for n in ("enumeration_wpt_delivery_sweep(service)",
                                    "surface_discovery_wpt_delivery_sweep(service)",
                                    "cti_hypothesis_correlation_sweep(service)")]
    assert order == sorted(order)


# --------------------------------------------------------------------------- correlation worker
def _stored_run():
    return {"enumeration_run_id": "enumrun-av", "orchestration_id": "paorch-av", "run_status": "COMPLETED",
            "request": {"boundary": {"scope": {"targets": [TARGET]}}},
            "evidence_bundle": {"integrity": {"canonical_sha256": "e" * 64}},
            "output": {"integrity": {"canonical_sha256": "d" * 64},
                       "enumerated_assets": [{"technologies": [{"technology": "Angular"}],
                                              "versions": [], "cpe_candidates": []}]}}


class _Pentest:
    def __init__(self):
        self.payloads = []

    def list_enumeration_runs(self, mission_id, limit):
        return [{"run_status": "COMPLETED", "enumeration_run_id": "enumrun-av", "orchestration_id": "paorch-av"}]

    def get_orchestration_vulnerability_hypothesis_run(self, oid):
        return None

    def get_enumeration_run(self, rid):
        return _stored_run()

    def run_vulnerability_hypothesis(self, oid, payload):
        self.payloads.append(payload)
        return {"status": "COMPLETED", "created": True, "run": {"output": {"vulnerability_hypotheses": []}}}


class TestCorrelationWorker:
    def test_waits_while_round1_pending(self, monkeypatch):
        called = []
        monkeypatch.setattr(cti, "build_knowledge_items", lambda run: called.append(run) or [])
        out = corr.deliver(_Service(), MISSION, pentest=_Pentest(), discovery_readiness=lambda s, m: "PENDING")
        assert out == [{"status": "waiting", "reason": "SURFACE_DISCOVERY_ROUND1_PENDING"}] and called == []

    @pytest.mark.parametrize("state", ["READY", "NOT_APPLICABLE"])
    def test_uses_ephemeral_aep_run_but_binds_stored_run(self, monkeypatch, state):
        seen = []

        def fake_build(run):
            seen.append(run)
            return [{"knowledge_id": "knowledge-CVE-2026-0001"}]

        monkeypatch.setattr(cti, "build_knowledge_items", fake_build)
        enriched_marker = {}

        def enrich(run):
            out = deepcopy(run)
            out["output"]["asset_evidence_binding"] = {"aep_only_versions": [
                {"product": "Angular", "version": "17.3.12"}]}
            enriched_marker["id"] = id(out)
            return out

        pentest = _Pentest()
        out = corr.deliver(_Service(), MISSION, pentest=pentest,
                           discovery_readiness=lambda s, m: state, enrich=enrich)
        assert id(seen[0]) == enriched_marker["id"]
        ctx = pentest.payloads[0]["enumeration_context"]
        assert ctx == {"enumeration_run_id": "enumrun-av", "output_sha256": "d" * 64,
                       "evidence_bundle_sha256": "e" * 64}
        assert out[0]["authorization_minted"] is False and out[0]["target_actuation"] is False


# --------------------------------------------------------------------------- AEP-only knowledge vs stored asset
def _aep(version="17.3.12"):
    return {"technologies": [{"technology": "Angular"}],
            "versions": [{"product": "Angular", "version": version}],
            "cpe_candidates": [{"cpe23_uri": f"cpe:2.3:a:angular:angular:{version}:*:*:*:*:*:*:*"}],
            "integrity": {"canonical_sha256": "f" * 64}}


def _opener():
    import io
    import json

    class R(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def opener(request, timeout=None):
        c = json.loads(request.data.decode("utf-8"))["cpe_candidates"][0]
        uri = c.get("cpe23_uri", "")
        rows = ([{"cve_id": "CVE-2026-0001", "cpe23_uri": uri, "official_cpe23_uri": uri}]
                if uri.startswith("cpe:2.3:a:angular:angular:17.3.12") else [])
        return R(json.dumps({"results": rows}).encode("utf-8"))
    return opener


def _authoritative_asset():
    return {"asset_id": "asset-1", "target": TARGET, "evidence_refs": ["evidence-1"],
            "confidence": {"overall": 0.8},
            "technologies": [{"technology": "Angular", "evidence_ref": "evidence-1", "confidence": 0.8}],
            "versions": [], "services": [], "endpoints": [], "configuration_observations": []}


class TestAepOnlyKnowledge:
    gate = STAGE_5_4_DISCOVERY_WIRING_ACCEPTANCE

    def test_aep_only_version_selects_on_technology_and_matches_stored_asset(self):
        stored = _stored_run()
        enriched = enrich_enumeration_run(stored, _aep())
        assert enriched["output"]["asset_evidence_binding"]["aep_only_versions"] == [
            {"product": "Angular", "version": "17.3.12"}]
        assert "asset_evidence_binding" not in stored["output"]  # stored run untouched
        items = cti.build_knowledge_items(enriched, opener=_opener(), with_attack_chain=False)
        assert len(items) == 1
        item = items[0]
        assert item["match"] == {"technologies": ["Angular"]}
        assert item["title"].endswith("Angular 17.3.12")
        # Server-side Stage-5.4 match against the STORED (version-less) asset succeeds.
        knowledge = dict(item, match=_normalize_match(item["match"], "match"))
        assert _match_asset(_authoritative_asset(), knowledge) is not None

    def test_version_already_in_stored_run_keeps_version_selector(self):
        stored = _stored_run()
        stored["output"]["enumerated_assets"][0]["versions"] = [{"product": "Angular", "version": "17.3.12"}]
        stored["output"]["enumerated_assets"][0]["cpe_candidates"] = _aep()["cpe_candidates"]
        items = cti.build_knowledge_items(stored, opener=_opener(), with_attack_chain=False)
        assert items[0]["match"] == {"products": ["Angular"], "versions": ["17.3.*"]}

    def test_ui_path_uses_shared_seam(self):
        src = (ROOT / "pentest_subsystem" / "web_ui.py").read_text(encoding="utf-8")
        assert "enrich_run_with_sealed_profiles(run)" in src
        assert not re.search(r"build_asset_evidence_package\(_aep_sources\)", src)


# --------------------------------------------------------------------------- Stage 6.1 WPT request builder
def test_stage6_request_builder_accepts_discovery_without_changing_existing_identities():
    from execution_subsystem import proposal_source as ps
    assert ps._WPT_PROPOSING_AGENT == {
        "fingerprinting": ("PENTEST_WPT_FINGERPRINTING_AGENT", "RECONNAISSANCE"),
        "enumeration": ("PENTEST_WPT_ENUMERATION_AGENT", "ENUMERATION"),
        "discovery": ("PENTEST_WPT_DISCOVERY_AGENT", "ENUMERATION"),
    }
    src = (ROOT / "execution_subsystem" / "proposal_source.py").read_text(encoding="utf-8")
    assert '{"fingerprinting", "enumeration", "discovery"}' in src


# --------------------------------------------------------------------------- AV-C readiness
class TestRound2Readiness:
    """Round 1 sealed WITHOUT a version but with statically imported chunks: Stage-5.4
    waits for round 2 (which fetches them) within the same bounded window."""

    def _repo(self, disc1_age_s, disc2_sealed, with_imports=True):
        from adapters import surface_discovery_engine as eng
        enum_intake = _enum_intake()
        disc1 = build_discovery_round1_intake(enum_intake, _enum_result_record())
        ctx = disc1["discovery_context"]
        body = 'import{a}from"./chunk-core.js";' if with_imports else "var x=1;"
        resps = []
        for item in eng.plan_discovery_requests(TARGET["target_value"], 1, ctx):
            resps.append({"purpose": item["purpose"], "url": item["url"], "path": item["path"],
                          "status_code": 200, "truncated": False, "body_sha256": "c" * 64,
                          "body_bytes_observed": 10, "content_type": "text/plain",
                          "body_text": body if item["purpose"] == "script" else ""})
        r1 = eng.normalize_discovery(TARGET["target_value"], 1, ctx, resps)
        disc1_record = {"profile_id": "wpt.bounded-surface-discovery.v1", "intake_id": disc1["intake_id"],
                        "mission_id": MISSION, "task_id": TASK, "target": deepcopy(TARGET),
                        "result": {"observation": r1, "result_sha256": "d" * 64}}
        from execution_subsystem.discovery_followup_contract import build_discovery_round2_intake
        disc2_id = build_discovery_round2_intake(disc1, disc1_record)["intake_id"]
        disc1_stored = (NOW - timedelta(seconds=disc1_age_s)).isoformat()

        class R(_Repo):
            def get_result(self, intake_id):
                if intake_id == "wptreq-enum-av":
                    return {"stored_at": self.enum_stored, "record": _enum_result_record()}
                if intake_id == disc1["intake_id"]:
                    return {"stored_at": disc1_stored, "record": disc1_record}
                if intake_id == disc2_id and disc2_sealed:
                    return {"stored_at": NOW.isoformat(), "record": {}}
                return None
        return R(60)

    def test_waits_for_round2_when_round1_recorded_imports(self):
        assert disc.round1_readiness(_Service(), MISSION, wpt=_Wpt(self._repo(30, False)), now=NOW) == "PENDING"

    def test_ready_once_round2_sealed_or_window_elapsed(self):
        assert disc.round1_readiness(_Service(), MISSION, wpt=_Wpt(self._repo(30, True)), now=NOW) == "READY"
        assert disc.round1_readiness(_Service(), MISSION, wpt=_Wpt(self._repo(901, False)), now=NOW) == "READY"

    def test_no_imports_does_not_wait_for_round2(self):
        repo = self._repo(30, False, with_imports=False)
        assert disc.round1_readiness(_Service(), MISSION, wpt=_Wpt(repo), now=NOW) == "READY"
