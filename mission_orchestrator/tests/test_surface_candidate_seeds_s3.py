"""Stage 5.4 — SURFACE_CANDIDATE weakness seeds, registry v3 (design S3,
docs/RANCANGAN_CELAH_PERMUKAAN_SEED_CWE.md; decisions D2 all three, D3 cap 0.3, D4 ranking-only).

Acceptance gate: STAGE_5_4_SURFACE_CANDIDATE_SEED_ACCEPTANCE
  * registry v3 = evidence-tier seeds (unchanged, first) + 3 candidate seeds
    (CWE-639 object-ref, CWE-862 state-change authz, CWE-352 state-change CSRF);
  * closed interpreter: ``"UNOBSERVED"`` matches only an ABSENT feature (never absence
    -> False), ``any_of`` OR-combines feature dicts, malformed ``any_of`` never matches;
  * candidate confidence is capped at 0.3 regardless of seed value; required_validation
    states ranking-only; items pass the Stage-5.4 knowledge contract; deterministic;
  * a verified surface supplement contributes passive elements; an unverified one is
    ignored;
  * D4: an attack path built only from candidate hypotheses is RANKING_ONLY in exploit
    tool dispatch — no adapter call, no L3 card; mixed paths dispatch as before; the
    dispatch summary gains ``ranking_only`` only when > 0.
"""
from __future__ import annotations

import copy

import pytest

from pentest_subsystem import cti_hypothesis_adapter as adapter
from pentest_subsystem import exploit_tool_dispatch_contract as dc
from pentest_subsystem import exploit_tool_dispatch_service as ds
from pentest_subsystem import surface_supplement_contract as sc
from pentest_subsystem.knowledge_packs import WEAKNESS_SEED_REGISTRY_VERSION, weakness_seeds
from pentest_subsystem.knowledge_packs.generic_weakness_catalog import (
    CANDIDATE_CONFIDENCE_CAP, CANDIDATE_EVIDENCE_TIER, CANDIDATE_SOURCE_REF_PREFIX,
    GENERIC_CANDIDATE_SEEDS, GENERIC_WEAKNESS_SEEDS)
from pentest_subsystem.vulnerability_hypothesis import _normalize_knowledge_item

STAGE_5_4_SURFACE_CANDIDATE_SEED_ACCEPTANCE = "STAGE_5_4_SURFACE_CANDIDATE_SEED_ACCEPTANCE"

OBJ, SC_AUTHZ, SC_CSRF = ("weakness-candidate-object-ref-authz", "weakness-candidate-state-change-authz",
                          "weakness-candidate-state-change-csrf")

ENDPOINTS = [
    {"path": "/rest/basket/:param", "methods": ["GET"], "parameters": ["param"],
     "object_reference_candidate": False, "verification": "UNVERIFIED_PARAMETERIZED"},
    {"path": "/rest/basket/:param/checkout", "methods": ["POST"], "parameters": ["param"],
     "object_reference_candidate": False, "verification": "UNVERIFIED_PARAMETERIZED"},
    {"path": "/rest/user/login", "methods": ["POST"], "parameters": [],
     "object_reference_candidate": False, "verification": "INCONCLUSIVE"},
    {"path": "/api/Users", "methods": ["GET"], "parameters": ["id"],
     "object_reference_candidate": True, "verification": "INCONCLUSIVE"},
    {"path": "/rest/languages", "methods": ["GET"], "parameters": [],
     "object_reference_candidate": False, "verification": "INCONCLUSIVE"},
]


def _supplement(endpoints=ENDPOINTS):
    return sc.build_supplement(
        mission_id="mission-gmo-s3", orchestration_id="paorch-s3", enumeration_run_id="enumrun-s3",
        enumeration_request_sha256="1" * 64, output_sha256="2" * 64, enumeration_result_sha256="3" * 64,
        target="http://127.0.0.1:3000",
        sources=[{"intake_id": "wptreq-disc1-s3", "round": 1, "record_sha256": "4" * 64,
                  "discovery_context_sha256": "5" * 64}],
        elements=sc.normalize_server_endpoints(endpoints))


EMPTY_RUN = {"output": {"enumerated_assets": [{"technologies": [{"technology": "OWASP Juice Shop"}]}]}}


def _items(supplement=None, seeds=None, run=EMPTY_RUN):
    return adapter.build_weakness_knowledge_items(run, seeds if seeds is not None else weakness_seeds(),
                                                  with_attack_chain=False, surface_supplement=supplement)


def _by_id(items):
    return {i["knowledge_id"]: i for i in items}


# --- registry ---------------------------------------------------------------------------
def test_registry_v3_shape():
    assert WEAKNESS_SEED_REGISTRY_VERSION == "weakness-seed-registry-v3-surface-candidate"
    ids = [s["knowledge_id"] for s in weakness_seeds()]
    assert ids[:len(GENERIC_WEAKNESS_SEEDS)] == [s["knowledge_id"] for s in GENERIC_WEAKNESS_SEEDS]
    assert ids[len(GENERIC_WEAKNESS_SEEDS):] == [OBJ, SC_AUTHZ, SC_CSRF]
    cwes = {s["knowledge_id"]: s["cwe"] for s in GENERIC_CANDIDATE_SEEDS}
    assert cwes == {OBJ: "CWE-639", SC_AUTHZ: "CWE-862", SC_CSRF: "CWE-352"}
    for seed in GENERIC_CANDIDATE_SEEDS:
        assert seed["evidence_tier"] == CANDIDATE_EVIDENCE_TIER
        assert seed["confidence"] == CANDIDATE_CONFIDENCE_CAP == 0.3
        assert seed["source_ref"].startswith(CANDIDATE_SOURCE_REF_PREFIX)
        assert seed["technology"] == ""  # target-agnostic, never technology-gated
    for seed in GENERIC_WEAKNESS_SEEDS:  # evidence tier untouched
        assert "evidence_tier" not in seed and seed["confidence"] == 0.5


# --- supplement-driven candidates ------------------------------------------------------
def test_verified_supplement_anchors_expected_candidates():
    items = _by_id(_items(_supplement()))
    assert set(items) == {OBJ, SC_AUTHZ, SC_CSRF}  # no evidence-tier seed fires on passive data
    assert items[OBJ]["match"] == {"endpoints": ["/api/Users", "/rest/basket/:param", "/rest/basket/:param/checkout"]}
    assert items[SC_AUTHZ]["match"] == {"endpoints": ["/rest/basket/:param/checkout", "/rest/user/login"]}
    assert items[SC_CSRF]["match"] == {"endpoints": ["/rest/basket/:param/checkout", "/rest/user/login"]}
    for item in items.values():
        assert item["confidence"] == 0.3 and item["knowledge_type"] == "WEAKNESS_PATTERN"
        assert "ranking-only" in item["required_validation"]["summary"]
        assert item["source"]["source_ref"].startswith(CANDIDATE_SOURCE_REF_PREFIX)
        assert _normalize_knowledge_item(item, 0)["knowledge_sha256"]
    assert _items(_supplement()) == _items(_supplement())  # deterministic


def test_unverified_supplement_is_ignored():
    forged = copy.deepcopy(_supplement())
    forged["elements"][0]["state_changing"] = True
    assert _items(forged) == []
    assert _items(None) == []


def test_confidence_cap_applies_even_if_seed_says_higher():
    seeds = [dict(s, confidence=0.95) for s in GENERIC_CANDIDATE_SEEDS]
    assert {i["confidence"] for i in _items(_supplement(), seeds=seeds)} == {0.3}


# --- closed interpreter ------------------------------------------------------------------
def _run_with(**attrs):
    return {"output": {"endpoint_discoveries": [{"attributes": dict(endpoint="/transfer", **attrs)}]}}


@pytest.mark.parametrize("attrs,fires", [
    ({"method": "POST"}, True),                             # token not observed -> UNOBSERVED holds
    ({"method": "POST", "anti_csrf_token": True}, False),   # observed present
    ({"method": "POST", "anti_csrf_token": False}, False),  # observed absent: evidence tier, not candidate
    ({"method": "GET"}, False),                             # not state-changing
])
def test_unobserved_tri_state(attrs, fires):
    ids = {i["knowledge_id"] for i in _items(run=_run_with(**attrs))}
    assert (SC_CSRF in ids) is fires


def test_any_of_and_malformed_any_of():
    path_param = {i["knowledge_id"] for i in _items(run={"output": {"endpoint_discoveries": [
        {"attributes": {"endpoint": "/orders/{id}", "method": "GET"}}]}})}
    obj_ref = {i["knowledge_id"] for i in _items(run=_run_with(method="GET", param_is_object_ref=True))}
    neither = {i["knowledge_id"] for i in _items(run=_run_with(method="GET"))}
    assert OBJ in path_param and OBJ in obj_ref and OBJ not in neither
    for bad in ([], [{}], "x", [{"path_parameterized": True}] * 9):
        seed = dict(GENERIC_CANDIDATE_SEEDS[0], match={"surface": "endpoint", "any_of": bad})
        assert _items(_supplement(), seeds=[seed]) == []


# --- D4: ranking-only in exploit tool dispatch -----------------------------------------------
def _hyp(hid, source_ref, cwe="CWE-862"):
    return {"hypothesis_id": hid, "knowledge": {"cwe": cwe, "source": {"source_ref": source_ref}}}


def _dispatch(paths, hyps, calls):
    def adapter_fn(ctx):
        calls.append(("adapter", ctx["path_id"]))
        return {"status": "OK"}

    def minter(ctx):
        calls.append(("l3", ctx["path_id"]))
        return {"approval_id": "l3-x", "state": "PENDING"}

    return ds.dispatch(orchestration_id="paorch-s3", mission_id="mission-gmo-s3",
                       plan={"paths": paths}, vh_output={"vulnerability_hypotheses": hyps},
                       target={"target_value": "http://127.0.0.1:3000"}, bac_applicable=True,
                       envelope_decider=lambda cap: {"in_envelope": True, "disposition": "IN_ENVELOPE"},
                       adapters={t: adapter_fn for t in dc.TOOLS}, l3_card_minter=minter)


def test_candidate_only_path_is_ranking_only():
    cand = CANDIDATE_SOURCE_REF_PREFIX + "state-change-authz"
    hyps = [_hyp("h-c1", cand), _hyp("h-c2", CANDIDATE_SOURCE_REF_PREFIX + "object-ref-authz", "CWE-639"),
            _hyp("h-cve", "vulndesk://pentest-enrichment/resolve-cpe/CVE-2099-1")]
    paths = [{"path_id": "p-cand", "steps": [{"hypothesis_id": "h-c1"}, {"hypothesis_id": "h-c2"}]},
             {"path_id": "p-mixed", "steps": [{"hypothesis_id": "h-c1"}, {"hypothesis_id": "h-cve"}]}]
    calls: list = []
    record = _dispatch(paths, hyps, calls)
    by = {d["path_id"]: d for d in record["path_decisions"]}
    cand_d = by["p-cand"]
    assert cand_d["chosen_tool"] is None and cand_d["candidate_tools"] == []
    assert cand_d["autonomous_leg"]["mode"] == ds.MODE_RANKING_ONLY and cand_d["l3_leg"] is None
    assert dc.verify_path_decision(cand_d)
    assert all(pid != "p-cand" for _, pid in calls)          # never actuated, no L3 card
    assert any(pid == "p-mixed" for _, pid in calls)          # mixed path dispatches as before
    assert record["summary"]["ranking_only"] == 1
    assert record["semantics"]["authorization_minted"] is False


def test_no_candidate_paths_keep_summary_shape():
    hyps = [_hyp("h-cve", "vulndesk://pentest-enrichment/resolve-cpe/CVE-2099-1")]
    record = _dispatch([{"path_id": "p1", "steps": [{"hypothesis_id": "h-cve"}]}], hyps, [])
    assert "ranking_only" not in record["summary"]
    descs = ds.build_path_descriptors({"paths": [{"path_id": "p1", "steps": [{"hypothesis_id": "h-cve"}]}]},
                                      {"vulnerability_hypotheses": hyps})
    assert "surface_candidate" not in descs[0]
