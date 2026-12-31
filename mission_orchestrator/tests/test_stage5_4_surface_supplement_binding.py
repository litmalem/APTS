"""Stage 5.4 — optional surface_supplement binding (design S2,
docs/RANCANGAN_CELAH_PERMUKAAN_SEED_CWE.md).

Acceptance gate: STAGE_5_4_SURFACE_SUPPLEMENT_BINDING_ACCEPTANCE
  * run request v1 is still accepted and normalizes exactly as before (no field added,
    same request sha); v1 refuses ``surface_supplement``; v2 accepts it optionally;
  * the server verifies a referenced supplement (seal, canonical sha, orchestration,
    mission, Stage-5.3 run id + output sha + request sha, scope target) and REJECTS any
    mismatch (fail-closed, no run recorded);
  * ``endpoints`` selectors match stored Stage-5.3 endpoints first; only otherwise the
    verified supplement elements, recorded as dimension ``surface_endpoint`` plus a
    ``correlation.surface_supplement`` block; models without it are unchanged;
  * evidence lineage stays the asset's own Stage-4.9 EVIDENCE; hypotheses stay
    OPEN/UNVALIDATED; output + models verify.
"""
from __future__ import annotations

import copy
import json
import sqlite3

import pytest

from pentest_subsystem import surface_supplement_contract as sc
from pentest_subsystem.surface_supplement_repository import (SurfaceSupplementRepository,
                                                              surface_supplement_sidecar_path_for)
from pentest_subsystem.vulnerability_hypothesis import (
    SURFACE_SUPPLEMENT_MATCH_DIMENSION,
    VULNERABILITY_HYPOTHESIS_RUN_REQUEST_SCHEMA_VERSION,
    VULNERABILITY_HYPOTHESIS_RUN_REQUEST_SCHEMA_VERSION_V2,
    VulnerabilityHypothesisAgentConflict,
    VulnerabilityHypothesisAgentValidationError,
    normalize_vulnerability_hypothesis_run_request,
    verify_vulnerability_hypothesis_model,
    verify_vulnerability_hypothesis_output,
    vulnerability_hypothesis_run_request_sha256,
)
from tests.test_stage5_4_vulnerability_hypothesis_agent import _start_repo, hypothesis_request, knowledge_item

STAGE_5_4_SURFACE_SUPPLEMENT_BINDING_ACCEPTANCE = "STAGE_5_4_SURFACE_SUPPLEMENT_BINDING_ACCEPTANCE"

ENDPOINTS = [
    {"path": "/rest/basket/:param", "methods": ["GET"], "parameters": ["param"],
     "object_reference_candidate": False, "verification": "UNVERIFIED_PARAMETERIZED"},
    {"path": "/rest/basket/:param/checkout", "methods": ["POST"], "parameters": ["param"],
     "object_reference_candidate": False, "verification": "UNVERIFIED_PARAMETERIZED"},
]


def _supplement(orch, task, enum, *, target="lab-a.internal", **over):
    kw = dict(mission_id=task["mission_id"], orchestration_id=orch["orchestration_id"],
              enumeration_run_id=enum["enumeration_run_id"],
              enumeration_request_sha256=enum["request_sha256"],
              output_sha256=enum["output"]["integrity"]["canonical_sha256"],
              enumeration_result_sha256="6" * 64, target=target,
              sources=[{"intake_id": "wptreq-disc1-t", "round": 1,
                        "record_sha256": "3" * 64, "discovery_context_sha256": "5" * 64}],
              elements=sc.normalize_server_endpoints(ENDPOINTS))
    kw.update(over)
    return sc.build_supplement(**kw)


def _store(tmp_path, record):
    repo = SurfaceSupplementRepository(surface_supplement_sidecar_path_for(tmp_path / "pentest.db"))
    repo.save(record)
    return repo


def _endpoint_knowledge(endpoints, suffix):
    item = knowledge_item(suffix)
    item["knowledge_type"] = "WEAKNESS_PATTERN"
    item["vulnerability_id"] = f"CWE-639-{suffix}"
    item["match"] = {"endpoints": list(endpoints)}
    return item


def _v2(boundary, enum, suffix, knowledge, supplement=None):
    req = hypothesis_request(boundary, enum, suffix)
    req["schema_version"] = VULNERABILITY_HYPOTHESIS_RUN_REQUEST_SCHEMA_VERSION_V2
    req["knowledge_items"] = [knowledge]
    if supplement is not None:
        req["surface_supplement"] = {"supplement_id": supplement["supplement_id"],
                                     "canonical_sha256": supplement["integrity"]["canonical_sha256"]}
    return req


# --- request schema -----------------------------------------------------------------
def test_v1_unchanged_and_refuses_supplement(tmp_path):
    repo, boundary, task, orch, recon, enum, *_ = _start_repo(tmp_path)
    req = hypothesis_request(boundary, enum, "s2v1")
    norm = normalize_vulnerability_hypothesis_run_request(copy.deepcopy(req))
    assert norm["schema_version"] == VULNERABILITY_HYPOTHESIS_RUN_REQUEST_SCHEMA_VERSION
    assert "surface_supplement" not in norm
    assert set(norm) == {"schema_version", "request_id", "idempotency_key", "actor", "boundary",
                         "enumeration_context", "knowledge_items", "metadata"}
    assert vulnerability_hypothesis_run_request_sha256(norm) == vulnerability_hypothesis_run_request_sha256(
        normalize_vulnerability_hypothesis_run_request(copy.deepcopy(req)))
    bad = dict(req, surface_supplement={"supplement_id": "surfsup-x", "canonical_sha256": "a" * 64})
    with pytest.raises(VulnerabilityHypothesisAgentValidationError):
        normalize_vulnerability_hypothesis_run_request(bad)


@pytest.mark.parametrize("ref", [
    "surfsup-x",
    {"supplement_id": "surfsup-x"},
    {"supplement_id": "nope-x", "canonical_sha256": "a" * 64},
    {"supplement_id": "surfsup-x", "canonical_sha256": "zz"},
    {"supplement_id": "surfsup-x", "canonical_sha256": "a" * 64, "extra": 1},
])
def test_v2_ref_shape_is_strict(tmp_path, ref):
    repo, boundary, task, orch, recon, enum, *_ = _start_repo(tmp_path)
    req = _v2(boundary, enum, "s2shape", _endpoint_knowledge(["/x"], "s2shape"))
    req["surface_supplement"] = ref
    with pytest.raises(VulnerabilityHypothesisAgentValidationError):
        normalize_vulnerability_hypothesis_run_request(req)


# --- server binding + matching ---------------------------------------------------------
def test_verified_supplement_anchors_endpoint_hypothesis(tmp_path):
    repo, boundary, task, orch, recon, enum, *_ = _start_repo(tmp_path)
    sup = _supplement(orch, task, enum)
    _store(tmp_path, sup)
    knowledge = _endpoint_knowledge(["/rest/basket/:param"], "s2ok")
    run, created = repo.run_vulnerability_hypothesis(orch["orchestration_id"], _v2(boundary, enum, "s2ok", knowledge, sup))
    assert created is True
    out = run["output"]
    assert verify_vulnerability_hypothesis_output(out)
    (hyp,) = out["vulnerability_hypotheses"]
    model = {k: v for k, v in hyp.items() if k != "lineage"}
    assert verify_vulnerability_hypothesis_model(model)
    assert hyp["status"] == "OPEN" and hyp["validation_status"] == "UNVALIDATED"
    corr = hyp["correlation"]
    assert corr["matched_dimensions"] == [SURFACE_SUPPLEMENT_MATCH_DIMENSION]
    assert corr["surface_supplement"] == {"supplement_id": sup["supplement_id"],
                                          "canonical_sha256": sup["integrity"]["canonical_sha256"],
                                          "endpoints": ["/rest/basket/:param"]}
    asset = next(a for a in enum["output"]["enumerated_assets"] if a["target"]["target_value"] == "lab-a.internal")
    assert set(corr["supporting_evidence_refs"]) <= set(asset["evidence_refs"])
    assert run["request"]["surface_supplement"]["supplement_id"] == sup["supplement_id"]


def test_without_supplement_same_selector_matches_nothing(tmp_path):
    repo, boundary, task, orch, recon, enum, *_ = _start_repo(tmp_path)
    knowledge = _endpoint_knowledge(["/rest/basket/:param"], "s2none")
    run, _ = repo.run_vulnerability_hypothesis(orch["orchestration_id"], _v2(boundary, enum, "s2none", knowledge))
    assert run["output"]["vulnerability_hypotheses"] == []


def test_stored_endpoints_take_precedence(tmp_path):
    repo, boundary, task, orch, recon, enum, *_ = _start_repo(tmp_path)
    sup = _supplement(orch, task, enum)
    _store(tmp_path, sup)
    knowledge = _endpoint_knowledge(["/status"], "s2prec")
    run, _ = repo.run_vulnerability_hypothesis(orch["orchestration_id"], _v2(boundary, enum, "s2prec", knowledge, sup))
    (hyp,) = run["output"]["vulnerability_hypotheses"]
    assert hyp["correlation"]["matched_dimensions"] == ["endpoint"]
    assert "surface_supplement" not in hyp["correlation"]


def test_supplement_for_other_scoped_target_does_not_leak(tmp_path):
    repo, boundary, task, orch, recon, enum, *_ = _start_repo(tmp_path)
    sup = _supplement(orch, task, enum, target="lab-b.internal")  # in scope, but no such asset
    _store(tmp_path, sup)
    knowledge = _endpoint_knowledge(["/rest/basket/:param"], "s2leak")
    run, _ = repo.run_vulnerability_hypothesis(orch["orchestration_id"], _v2(boundary, enum, "s2leak", knowledge, sup))
    assert run["output"]["vulnerability_hypotheses"] == []


def _bad_cases():
    return {
        "unknown_id": lambda tp, o, t, e: (None, {"supplement_id": "surfsup-" + "0" * 40, "canonical_sha256": "a" * 64}),
        "sha_mismatch": lambda tp, o, t, e: (_supplement(o, t, e), "SHA"),
        "other_run": lambda tp, o, t, e: (_supplement(o, t, e, enumeration_run_id="enumrun-other"), None),
        "other_output": lambda tp, o, t, e: (_supplement(o, t, e, output_sha256="7" * 64), None),
        "other_request": lambda tp, o, t, e: (_supplement(o, t, e, enumeration_request_sha256="8" * 64), None),
        "other_orchestration": lambda tp, o, t, e: (_supplement(o, t, e, orchestration_id="paorch-other"), None),
        "other_mission": lambda tp, o, t, e: (_supplement(o, t, e, mission_id="mission-gmo-other"), None),
        "out_of_scope_target": lambda tp, o, t, e: (_supplement(o, t, e, target="lab-z.internal"), None),
    }


@pytest.mark.parametrize("case", sorted(_bad_cases()))
def test_server_rejects_unbound_supplement(tmp_path, case):
    repo, boundary, task, orch, recon, enum, *_ = _start_repo(tmp_path)
    sup, ref = _bad_cases()[case](tmp_path, orch, task, enum)
    knowledge = _endpoint_knowledge(["/rest/basket/:param"], "s2bad")
    req = _v2(boundary, enum, "s2bad", knowledge, sup)
    if sup is not None:
        _store(tmp_path, sup)
    if isinstance(ref, dict):
        req["surface_supplement"] = ref
    elif ref == "SHA":
        req["surface_supplement"]["canonical_sha256"] = "b" * 64
    with pytest.raises(VulnerabilityHypothesisAgentConflict):
        repo.run_vulnerability_hypothesis(orch["orchestration_id"], req)
    assert repo.get_orchestration_vulnerability_hypothesis_run(orch["orchestration_id"]) is None


def test_tampered_supplement_row_is_rejected(tmp_path):
    repo, boundary, task, orch, recon, enum, *_ = _start_repo(tmp_path)
    sup = _supplement(orch, task, enum)
    store = _store(tmp_path, sup)
    forged = copy.deepcopy(sup)
    forged["elements"].append(dict(forged["elements"][0], endpoint="/evil"))
    conn = sqlite3.connect(store.path)
    conn.execute("UPDATE surface_supplements SET record_json=?", (json.dumps(forged),))
    conn.commit()
    conn.close()
    knowledge = _endpoint_knowledge(["/evil"], "s2tamper")
    with pytest.raises(VulnerabilityHypothesisAgentConflict):
        repo.run_vulnerability_hypothesis(orch["orchestration_id"], _v2(boundary, enum, "s2tamper", knowledge, sup))
