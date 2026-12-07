"""Stage 5.3 WS3 acceptance — additive surface-observation contract.

Design: docs/RANCANGAN_VH_CTI_INDEPENDENT_GENERAL.md §3 WS3 (scope: surface
contract only, projection-only; live authenticated collection deferred). The
enumeration output now projects structured forms/parameters/object-reference
params/auth-state transitions/response differentials derived deterministically
from the in-scope ENDPOINT observations. Output schema is version-bumped. No
target I/O; projection-only semantics preserved.
"""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path

from pentest_subsystem.enumeration import (
    ENUMERATION_OUTPUT_SCHEMA_VERSION,
    _project_surface_contract,
    verify_enumeration_output,
)
from tests.test_stage5_3_enumeration_agent import _start_repo, enumeration_request


_RICH_ENDPOINT = {
    "observation_id": "enum-endpoint-rich-ws3",
    "kind": "ENDPOINT",
    "target": None,  # filled per-request
    "summary": "Authorized upstream enumeration observed a state-changing form endpoint.",
    "attributes": {
        "endpoint": "/transfer", "scheme": "http", "method": "POST", "status": 200,
        "form": True, "anti_csrf_token": False, "parameters": ["amount", "to"],
        "param_is_object_ref": True, "object_reference_params": ["account_id"],
        "principal_differential": True, "reflected": True,
    },
    "confidence": 0.8,
    "observed_at": "2026-09-01T02:00:06Z",
    "source": {
        "source_kind": "IMPORTED_ENUMERATION_RESULT",
        "source_id": "enum-source-endpoint-rich-ws3",
        "collection_method": "AUTHORIZED_UPSTREAM_ENUMERATION",
    },
}

_SURFACE_KEYS = ("forms", "parameters", "object_reference_params",
                 "auth_state_transitions", "response_differentials")


def _obs(kind, attributes, oid="o1", confidence=0.8):
    return {"observation_id": oid, "kind": kind, "attributes": attributes, "confidence": confidence}


def test_schema_version_is_bumped():
    # WS-DISC bumped v2 -> v3 (additive client_routes / spa_fallback_candidates).
    assert ENUMERATION_OUTPUT_SCHEMA_VERSION == "apts-stage5.3-enumeration-output-v3"


def test_project_surface_contract_is_deterministic_projection():
    observations = [
        _obs("ENDPOINT", {"endpoint": "/transfer", "method": "POST", "form": True,
                          "anti_csrf_token": False, "parameters": ["amount"],
                          "param_is_object_ref": True, "principal_differential": True,
                          "reflected": True}, oid="a"),
        _obs("TECHNOLOGY", {"technology": "X"}, oid="b"),  # ignored: not an endpoint
    ]
    lineage = {"a": {"evidence_ref": "ev-a"}, "b": {"evidence_ref": "ev-b"}}
    out = _project_surface_contract(observations, lineage)
    assert len(out["forms"]) == 1
    form = out["forms"][0]
    assert form["endpoint"] == "/transfer" and form["method"] == "POST"
    assert form["state_changing"] is True and form["anti_csrf_token"] is False
    assert [p["name"] for p in out["parameters"]] == ["amount"]
    assert out["object_reference_params"][0]["name"] == "amount"
    assert out["object_reference_params"][0]["principal_differential"] is True
    assert {d["differential_type"] for d in out["response_differentials"]} == {"reflected", "principal_differential"}
    assert all(row["evidence_ref"] == "ev-a" for row in out["forms"])
    # Deterministic.
    assert _project_surface_contract(observations, lineage) == out


def test_surfaceless_observations_yield_empty_contract():
    observations = [_obs("ENDPOINT", {"endpoint": "/status", "method": "GET"}, oid="a")]
    out = _project_surface_contract(observations, {"a": {"evidence_ref": "ev-a"}})
    assert all(out[key] == [] for key in _SURFACE_KEYS)


def test_run_projects_non_empty_surface_contract(tmp_path: Path):
    repo, boundary, task, orch, recon, _, _ = _start_repo(tmp_path, "ws3surface")
    request = enumeration_request(boundary, task, recon, "ws3surface")
    rich = deepcopy(_RICH_ENDPOINT)
    rich["target"] = deepcopy(task["target"])
    request["observations"].append(rich)
    run, created = repo.run_enumeration(orch["orchestration_id"], request)
    assert created is True and run["run_status"] == "COMPLETED"
    output = run["output"]
    assert verify_enumeration_output(output)
    assert output["schema_version"] == ENUMERATION_OUTPUT_SCHEMA_VERSION
    # Surface contract populated and bound to the enumeration evidence.
    assert output["forms"] and output["forms"][0]["endpoint"] == "/transfer"
    assert output["forms"][0]["anti_csrf_token"] is False
    assert {p["name"] for p in output["parameters"]} == {"amount", "to"}
    assert output["object_reference_params"][0]["name"] == "account_id"
    assert {d["differential_type"] for d in output["response_differentials"]} == {"reflected", "principal_differential"}
    assert all(row["evidence_ref"] for row in output["forms"])
    # Projection-only: no target I/O, no actuation.
    assert output["semantics"]["external_network_io_performed"] is False
    assert output["semantics"]["target_actuation"] is False


def test_surfaceless_run_keeps_contract_empty(tmp_path: Path):
    repo, boundary, task, orch, recon, _, _ = _start_repo(tmp_path, "ws3empty")
    run, _ = repo.run_enumeration(orch["orchestration_id"],
                                  enumeration_request(boundary, task, recon, "ws3empty"))
    output = run["output"]
    assert verify_enumeration_output(output)
    # Only a GET /status endpoint observed -> no anchorable surface features.
    assert all(output[key] == [] for key in _SURFACE_KEYS)
