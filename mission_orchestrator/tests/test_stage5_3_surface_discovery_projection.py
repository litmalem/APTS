"""WS-DISC Phase 4 — Stage 5.3 surface-discovery projection acceptance.

Design: docs/RANCANGAN_ENUMERATION_SURFACE_DISCOVERY.md §7 (projection-only).
The enumeration output (v3) now projects discovered client-side SPA routes as a
new observation kind ``CLIENT_ROUTE`` and records SPA soft-404 fallbacks as
observed-only ``spa_fallback_candidates`` that are never promoted to a real
server ENDPOINT (so the WS3 surface contract and the asset endpoints stay free
of phantom routes). No target I/O; projection-only semantics preserved; the
output schema is version-bumped v2 -> v3 with the v1/v2 verifier path kept.

STAGE_5_3_DISCOVERY_ACCEPTANCE asserts the end-to-end projection on a real run.
"""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path

import pytest

from pentest_subsystem.enumeration import (
    ENUMERATION_OBSERVATION_KINDS,
    ENUMERATION_OUTPUT_HASH_DOMAIN,
    ENUMERATION_OUTPUT_SCHEMA_VERSION,
    EnumerationAgentValidationError,
    _normalize_observation,
    _with_integrity,
    verify_enumeration_output,
)
from tests.test_stage5_3_enumeration_agent import _start_repo, enumeration_request


def _obs(oid, kind, attributes, confidence=0.8):
    return {
        "observation_id": oid, "kind": kind, "target": None, "summary": f"{kind} observed.",
        "attributes": attributes, "confidence": confidence, "observed_at": "2026-12-07T00:00:00Z",
        "source": {"source_kind": "IMPORTED_ENUMERATION_RESULT", "source_id": f"src-{oid}",
                   "collection_method": "AUTHORIZED_UPSTREAM_ENUMERATION"},
    }


def test_client_route_is_a_registered_observation_kind_and_validated():
    assert "CLIENT_ROUTE" in ENUMERATION_OBSERVATION_KINDS
    # route/path required; route_mode constrained to hash|history.
    with pytest.raises(EnumerationAgentValidationError):
        _normalize_observation(_obs("c1", "CLIENT_ROUTE", {"summary_only": True}), 0)
    with pytest.raises(EnumerationAgentValidationError):
        _normalize_observation(
            {**_obs("c1", "CLIENT_ROUTE", {"route": "/x", "route_mode": "query"}), "target": {
                "target_type": "URL", "target_value": "http://127.0.0.1:3000/"}}, 0)
    ok = _normalize_observation(
        {**_obs("c1", "CLIENT_ROUTE", {"route": "/administration", "route_mode": "hash"}),
         "target": {"target_type": "URL", "target_value": "http://127.0.0.1:3000/"}}, 0)
    assert ok["kind"] == "CLIENT_ROUTE"


def _discovery_request(boundary, task, recon, suffix):
    request = enumeration_request(boundary, task, recon, suffix)
    target = deepcopy(task["target"])
    route = _obs("enum-client-route-disc", "CLIENT_ROUTE",
                 {"route": "/administration", "route_mode": "hash", "source": "js_router"})
    route["target"] = target
    real_endpoint = _obs("enum-endpoint-real-disc", "ENDPOINT",
                         {"endpoint": "/api/BasketItems/:id", "method": "GET",
                          "verification": "CONFIRMED", "parameters": ["id"],
                          "param_is_object_ref": True, "object_reference_params": ["id"]})
    real_endpoint["target"] = target
    fallback = _obs("enum-endpoint-spa-fallback-disc", "ENDPOINT",
                    {"endpoint": "/sitemap.xml", "method": "GET", "verification": "SPA_FALLBACK"})
    fallback["target"] = target
    request["observations"] += [route, real_endpoint, fallback]
    return request


def test_STAGE_5_3_DISCOVERY_ACCEPTANCE(tmp_path: Path):
    repo, boundary, task, orch, recon, _, _ = _start_repo(tmp_path, "wsdiscproj")
    request = _discovery_request(boundary, task, recon, "wsdiscproj")
    run, created = repo.run_enumeration(orch["orchestration_id"], request)
    assert created is True and run["run_status"] == "COMPLETED"
    output = run["output"]
    assert verify_enumeration_output(output)
    assert output["schema_version"] == ENUMERATION_OUTPUT_SCHEMA_VERSION == "apts-stage5.3-enumeration-output-v3"

    # Client route projected into its own section, bound to evidence.
    routes = {r["attributes"]["route"] for r in output["client_routes"]}
    assert "/administration" in routes
    assert all(r["evidence_ref"] for r in output["client_routes"])

    # SPA soft-404 fallback preserved as observed-only, and NOT a real endpoint.
    fallback_paths = {c["attributes"]["endpoint"] for c in output["spa_fallback_candidates"]}
    assert fallback_paths == {"/sitemap.xml"}
    endpoint_paths = {e["attributes"].get("endpoint") for e in output["endpoint_discoveries"]}
    assert "/api/BasketItems/:id" in endpoint_paths
    assert "/sitemap.xml" not in endpoint_paths

    # WS3 surface contract is derived only from the genuine endpoint (object-ref id),
    # never from the SPA fallback.
    assert {p["name"] for p in output["object_reference_params"]} == {"id"}
    assert all(row["endpoint"] != "/sitemap.xml" for row in output["parameters"])

    # Projection-only invariants hold.
    sem = output["semantics"]
    assert sem["client_route_discovery"] is True
    assert sem["spa_fallback_excluded_from_endpoints"] is True
    assert sem["external_network_io_performed"] is False
    assert sem["target_actuation"] is False
    assert sem["authorization_minted"] is False


def test_persisted_v2_output_still_verifies(tmp_path: Path):
    """The v2 -> v3 bump is additive: a prior v2-sealed output remains valid."""
    repo, boundary, task, orch, recon, _, _ = _start_repo(tmp_path, "wsdiscv2")
    run, _ = repo.run_enumeration(orch["orchestration_id"],
                                  enumeration_request(boundary, task, recon, "wsdiscv2"))
    core = deepcopy(run["output"])
    core.pop("integrity")
    core["schema_version"] = "apts-stage5.3-enumeration-output-v2"
    core.pop("client_routes")
    core.pop("spa_fallback_candidates")
    legacy_v2 = _with_integrity(core, domain=ENUMERATION_OUTPUT_HASH_DOMAIN)
    assert verify_enumeration_output(legacy_v2)


STAGE_5_3_DISCOVERY_ACCEPTANCE = True
