"""Stage 5.4 WS2 acceptance — target-agnostic generic weakness catalog.

Design: docs/RANCANGAN_VH_CTI_INDEPENDENT_GENERAL.md §3 WS2. Seeds are DATA,
technology-agnostic, and gated against *observed surface features* (not a product
or URL). A target that exposes a matching surface but carries no CVE advisory must
still yield >=1 weakness knowledge_item; a surface-less enumeration stays honestly
empty; results are deterministic. No network/execution; authorization untouched.
"""
from __future__ import annotations

from pentest_subsystem import cti_hypothesis_adapter as adapter
from pentest_subsystem.knowledge_packs import (
    WEAKNESS_SEED_REGISTRY_VERSION,
    weakness_seeds,
)
from pentest_subsystem.knowledge_packs.generic_weakness_catalog import (
    GENERIC_WEAKNESS_CATALOG_VERSION,
    GENERIC_WEAKNESS_SEEDS,
)
from pentest_subsystem.vulnerability_hypothesis import _normalize_knowledge_item


def _endpoint(**attributes):
    return {"attributes": attributes}


def _run(*endpoints, technologies=("Some Tech",)):
    return {"output": {
        "technology_identifications": [{"technology": t} for t in technologies],
        "endpoint_discoveries": list(endpoints),
        "enumerated_assets": [],
    }}


# A reflected parameter, a tokenless state-changing POST form, and an object-ref
# endpoint with a principal differential -> XSS, CSRF and IDOR respectively.
_SURFACE_RUN = _run(
    _endpoint(endpoint="/search", parameters=["q"], reflected=True),
    _endpoint(endpoint="/transfer", method="POST", form=True, anti_csrf_token=False),
    _endpoint(endpoint="/api/basket/{id}", param_is_object_ref=True, principal_differential=True),
)


def test_catalog_seeds_are_target_agnostic_data():
    assert GENERIC_WEAKNESS_SEEDS
    for seed in GENERIC_WEAKNESS_SEEDS:
        assert seed["technology"] == ""  # not technology-gated
        assert isinstance(seed["match"], dict) and "surface" in seed["match"]
        assert seed["knowledge_id"].startswith("weakness-generic-")


def test_registry_default_is_generic_catalog():
    # v3 (S3, RANCANGAN_CELAH_PERMUKAAN_SEED_CWE.md): evidence-tier seeds unchanged and
    # first, followed by the passive SURFACE_CANDIDATE tier.
    from pentest_subsystem.knowledge_packs.generic_weakness_catalog import GENERIC_CANDIDATE_SEEDS
    ids = [s["knowledge_id"] for s in weakness_seeds()]
    assert ids == [s["knowledge_id"] for s in GENERIC_WEAKNESS_SEEDS] + [s["knowledge_id"] for s in GENERIC_CANDIDATE_SEEDS]
    assert WEAKNESS_SEED_REGISTRY_VERSION.startswith("weakness-seed-registry-v3")
    assert GENERIC_WEAKNESS_CATALOG_VERSION


def test_observed_surface_without_cve_yields_weakness_items():
    items = adapter.build_weakness_knowledge_items(_SURFACE_RUN, weakness_seeds(),
                                                   with_attack_chain=False)
    assert items, "observed surface must anchor >=1 generic weakness item"
    for item in items:
        assert item["knowledge_type"] == "WEAKNESS_PATTERN"
        assert "vulnerability_id" not in item  # CVE-less
        assert _normalize_knowledge_item(item, 0)["knowledge_sha256"]
    # Each surface element anchors its own family here.
    families = {i["knowledge_id"] for i in items}
    assert {"weakness-generic-xss", "weakness-generic-csrf", "weakness-generic-idor"} <= families


def test_surface_selectors_are_honest_absent_feature_skips_seed():
    # A POST form that *does* carry an anti-CSRF token must not match CWE-352,
    # and an endpoint with no reflected/object-ref signal anchors nothing.
    run = _run(
        _endpoint(endpoint="/transfer", method="POST", form=True, anti_csrf_token=True),
        _endpoint(endpoint="/static/app.js"),
    )
    items = adapter.build_weakness_knowledge_items(run, weakness_seeds(), with_attack_chain=False)
    # Evidence tier: nothing (token observed -> no CWE-352; no reflected/object-ref signal).
    assert [i for i in items if not i["source"]["source_ref"].startswith("knowledge-pack://weakness/candidate/")] == []
    # v3 candidate tier: the POST is state-changing (protocol fact) -> only the CWE-862
    # candidate; the CSRF candidate must NOT fire because the token WAS observed.
    assert [i["knowledge_id"] for i in items] == ["weakness-candidate-state-change-authz"]


def test_surfaceless_enumeration_is_byte_identical_empty():
    run = _run(technologies=("Java Servlet", "Angular"))  # tech only, no endpoints
    assert adapter.build_weakness_knowledge_items(run, weakness_seeds(), with_attack_chain=False) == []
    # No enumeration at all -> surface-scoped seeds cannot anchor either.
    assert adapter.build_weakness_knowledge_items(None, weakness_seeds(), with_attack_chain=False) == []


def test_generic_weakness_items_are_deterministic():
    a = adapter.build_weakness_knowledge_items(_SURFACE_RUN, weakness_seeds(), with_attack_chain=False)
    b = adapter.build_weakness_knowledge_items(_SURFACE_RUN, weakness_seeds(), with_attack_chain=False)
    assert [x["knowledge_id"] for x in a] == [x["knowledge_id"] for x in b]
    assert [x["content_sha256"] for x in a] == [x["content_sha256"] for x in b]
