"""Stage 5 — Asset Evidence Package (AEP) merge + binding + projection.

Verifies: deterministic sealed merge of fingerprinting+enumeration profiles,
fail-closed binding, explicit-only versions, retained divergences, and additive
(byte-identical when nothing new) enrichment of an enumeration run that the
Stage-5.4 adapter can then read.
"""
from __future__ import annotations

import pytest

from pentest_subsystem import asset_evidence_package as aep_mod
from pentest_subsystem.asset_evidence_package import (
    AssetEvidenceBindingError, build_asset_evidence_package, verify_asset_evidence_package,
    project_enumerated_asset, enrich_enumeration_run,
)
from pentest_subsystem import cti_hypothesis_adapter as adapter

_TARGET = {"base_url": "http://127.0.0.1:8080/WebGoat"}


def _profile(ref, findings, *, headers=None, cookies=None, surface=None):
    return {
        "target": _TARGET,
        "technology_findings": findings,
        "observations": [{"url": "http://127.0.0.1:8080/WebGoat", "method": "GET", "status_code": 200,
                          "headers": headers or {}, "cookie_names": cookies or []}],
        "surface_candidates": surface or [],
        "integrity": {"canonical_sha256": ref},
    }


def _fp(ref="fp-seal", version=None):
    return {"role": "FINGERPRINTING", "profile": _profile(
        ref, [{"technology": "Apache", "confidence_level": "high", "evidence_strength_score": 9,
               **({"observed_version": version} if version else {})}],
        headers={"server": "Apache/2.4.58"}, cookies=["JSESSIONID"])}


def _enum(ref="enum-seal", version=None, tech="Apache"):
    return {"role": "ENUMERATION", "profile": _profile(
        ref, [{"technology": tech, "confidence_level": "medium", "evidence_strength_score": 5,
               **({"observed_version": version} if version else {})}],
        surface=["/robots.txt"])}


def test_merge_seals_and_verifies():
    aep = build_asset_evidence_package([_fp(), _enum()])
    assert verify_asset_evidence_package(aep)
    names = {t["technology"] for t in aep["technologies"]}
    assert names == {"Apache"}
    # Apache seen by both sources -> two provenance atoms.
    apache = next(t for t in aep["technologies"] if t["technology"] == "Apache")
    assert {p["role"] for p in apache["provenance"]} == {"FINGERPRINTING", "ENUMERATION"}
    # Signals from headers + cookies captured.
    kinds = {s["kind"] for s in aep["signals"]}
    assert "http_header:server" in kinds and "cookie_name" in kinds


def test_binding_fail_closed_missing_ref():
    bad = {"role": "FINGERPRINTING", "profile": {"target": _TARGET, "technology_findings": []}}
    with pytest.raises(AssetEvidenceBindingError):
        build_asset_evidence_package([bad])
    # require_binding=False tolerates it.
    assert build_asset_evidence_package([bad], require_binding=False)["technologies"] == []


def test_binding_evidence_basis_mismatch():
    with pytest.raises(AssetEvidenceBindingError):
        build_asset_evidence_package([_fp(ref="x"), _enum(ref="y")], evidence_basis=["x"])  # y not in basis
    # Both present -> ok.
    assert build_asset_evidence_package([_fp(ref="x"), _enum(ref="y")], evidence_basis=["x", "y"])


def test_deterministic_seal():
    a = build_asset_evidence_package([_fp(), _enum()])
    b = build_asset_evidence_package([_enum(), _fp()])  # order-independent
    assert a["integrity"]["canonical_sha256"] == b["integrity"]["canonical_sha256"]


def test_explicit_versions_only_and_divergence_retained():
    # FP observes 2.4.58, ENUM observes 2.4.59 for the same tech -> keep both + divergence.
    aep = build_asset_evidence_package([_fp(version="2.4.58"), _enum(version="2.4.59")])
    vers = {v["version"] for v in aep["versions"]}
    assert vers == {"2.4.58", "2.4.59"}
    assert any(d["field"] == "version" and set(d["values"]) == {"2.4.58", "2.4.59"}
               for d in aep["divergences"])
    # No explicit version anywhere (no observed_version AND no version header) -> none promoted.
    bare = {"role": "ENUMERATION", "profile": {
        "target": _TARGET, "technology_findings": [
            {"technology": "WidgetX", "confidence_level": "low", "evidence_strength_score": 1}],
        "observations": [{"url": "http://127.0.0.1:8080/WebGoat", "method": "GET", "status_code": 200,
                          "headers": {}, "cookie_names": []}],
        "surface_candidates": [], "integrity": {"canonical_sha256": "bare-seal"}}}
    aep2 = build_asset_evidence_package([bare])
    assert aep2["versions"] == [] and aep2["cpe_candidates"] == []


def test_enrichment_is_byte_identical_when_nothing_new():
    run = {"output": {"enumerated_assets": [
        {"technologies": [{"technology": "Apache"}], "versions": [], "cpe_candidates": []}]}}
    aep = build_asset_evidence_package([_enum(tech="Apache")])  # only Apache, already present
    assert enrich_enumeration_run(run, aep) is run  # unchanged object
    assert enrich_enumeration_run(run, None) is run


def test_enrichment_adds_new_and_feeds_adapter():
    run = {"output": {"enumerated_assets": []}}
    aep = build_asset_evidence_package([_fp(version="2.4.58"), _enum(version="2.4.58")])
    enriched = enrich_enumeration_run(run, aep)
    assert enriched is not run
    # The Stage-5.4 adapter read helpers now see the merged evidence.
    assert "apache" in {n.casefold() for n in adapter._technology_names(enriched)}
    assert adapter._asset_version_products(enriched).get("2.4.58") == "Apache"
    # Projection shape is the enumerated_assets contract.
    proj = project_enumerated_asset(aep)
    assert proj["versions"] == [{"product": "Apache", "version": "2.4.58"}]
