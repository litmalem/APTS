"""WS-B (route B2) — deterministic evidence deepening in the AEP projection:
promote version-bearing response headers -> explicit versions + derived CPE, and
cookie names -> technology HINTS (never a version/CPE). No sealed-record change.
"""
from __future__ import annotations

from pentest_subsystem.asset_evidence_package import (
    build_asset_evidence_package, derive_cpe_candidates, project_enumerated_asset,
    enrich_enumeration_run,
)
from pentest_subsystem import cti_hypothesis_adapter as adapter

_T = {"base_url": "http://127.0.0.1/dvwa"}


def _src(role, ref, findings, headers=None, cookies=None):
    return {"role": role, "profile": {
        "target": _T, "technology_findings": findings,
        "observations": [{"url": "http://127.0.0.1/dvwa", "method": "GET", "status_code": 200,
                          "headers": headers or {}, "cookie_names": cookies or []}],
        "surface_candidates": [], "integrity": {"canonical_sha256": ref}}}


def test_server_header_promotes_version_and_cpe():
    # Finding carries NO observed_version; the Server header does.
    aep = build_asset_evidence_package([_src(
        "ENUMERATION", "s1",
        [{"technology": "Apache", "confidence_level": "high", "evidence_strength_score": 8}],
        headers={"server": "Apache/2.4.58 (Ubuntu)", "x-powered-by": "PHP/8.0.30"})])
    vers = {(v["product"], v["version"]) for v in aep["versions"]}
    assert ("Apache", "2.4.58") in vers and ("PHP", "8.0.30") in vers
    cpes = {c["cpe23_uri"] for c in aep["cpe_candidates"]}
    assert "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*" in cpes
    assert "cpe:2.3:a:php:php:8.0.30:*:*:*:*:*:*:*" in cpes


def test_cookie_is_hint_only_no_version_no_cpe():
    aep = build_asset_evidence_package([_src(
        "FINGERPRINTING", "s2",
        [{"technology": "WebGoat", "confidence_level": "low", "evidence_strength_score": 2}],
        cookies=["JSESSIONID"])])
    assert aep["versions"] == [] and aep["cpe_candidates"] == []
    assert any(h["technology"] == "Java Servlet" for h in aep["technology_hints"])


def test_unknown_product_version_yields_no_cpe():
    # Explicit version but unknown product -> version kept, CPE empty (honest).
    assert derive_cpe_candidates([{"product": "WidgetX", "version": "9.9"}]) == []
    assert derive_cpe_candidates([{"product": "Apache", "version": "2.4.58"}])[0]["cpe23_uri"].startswith(
        "cpe:2.3:a:apache:http_server:2.4.58")


def test_deterministic_cpe_and_seal():
    a = build_asset_evidence_package([_src("ENUMERATION", "s3",
        [{"technology": "nginx", "confidence_level": "high", "evidence_strength_score": 7}],
        headers={"server": "nginx/1.18.0"})])
    b = build_asset_evidence_package([_src("ENUMERATION", "s3",
        [{"technology": "nginx", "confidence_level": "high", "evidence_strength_score": 7}],
        headers={"server": "nginx/1.18.0"})])
    assert a["integrity"]["canonical_sha256"] == b["integrity"]["canonical_sha256"]
    assert a["cpe_candidates"] == [{"cpe23_uri": "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"}]


def test_enriched_run_exposes_cpe_to_adapter():
    aep = build_asset_evidence_package([_src("ENUMERATION", "s4",
        [{"technology": "Apache", "confidence_level": "high", "evidence_strength_score": 8}],
        headers={"server": "Apache/2.4.58"})])
    enriched = enrich_enumeration_run({"output": {"enumerated_assets": []}}, aep)
    assert "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*" in adapter._enumeration_cpes(enriched)
    assert project_enumerated_asset(aep)["cpe_candidates"]
