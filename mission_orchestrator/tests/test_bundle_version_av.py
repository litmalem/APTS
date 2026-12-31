"""AV-0..AV-4 — framework version from JS bundles already captured by the governed
surface-discovery round 1 (docs/RANCANGAN_VERSI_ANGULAR_DARI_BUNDLE_JS.md).

Acceptance gate: STAGE_5_4_VERSION_ANCHORED_ACCEPTANCE
  * extractor is a closed, deterministic interpreter (no eval/exec), fail-closed;
  * discovery result carries ``technology_versions`` only when observed (else the
    pre-AV v1 shape exactly) and the strict contract rejects tampering;
  * the AEP takes the version only from an OBSERVED entry of a bound DISCOVERY source;
  * Stage-5.4 skips the product-level fallback for a version-resolved technology,
    so a patched version yields 0 CVEs, while unversioned technologies are unchanged.

Fixtures are synthetic (fixtures/bundle_version/); no real bundle is copied. Hermetic:
no network (VulnDesk is replaced by an injected opener).
"""
from __future__ import annotations

import copy
import io
import json
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from adapters import bundle_version_signatures as bvs  # noqa: E402
from adapters import surface_discovery_engine as eng  # noqa: E402
from adapters.surface_discovery_contract import validate_discovery  # noqa: E402
from pentest_subsystem import cti_hypothesis_adapter as cti  # noqa: E402
from pentest_subsystem.asset_evidence_package import (  # noqa: E402
    AssetEvidenceBindingError, build_asset_evidence_package, enrich_enumeration_run,
    verify_asset_evidence_package)
from pentest_subsystem.wpt_profile_source import resolve_profile_sources  # noqa: E402

STAGE_5_4_VERSION_ANCHORED_ACCEPTANCE = "STAGE_5_4_VERSION_ANCHORED_ACCEPTANCE"
FIX = Path(__file__).resolve().parent / "fixtures" / "bundle_version"
TARGET = "http://127.0.0.1:3000"


def js(name):
    return (FIX / name).read_text(encoding="utf-8")


# --------------------------------------------------------------------------- AV-1
class TestExtractor:
    def test_ngversion_ref_wins_over_other_version_instances(self):
        e = bvs.decide([("/main.js", bvs.scan_bundle(js("angular_esbuild.js")))])
        assert len(e) == 1 and e[0]["status"] == "OBSERVED"
        assert e[0]["version"] == "17.3.12" and e[0]["signal"] == "js.angular.ngversion_ref"
        assert e[0]["source_path"] == "/main.js" and e[0]["candidates"] == ["17.3.12"]
        assert e[0]["schema"] == bvs.SCHEMA

    def test_license_banner(self):
        e = bvs.decide([("/vendor.js", bvs.scan_bundle(js("angular_banner.js")))])
        assert (e[0]["status"], e[0]["version"], e[0]["signal"]) == (
            "OBSERVED", "15.2.10", "js.angular.license_banner")

    def test_version_class_fallback(self):
        e = bvs.decide([("/main.js", bvs.scan_bundle(js("angular_class_only.js")))])
        assert (e[0]["version"], e[0]["signal"]) == ("16.2.12", "js.angular.version_class")

    @pytest.mark.parametrize("name,cands", [("angular_class_ambiguous.js", ["16.1.0", "16.2.12"]),
                                            ("angular_ref_ambiguous.js", ["17.3.12", "18.0.1"])])
    def test_disagreeing_literals_are_ambiguous_without_version(self, name, cands):
        e = bvs.decide([("/main.js", bvs.scan_bundle(js(name)))])
        assert e[0]["status"] == "AMBIGUOUS" and e[0]["version"] == "" and e[0]["candidates"] == cands
        assert bvs.observed_versions(e) == []

    @pytest.mark.parametrize("name", ["angular_placeholder.js", "no_framework.js"])
    def test_nothing_observed_yields_no_entry(self, name):
        assert bvs.decide([("/main.js", bvs.scan_bundle(js(name)))]) == []

    def test_cross_bundle_disagreement_is_ambiguous(self):
        hits = [("/a.js", bvs.scan_bundle(js("angular_class_only.js"))),
                ("/b.js", bvs.scan_bundle(js("angular_class_ambiguous.js")))]
        assert bvs.decide(hits)[0]["status"] == "AMBIGUOUS"

    def test_stronger_signal_in_later_bundle_wins(self):
        hits = [("/vendor.js", bvs.scan_bundle(js("angular_banner.js"))),
                ("/main.js", bvs.scan_bundle(js("angular_esbuild.js")))]
        e = bvs.decide(hits)[0]
        assert (e["version"], e["source_path"]) == ("17.3.12", "/main.js")

    def test_deterministic_and_bounded(self):
        a = bvs.decide([("/main.js", bvs.scan_bundle(js("angular_esbuild.js")))])
        b = bvs.decide([("/main.js", bvs.scan_bundle(js("angular_esbuild.js")))])
        assert a == b and len(a[0]["evidence"]) <= 200
        assert bvs.scan_bundle("") == [] and bvs.scan_bundle(None) == []
        # A literal past the 2 MiB scan cap is never seen.
        padded = " " * bvs.MAX_SCAN_CHARS + js("angular_esbuild.js")
        assert bvs.scan_bundle(padded) == []

    def test_closed_interpreter_no_eval_exec(self):
        import ast
        tree = ast.parse((ROOT / "adapters" / "bundle_version_signatures.py").read_text(encoding="utf-8"))
        called = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        assert not called & {"eval", "exec", "compile", "__import__", "open"}
        imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))
                    for a in (n.names if isinstance(n, ast.Import) else [ast.alias(n.module or "")])}
        assert imported <= {"__future__", "re"}  # no I/O-capable module


# --------------------------------------------------------------------------- discovery wiring
def _context():
    enum_result = {"observations": [
        {"url": TARGET + "/", "status_code": 200, "script_sources": ["/main.js", "/polyfills.js"]}]}
    return eng.derive_discovery_context(TARGET, "/", enum_result)


def _round1(ctx, main_js):
    out = []
    for item in eng.plan_discovery_requests(TARGET, 1, ctx):
        r = {"purpose": item["purpose"], "url": item["url"], "path": item["path"], "status_code": 200,
             "truncated": False, "body_sha256": "c" * 64, "body_bytes_observed": 10,
             "content_type": "text/plain", "body_text": ""}
        if item["purpose"] == "script":
            r["content_type"] = "application/javascript"
            r["body_text"] = main_js if item["path"].endswith("main.js") else "var z=1;"
        out.append(r)
    return out


@pytest.fixture
def discovery():
    ctx = _context()
    return eng.normalize_discovery(TARGET, 1, ctx, _round1(ctx, js("angular_esbuild.js")))


class TestDiscoveryResult:
    def test_versions_emitted_and_contract_valid(self, discovery):
        assert validate_discovery(discovery) is discovery
        tv = discovery["technology_versions"]
        assert tv[0]["product"] == "Angular" and tv[0]["version"] == "17.3.12"
        assert "not runtime-verified" in discovery["limitations"][-1]

    def test_no_version_keeps_pre_av_shape(self):
        ctx = _context()
        res = eng.normalize_discovery(TARGET, 1, ctx, _round1(ctx, js("no_framework.js")))
        assert "technology_versions" not in res and len(res["limitations"]) == 4
        validate_discovery(res)

    def test_no_bundle_body_escapes(self, discovery):
        blob = json.dumps(discovery)
        assert "this.major" not in blob and "fetch(" not in blob

    @pytest.mark.parametrize("mutate", [
        lambda r: r["technology_versions"][0].update(candidates=["17.3.10"]),
        lambda r: r["technology_versions"][0].update(version="17.3"),
        lambda r: r["technology_versions"][0].update(source_path="/robots.txt"),
        lambda r: r["technology_versions"][0].update(product="React"),
        lambda r: r["technology_versions"][0].update(schema="x"),
        lambda r: r["technology_versions"][0].update(status="AMBIGUOUS"),
        lambda r: r["technology_versions"][0].update(extra=1),
        # AV-C: round 2 may now carry a version (imported chunks); instead, imports
        # recorded next to an OBSERVED version are rejected (nothing left to plan).
        lambda r: r.update(script_imports=["/chunk-x.js"]),
        lambda r: r.update(technology_versions=[]),
        lambda r: r["technology_versions"].append(copy.deepcopy(r["technology_versions"][0])),
    ])
    def test_contract_rejects_tampering(self, discovery, mutate):
        bad = copy.deepcopy(discovery)
        mutate(bad)
        with pytest.raises(ValueError):
            validate_discovery(bad)


# --------------------------------------------------------------------------- AEP / source resolver
def _fp_profile():
    return {"schema_version": "web-technology-observation-v5", "mode": "fingerprinting",
            "target": {"target_type": "URL", "target_value": TARGET},
            "technology_findings": [{"technology": "Angular", "confidence_level": "medium",
                                     "evidence_strength_score": 65}],
            "observations": [], "surface_candidates": []}


def _record(profile_id, observation, seal, target=TARGET):
    return {"target": {"target_type": "URL", "target_value": target}, "profile_id": profile_id,
            "integrity": {"algorithm": "SHA-256", "canonical_sha256": seal},
            "result": {"status": "SUCCEEDED", "observation": observation}}


def _db(records):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE wpt_stage6_results (record_json TEXT, stored_at TEXT)")
    for i, rec in enumerate(records):
        conn.execute("INSERT INTO wpt_stage6_results VALUES (?,?)", (json.dumps(rec), f"2026-12-30T00:0{i}:00Z"))
    return conn


class TestAep:
    def test_resolver_includes_discovery_only_with_observed_version(self, discovery):
        recs = [_record("wpt.fingerprinting.v1", _fp_profile(), "a" * 64),
                _record("wpt.bounded-surface-discovery.v1", discovery, "b" * 64)]
        roles = [s["role"] for s in resolve_profile_sources(TARGET, connection=_db(recs), verify=lambda r: True)]
        assert roles == ["FINGERPRINTING", "DISCOVERY"]
        plain = copy.deepcopy(discovery)
        plain.pop("technology_versions")
        recs[1] = _record("wpt.bounded-surface-discovery.v1", plain, "b" * 64)
        roles = [s["role"] for s in resolve_profile_sources(TARGET, connection=_db(recs), verify=lambda r: True)]
        assert roles == ["FINGERPRINTING"]

    def test_resolver_drops_discovery_without_technology_profile(self, discovery):
        recs = [_record("wpt.bounded-surface-discovery.v1", discovery, "b" * 64)]
        assert resolve_profile_sources(TARGET, connection=_db(recs), verify=lambda r: True) == []

    def test_aep_takes_bundle_version_and_derives_cpe(self, discovery):
        aep = build_asset_evidence_package([
            {"role": "FINGERPRINTING", "profile": _fp_profile(), "evidence_ref": "a" * 64},
            {"role": "DISCOVERY", "profile": discovery, "evidence_ref": "b" * 64}])
        assert verify_asset_evidence_package(aep)
        assert aep["versions"] == [{"product": "Angular", "version": "17.3.12", "provenance": [
            {"role": "DISCOVERY", "source_ref": "b" * 64, "method": "js_bundle:js.angular.ngversion_ref"}]}]
        assert aep["cpe_candidates"] == [{"cpe23_uri": "cpe:2.3:a:angular:angular:17.3.12:*:*:*:*:*:*:*"}]

    def test_ambiguous_bundle_never_becomes_a_version(self, discovery):
        amb = copy.deepcopy(discovery)
        amb["technology_versions"][0].update(status="AMBIGUOUS", version="", candidates=["17.3.10", "17.3.12"])
        aep = build_asset_evidence_package([
            {"role": "FINGERPRINTING", "profile": _fp_profile(), "evidence_ref": "a" * 64},
            {"role": "DISCOVERY", "profile": amb, "evidence_ref": "b" * 64}])
        assert aep["versions"] == [] and aep["cpe_candidates"] == []

    def test_fp_only_package_unchanged_by_av(self):
        a = build_asset_evidence_package([{"role": "FINGERPRINTING", "profile": _fp_profile(), "evidence_ref": "a" * 64}])
        b = build_asset_evidence_package([{"role": "FINGERPRINTING", "profile": _fp_profile(), "evidence_ref": "a" * 64}])
        assert a == b and a["versions"] == []
        assert all(s["role"] != "DISCOVERY" for s in a["provenance_binding"]["sources"])

    def test_discovery_binding_fail_closed(self, discovery):
        with pytest.raises(AssetEvidenceBindingError):
            build_asset_evidence_package([{"role": "DISCOVERY", "profile": discovery, "evidence_ref": "b" * 64}])
        other = copy.deepcopy(discovery)
        other["target"] = "http://127.0.0.1:4000"
        with pytest.raises(AssetEvidenceBindingError):
            build_asset_evidence_package([
                {"role": "FINGERPRINTING", "profile": _fp_profile(), "evidence_ref": "a" * 64},
                {"role": "DISCOVERY", "profile": other, "evidence_ref": "b" * 64}])


# --------------------------------------------------------------------------- AV-4 Stage-5.4
class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _vulndesk(patched_version=None):
    """Fake VulnDesk resolve-cpe: product-only -> 3 CVEs; versioned -> in-range subset."""
    calls = []

    def opener(request, timeout=None):
        payload = json.loads(request.data.decode("utf-8"))["cpe_candidates"][0]
        calls.append(payload)
        uri = payload.get("cpe23_uri", "")
        if uri.startswith("cpe:2.3:a:angular:angular:") and uri.split(":")[5] not in ("*", ""):
            version = uri.split(":")[5]
            rows = [] if version == patched_version else [{"cve_id": "CVE-2026-0001", "cpe23_uri": uri,
                                                            "official_cpe23_uri": uri, "severity": "HIGH"}]
        elif payload.get("product") == "angular":
            rows = [{"cve_id": f"CVE-2026-000{i}", "severity": "MEDIUM"} for i in (1, 2, 3)]
        else:
            rows = []
        return _Resp(json.dumps({"results": rows}).encode("utf-8"))
    return opener, calls


def _enum_run(version=None):
    asset = {"technologies": [{"technology": "Angular"}], "versions": [], "cpe_candidates": []}
    if version:
        asset["versions"] = [{"product": "Angular", "version": version}]
        asset["cpe_candidates"] = [{"cpe23_uri": f"cpe:2.3:a:angular:angular:{version}:*:*:*:*:*:*:*"}]
    return {"output": {"enumerated_assets": [asset]}}


class TestStage54VersionAnchored:
    gate = STAGE_5_4_VERSION_ANCHORED_ACCEPTANCE

    def test_unversioned_keeps_product_level_fallback(self):
        opener, _ = _vulndesk()
        items = cti.build_knowledge_items(_enum_run(), opener=opener, with_attack_chain=False)
        assert len(items) == 3

    def test_versioned_in_range_only(self):
        opener, calls = _vulndesk()
        items = cti.build_knowledge_items(_enum_run("17.3.12"), opener=opener, with_attack_chain=False)
        assert len(items) == 1
        assert not any(c.get("product") == "angular" for c in calls)  # fallback never queried

    def test_patched_version_yields_zero_not_every_cve(self):
        opener, calls = _vulndesk(patched_version="21.2.20")
        items = cti.build_knowledge_items(_enum_run("21.2.20"), opener=opener, with_attack_chain=False)
        assert items == []
        assert not any(c.get("product") == "angular" for c in calls)

    def test_end_to_end_discovery_to_knowledge(self, discovery):
        aep = build_asset_evidence_package([
            {"role": "FINGERPRINTING", "profile": _fp_profile(), "evidence_ref": "a" * 64},
            {"role": "DISCOVERY", "profile": discovery, "evidence_ref": "b" * 64}])
        run = enrich_enumeration_run({"output": {"enumerated_assets": [
            {"technologies": [{"technology": "Angular"}], "versions": [], "cpe_candidates": []}]}}, aep)
        opener, calls = _vulndesk()
        items = cti.build_knowledge_items(run, opener=opener, with_attack_chain=False)
        assert len(items) == 1
        assert calls[0]["cpe23_uri"] == "cpe:2.3:a:angular:angular:17.3.12:*:*:*:*:*:*:*"
