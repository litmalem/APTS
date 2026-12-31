"""AV-C — framework version from a statically imported chunk (live 2026-12-31).

Live Juice (Angular 22.1.1, rolldown): the Angular core lives in a chunk that
``main.js`` imports statically (not listed in the HTML) and writes the host pair as a
literal  [`ng-version`,`22.1.1`]. Round 1 therefore found nothing.

Acceptance gate: STAGE_5_4_VERSION_CHUNK_ACCEPTANCE
  * the literal ng-version pair is a strongest-rank signal (closed regex, no eval);
  * round 1 records <=4 same-origin STATIC imports (never dynamic lazy chunks,
    runtime/polyfill last) only when no version was OBSERVED;
  * round 2 plans those chunks first, scans them, and may carry the version;
  * the AEP resolver accepts the round-2 version; readiness waits for round 2.

Fixtures are synthetic (shape only, no copied bundle). Hermetic: no network.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from adapters import bundle_version_signatures as bvs
from adapters import surface_discovery_engine as eng
from adapters.surface_discovery_contract import validate_discovery
from pentest_subsystem.wpt_profile_source import resolve_profile_sources

STAGE_5_4_VERSION_CHUNK_ACCEPTANCE = "STAGE_5_4_VERSION_CHUNK_ACCEPTANCE"
FIX = Path(__file__).resolve().parent / "fixtures" / "bundle_version"
TARGET = "http://127.0.0.1:3000"


def js(name):
    return (FIX / name).read_text(encoding="utf-8")


def _ctx():
    enum_result = {"observations": [{"url": TARGET + "/", "status_code": 200,
                                     "script_sources": ["/main.js"]}]}
    return eng.derive_discovery_context(TARGET, "/", enum_result)


def _resp(item, body=""):
    return {"purpose": item["purpose"], "url": item["url"], "path": item["path"], "status_code": 200,
            "truncated": False, "body_sha256": "c" * 64, "body_bytes_observed": len(body) or 10,
            "content_type": "application/javascript" if item["purpose"] == "script" else "text/plain",
            "body_text": body}


def _round1(main_js):
    ctx = _ctx()
    resps = [_resp(i, main_js if i["purpose"] == "script" else "")
             for i in eng.plan_discovery_requests(TARGET, 1, ctx)]
    return ctx, eng.normalize_discovery(TARGET, 1, ctx, resps)


def _round2(ctx, r1, chunk_bodies):
    plan = eng.plan_discovery_requests(TARGET, 2, ctx, r1)
    resps = [_resp(i, chunk_bodies.get(i["path"], "var q=1;") if i["purpose"] == "script" else "")
             for i in plan]
    return plan, eng.normalize_discovery(TARGET, 2, ctx, resps, r1)


class TestLiteralSignature:
    def test_literal_pair_is_observed(self):
        e = bvs.decide([("/chunk-x.js", bvs.scan_bundle(js("angular_rolldown_literal.js")))])
        assert (e[0]["status"], e[0]["version"], e[0]["signal"]) == (
            "OBSERVED", "22.1.1", "js.angular.ngversion_literal")

    def test_literal_and_ref_disagreement_is_ambiguous(self):
        text = js("angular_rolldown_literal.js") + js("angular_esbuild.js")
        e = bvs.decide([("/a.js", bvs.scan_bundle(text))])
        assert e[0]["status"] == "AMBIGUOUS" and e[0]["version"] == ""


class TestImportExtraction:
    def test_static_only_relative_resolved_runtime_last(self):
        got = eng.extract_script_imports(js("rolldown_main_imports.js"), "/main.js")
        assert got == ["/chunk-BBBB.js", "/chunk-CCCC.js", "/rolldown-runtime-AAAA.js"]
        assert "/chunk-LAZY.js" not in got                      # dynamic import never followed

    def test_traversal_and_foreign_are_rejected(self):
        text = 'import"../../etc/x.js";import"https://evil.test/a.js";import"./ok.mjs";'
        assert eng.extract_script_imports(text, "/app/main.js") == ["/app/ok.mjs"]


class TestRoundChaining:
    def test_round1_records_imports_only_without_version(self):
        _, r1 = _round1(js("rolldown_main_imports.js"))
        assert validate_discovery(r1) == r1
        assert r1["script_imports"] == ["/chunk-BBBB.js", "/chunk-CCCC.js", "/rolldown-runtime-AAAA.js"]
        assert "technology_versions" not in r1
        _, r1v = _round1(js("rolldown_main_imports.js") + js("angular_rolldown_literal.js"))
        assert "script_imports" not in r1v and r1v["technology_versions"][0]["version"] == "22.1.1"

    def test_round2_fetches_chunks_first_and_reads_version(self):
        ctx, r1 = _round1(js("rolldown_main_imports.js"))
        plan, r2 = _round2(ctx, r1, {"/chunk-BBBB.js": js("angular_rolldown_literal.js")})
        assert [i["purpose"] for i in plan[:3]] == ["script"] * 3
        assert all(i["method"] == "GET" and not i["follow_redirects"] for i in plan)
        assert validate_discovery(r2) == r2
        tv = r2["technology_versions"][0]
        assert (tv["status"], tv["version"], tv["source_path"]) == ("OBSERVED", "22.1.1", "/chunk-BBBB.js")
        assert "ng-version" not in repr([s for s in r2["sources"]])   # bodies never escape

    def test_round2_cap_and_no_imports_keeps_shape(self):
        ctx, r1 = _round1("var nothing=1;")
        assert "script_imports" not in r1
        plan, r2 = _round2(ctx, r1, {})
        assert all(i["purpose"] == "verify" for i in plan) and len(plan) <= eng.MAX_D2_REQUESTS
        assert "technology_versions" not in r2

    @pytest.mark.parametrize("mutate", [
        lambda r: r.update(script_imports=["/main.js"]),            # already fetched
        lambda r: r.update(script_imports=["/a.css"]),
        lambda r: r.update(script_imports=["/a.js"] * 2),
        lambda r: r.update(script_imports=[f"/c{i}.js" for i in range(5)]),
        lambda r: r.update(script_imports=[]),
    ])
    def test_contract_rejects_bad_imports(self, mutate):
        _, r1 = _round1(js("rolldown_main_imports.js"))
        bad = copy.deepcopy(r1)
        mutate(bad)
        with pytest.raises(ValueError):
            validate_discovery(bad)


def test_resolver_accepts_round2_version():
    import json, sqlite3
    ctx, r1 = _round1(js("rolldown_main_imports.js"))
    _, r2 = _round2(ctx, r1, {"/chunk-BBBB.js": js("angular_rolldown_literal.js")})
    fp = {"schema_version": "web-technology-observation-v5", "mode": "fingerprinting",
          "target": {"target_type": "URL", "target_value": TARGET},
          "technology_findings": [{"technology": "Angular", "confidence_level": "medium",
                                   "evidence_strength_score": 65}], "observations": [], "surface_candidates": []}
    conn = sqlite3.connect(":memory:"); conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE wpt_stage6_results (record_json TEXT, stored_at TEXT)")
    for i, (pid, obs) in enumerate((("wpt.fingerprinting.v1", fp), ("wpt.bounded-surface-discovery.v1", r1),
                                    ("wpt.bounded-surface-discovery.v1", r2))):
        rec = {"target": {"target_type": "URL", "target_value": TARGET}, "profile_id": pid,
               "integrity": {"canonical_sha256": str(i) * 64}, "result": {"observation": obs}}
        conn.execute("INSERT INTO wpt_stage6_results VALUES (?,?)", (json.dumps(rec), f"2026-12-31T00:0{i}:00Z"))
    src = resolve_profile_sources(TARGET, connection=conn, verify=lambda r: True)
    disc = [s for s in src if s["role"] == "DISCOVERY"]
    assert len(disc) == 1 and disc[0]["profile"]["round"] == 2
    assert disc[0]["profile"]["technology_versions"][0]["version"] == "22.1.1"
