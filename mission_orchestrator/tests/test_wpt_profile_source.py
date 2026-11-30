"""Option A resolver — mission-side WPT Stage-6 store -> AEP sources.

Hermetic: an in-memory wpt_stage6_results fixture. Covers role mapping, target
normalization, latest-per-role, exclusion of other targets / profile-less records,
fail-closed seal verification (real _verify_result), and composition with the AEP builder.
"""
from __future__ import annotations

import json
import sqlite3

import pytest

from pentest_subsystem.wpt_profile_source import resolve_profile_sources, normalize_target
from pentest_subsystem.asset_evidence_package import build_asset_evidence_package, verify_asset_evidence_package


def _profile(tech="Apache", server="Apache/2.4.58", mode="fingerprinting"):
    return {"schema_version": "web-technology-observation-v4", "mode": mode,
            "target": {"target_type": "URL", "target_value": "http://127.0.0.1//dvwa"},
            "technology_findings": [{"technology": tech, "confidence_level": "high",
                                     "evidence_strength_score": 8}],
            "observations": [{"url": "http://127.0.0.1//dvwa", "method": "GET", "status_code": 200,
                              "headers": {"server": server}, "cookie_names": ["PHPSESSID"]}],
            "surface_candidates": []}


def _record(target, mode, seal, *, profile=None):
    return {"target": {"target_type": "URL", "target_value": target},
            "profile_id": f"wpt.{mode}.v1",
            "integrity": {"algorithm": "SHA-256", "canonical_sha256": seal},
            "result": {"status": "SUCCEEDED", "observation": profile or _profile(mode=mode)}}


def _db(rows):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE wpt_stage6_results (record_json TEXT, stored_at TEXT)")
    for rec, stored_at in rows:
        conn.execute("INSERT INTO wpt_stage6_results VALUES (?,?)", (json.dumps(rec), stored_at))
    return conn


_T = "http://127.0.0.1:80//dvwa/"  # :80 + trailing slash -> normalizes to http://127.0.0.1//dvwa


def test_normalize_drops_default_port_and_trailing_slash():
    assert normalize_target(_T) == "http://127.0.0.1//dvwa"
    assert normalize_target({"target_value": "https://h:443/x/"}) == "https://h/x"
    assert normalize_target("http://127.0.0.1:3000") == "http://127.0.0.1:3000"


def test_resolves_both_roles_latest_per_role():
    conn = _db([
        (_record("http://127.0.0.1//dvwa", "fingerprinting", "fp-old", profile=_profile(tech="OldApache")), "2026-01-01"),
        (_record("http://127.0.0.1//dvwa", "fingerprinting", "fp-new", profile=_profile(tech="Apache")), "2026-01-02"),
        (_record("http://127.0.0.1//dvwa", "enumeration", "enum-1"), "2026-01-03"),
        (_record("http://127.0.0.1:3000", "fingerprinting", "other"), "2026-01-04"),  # different target
        ({"target": {"target_value": "http://127.0.0.1//dvwa"}, "profile_id": "wpt.fingerprinting.v1",
          "integrity": {"canonical_sha256": "x"}, "result": {"status": "SUCCEEDED"}}, "2026-01-05"),  # no profile
    ])
    sources = resolve_profile_sources(_T, connection=conn, verify=lambda rec: True)
    roles = [s["role"] for s in sources]
    assert roles == ["FINGERPRINTING", "ENUMERATION"]
    fp = next(s for s in sources if s["role"] == "FINGERPRINTING")
    assert fp["evidence_ref"] == "fp-new"  # latest wins
    assert fp["profile"]["technology_findings"][0]["technology"] == "Apache"
    # Composes with the AEP builder (binding via evidence_ref).
    aep = build_asset_evidence_package(sources)
    assert verify_asset_evidence_package(aep)
    assert "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*" in {c["cpe23_uri"] for c in aep["cpe_candidates"]}


def test_fail_closed_on_bad_seal():
    conn = _db([(_record("http://127.0.0.1//dvwa", "fingerprinting", "s"), "2026-01-01")])
    assert resolve_profile_sources(_T, connection=conn, verify=lambda rec: False) == []


def test_real_seal_verification_rejects_tampered():
    from execution_subsystem.wpt_intake_repository import _seal_result, _verify_result
    good = _seal_result({"target": {"target_value": "http://127.0.0.1//dvwa"},
                         "profile_id": "wpt.enumeration.v1",
                         "result": {"status": "SUCCEEDED", "observation": _profile(mode="enumeration")}})
    tampered = json.loads(json.dumps(good)); tampered["profile_id"] = "wpt.fingerprinting.v1"
    conn = _db([(good, "2026-01-01"), (tampered, "2026-01-02")])
    sources = resolve_profile_sources(_T, connection=conn, verify=_verify_result)
    assert [s["role"] for s in sources] == ["ENUMERATION"]  # tampered dropped, good kept


def test_bounded_enumeration_profile_id_maps_to_enumeration():
    # Real WPT enumeration stage6 records carry profile_id "wpt.bounded-enumeration.v1".
    conn = _db([
        (_record("http://127.0.0.1//dvwa", "fingerprinting", "fp"), "2026-01-01"),
        (_record("http://127.0.0.1//dvwa", "bounded-enumeration", "en"), "2026-01-02"),
    ])
    sources = resolve_profile_sources(_T, connection=conn, verify=lambda rec: True)
    assert [s["role"] for s in sources] == ["FINGERPRINTING", "ENUMERATION"]
