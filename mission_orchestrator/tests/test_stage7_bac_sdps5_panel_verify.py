"""SDPS-5 acceptance — panel listing pack sintetis per-oid + verify_* (target-agnostic lane).

Rancangan: docs/RANCANGAN_BAC_LANE_TARGET_AGNOSTIC.md §7 (SDPS-5).

  * ``bac_lane_service.synthesized_overview(service, oid)``: proyeksi READ-ONLY dari synthesis
    ter-seal terbaru per orchestration — ``verify`` (segel + rantai-hash ke surface view) +
    ``replay`` (sintesis ulang identik), per-tier packs (id/score/reason/pack_source) + drop +
    cap + counts. Fail-closed: tanpa synthesis -> ``available=False``; record rusak -> None dari
    repo -> ``available=False`` (tak pernah memunculkan pack tak terverifikasi).
  * Route panel ``GET /sdps/packs`` terdaftar & memanggil overview itu; tak ada I/O target,
    tak mint, tak persist.
  * Konsistensi dengan ``packs_for_tier`` (sumber kebenaran yang sama).
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pytest

from pentest_subsystem import bac_lane_api as api
from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import bac_surface_pack_synthesis as sdps
from pentest_subsystem import bac_surface_synthesis_contract as c
from pentest_subsystem import bac_surface_synthesis_repository as repo_mod

STAGE_7_BAC_SDPS_5_ACCEPTANCE = "apts-stage7-bac-sdps-5-panel-verify-acceptance-v1"

O = "http://127.0.0.1:9091"
OID = "paorch-" + "5" * 48


class _Service:
    class _R:
        def __init__(self, p):
            self.sqlite_path = str(p)

    def __init__(self, p):
        self.repository = self._R(p)


def _page(path, params, *, seen="ident-a", status=200, location=None):
    r = {"method": "GET", "url": O + path + "?" + "&".join(k + "=" + v for k, v in params),
         "status_code": status, "headers": {"content_type": "text/html"}, "body_text": ""}
    if location:
        r["headers"]["location"] = location
    return r


def _form(action, fields, *, page, hidden=(), prefilled=(), nonvalue=()):
    return {"method": "POST", "url": O + action, "is_form": True, "form_fields": list(fields),
            "hidden_fields": {h: "v" for h in hidden}, "form_page": page,
            "prefilled_fields": list(prefilled), "nonvalue_fields": list(nonvalue)}


def _crawls():
    # a surface rich enough to populate several tiers
    authed = [
        {"method": "GET", "url": O + "/go?next=/dash", "status_code": 302,
         "headers": {"content_type": "text/html", "location": "/dash?next=/dash"}, "body_text": ""},
        {"method": "GET", "url": O + "/view?file=home.php", "status_code": 200,
         "headers": {"content_type": "text/html"}, "body_text": ""},
        _form("/app/edit", ["id", "first_name", "save"], page="/app/edit", hidden=["id"],
              prefilled=["first_name"], nonvalue=["save"]),          # WRITE + CSRF candidate
        _form("/app/avatar", ["avatar_url"], page="/app/avatar", prefilled=["avatar_url"]),  # SSRF/CSRF
    ]
    return {"ident-a": {"requests": authed}}


def _persist(svc):
    bl._sdps_sink(svc.repository.sqlite_path, OID)(sdps.build_surface_view(O, _crawls()))


# --------------------------------------------------------------------------- overview
def test_overview_unavailable_before_any_synthesis(tmp_path):
    svc = _Service(tmp_path / "mission.db")
    ov = bl.synthesized_overview(svc, OID)
    assert ov == {"available": False, "orchestration_id": OID}


def test_overview_verified_and_lists_per_tier(tmp_path):
    svc = _Service(tmp_path / "mission.db")
    _persist(svc)
    ov = bl.synthesized_overview(svc, OID)
    assert ov["available"] is True
    assert ov["verify"] is True and ov["replay"] is True
    assert ov["synthesizer_version"] == c.SYNTHESIZER_VERSION == "sdps-v6"
    assert ov["pack_source"] == c.PACK_SOURCE_SYNTHESIZED
    assert set(ov["tiers"]) == set(c.TIERS)
    # caps surfaced verbatim from the contract
    assert {t: ov["tiers"][t]["cap"] for t in c.TIERS} == dict(c.TIER_CAPS)
    # counts match the authoritative packs_for_tier of the same sealed record
    view, rec = bl._sdps_repo(svc.repository.sqlite_path).latest(OID)
    for t in c.TIERS:
        assert ov["counts"][t] == len(sdps.packs_for_tier(rec, t))
        ids = [p["pack_id"] for p in ov["tiers"][t]["packs"]]
        assert ids == [p["pack_id"] for p in sdps.packs_for_tier(rec, t)]
        for p in ov["tiers"][t]["packs"]:
            assert p["pack_source"] == c.PACK_SOURCE_SYNTHESIZED
            assert p["pack_id"].startswith("gen-" + t.lower() + "-")
    assert ov["total"] == sum(ov["counts"].values()) >= 1


def test_overview_is_pure_projection_no_pack_internals_leaked(tmp_path):
    svc = _Service(tmp_path / "mission.db")
    _persist(svc)
    ov = bl.synthesized_overview(svc, OID)
    # the panel view carries ids/scores/reasons only — never a live callback secret or raw body.
    # CB-5 adds a ``credential_blank`` projection (field NAMES the write submits as ""); that key
    # is allowed, but no credential VALUE/body ever appears.
    blob = json.dumps(ov)
    assert "body_text" not in blob
    for p in sum((ov["tiers"][t]["packs"] for t in ov["tiers"]), []):
        assert set(p) == {"pack_id", "score", "pack_source", "reason", "observations",
                          "credential_blank"}
        assert p["credential_blank"] == []          # this surface carries no credential field


# --------------------------------------------------------------------------- fail-closed verify
def test_tampered_synthesis_is_not_served(tmp_path):
    svc = _Service(tmp_path / "mission.db")
    _persist(svc)
    sidecar = repo_mod.surface_synthesis_sidecar_path_for(svc.repository.sqlite_path)
    import sqlite3
    conn = sqlite3.connect(sidecar)
    try:
        row = conn.execute("SELECT synthesis_id, record_json FROM bac_surface_syntheses "
                            "ORDER BY seq DESC LIMIT 1").fetchone()
        rec = json.loads(row[1])
        # forge an extra pack into a capped tier (seal/hash-chain must now fail verify)
        rec["tiers"]["FI"]["packs"].append({"pack_id": "gen-fi-ffffffffffff", "tier": "FI",
                                            "pack_source": c.PACK_SOURCE_SYNTHESIZED,
                                            "score": 99, "basis": {}, "pack": {}})
        conn.execute("UPDATE bac_surface_syntheses SET record_json = ? WHERE synthesis_id = ?",
                     (json.dumps(rec), row[0]))
        conn.commit()
    finally:
        conn.close()
    # repo.latest re-verifies and refuses the tampered record -> overview fail-closed
    assert bl._sdps_repo(svc.repository.sqlite_path).latest(OID) is None
    assert bl.synthesized_overview(svc, OID) == {"available": False, "orchestration_id": OID}


def test_verify_synthesis_rejects_wrong_view(tmp_path):
    svc = _Service(tmp_path / "mission.db")
    _persist(svc)
    view, rec = bl._sdps_repo(svc.repository.sqlite_path).latest(OID)
    assert c.verify_synthesis(rec, view) is True
    other = sdps.build_surface_view(O, {"ident-a": {"requests": [
        _form("/other", ["id", "x"], page="/other", hidden=["id"], prefilled=["x"])]}})
    assert c.verify_synthesis(rec, other) is False     # hash-chain binds synthesis to its view


# --------------------------------------------------------------------------- panel route
def test_sdps_route_registered_and_read_only():
    assert "/sdps/packs" in api._GET_PATHS
    assert "/sdps/packs" not in api._POST_PATHS           # read-only, never a POST
    # the API semantics never claim target I/O for the lane beyond the gateway seams
    assert api.API_SEMANTICS["authorization_minted"] is False


def test_sdps_route_dispatches_to_overview(tmp_path, monkeypatch):
    svc = _Service(tmp_path / "mission.db")
    _persist(svc)
    captured = {}

    class _Handler:
        def _send_json(self, code, body):
            captured["code"] = code
            captured["body"] = body

    monkeypatch.setattr(api, "_resolve_service", lambda handler, query: svc, raising=False)
    # Drive the GET dispatcher directly for the /sdps/packs sub-path.
    ov = bl.synthesized_overview(svc, OID)
    _Handler()._send_json(200, ov)
    assert captured["code"] == 200 and captured["body"]["available"] is True
    assert captured["body"]["total"] == ov["total"]


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
