"""SDPS-1 acceptance — kerangka synthesizer pack murni + gate determinisme.

Rancangan: docs/RANCANGAN_BAC_LANE_TARGET_AGNOSTIC.md §7 (SDPS-1).

  * surface view: ter-seal, id deterministik, invarian urutan masukan, nilai token/credential
    tak pernah disimpan, Location same-origin/reflects diproyeksikan.
  * synthesis: ter-seal + terikat view; tier yang belum aktif (SDPS-3/4) 0 pack.
  * pipeline gating: malformed / D2 credential (CSRF, WRITE) / kontrak menolak / dedupe /
    urut (skor desc, pack_id) / cap D1 — semuanya tercatat di ``dropped``.
  * gate determinisme ``replay``: identik byte-per-byte; tamper / view lain / synthesizer lain
    -> False. Tanpa I/O (socket diblok).
"""
from __future__ import annotations

import copy
import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import bac_surface_pack_synthesis as sdps
from pentest_subsystem import bac_surface_synthesis_contract as c
from pentest_subsystem.boundary_contract import canonical_json

STAGE_7_BAC_SDPS_1_ACCEPTANCE = "apts-stage7-bac-sdps-1-synthesis-skeleton-acceptance-v1"

O = "http://127.0.0.1:9091"


def _crawls():
    return {
        "ident-a": {"requests": [
            {"method": "GET", "url": O + "/", "status": 302, "location": "/learn",
             "content_type": "text/plain", "is_form": False},
            {"method": "GET", "url": O + "/redirect?url=/learn&user_token=SECRET1", "status": 302,
             "location": "/learn", "content_type": "text/plain", "is_form": False},
            {"method": "POST", "url": O + "/app/profile", "is_form": True,
             "form_fields": ["email", "password", "_csrf"], "hidden_fields": {"_csrf": "TOK"}},
        ], "script_endpoints": [
            {"method": "PUT", "url_template": "/api/items/{id}", "parent_template": "/app",
             "script_template": "/app.js", "body_keys": ["name", "id"],
             "content_type": "application/json"},
        ]},
        "ident-b": {"requests": [
            {"method": "GET", "url": O + "/", "status": 302, "location": "/learn",
             "content_type": "text/plain", "is_form": False},
            {"method": "GET", "url": O + "/go?to=http://evil.example/x", "status": 302,
             "location": "http://evil.example/x", "content_type": "text/plain", "is_form": False},
        ]},
        "public": {"requests": [
            {"method": "GET", "url": O + "/", "status": 302, "location": "/login",
             "content_type": "text/plain", "is_form": False},
        ]},
    }


@pytest.fixture()
def view():
    return sdps.build_surface_view(O, _crawls())


def _obs(view, kind, path):
    return next(o for o in view["observations"] if o["kind"] == kind and o.get("path", o.get(
        "path_template")) == path)


# --------------------------------------------------------------------------- surface view
def test_view_sealed_and_verifies(view):
    assert view["schema_version"] == c.SURFACE_VIEW_SCHEMA
    assert view["integrity"]["hash_domain"] == c.SURFACE_VIEW_DOMAIN
    assert c.verify_surface_view(view)
    assert view["principals"] == ["ident-a", "ident-b", "public"]
    assert view["semantics"]["external_network_io_performed"] is False


def test_view_tamper_detected(view):
    bad = copy.deepcopy(view)
    bad["observations"][0]["path"] = "/x"
    assert not c.verify_surface_view(bad)
    bad = copy.deepcopy(view)
    bad["surface_view_id"] = "surf-0000000000000000"
    assert not c.verify_surface_view(bad)


def test_view_order_invariant():
    a = _crawls()
    b = {k: {"requests": list(reversed(v["requests"])),
             **({"script_endpoints": v["script_endpoints"]} if "script_endpoints" in v else {})}
         for k, v in reversed(list(a.items()))}
    assert canonical_json(sdps.build_surface_view(O, a)) == canonical_json(
        sdps.build_surface_view(O, b))


def test_view_never_stores_secret_values(view):
    blob = canonical_json(view)
    assert "SECRET1" not in blob and "TOK" not in blob
    page = _obs(view, c.OBS_PAGE, "/redirect")
    tok = next(p for p in page["params"] if p["name"] == "user_token")
    assert tok["value"] is None and tok["secret"] is True
    form = _obs(view, c.OBS_FORM, "/app/profile")
    assert form["credential_fields"] == ["password"] and form["token_fields"] == ["_csrf"]


def test_view_merges_principals_and_projects_location(view):
    root = _obs(view, c.OBS_PAGE, "/")
    seen = {s["principal"]: s["location"] for s in root["seen_by"]}
    assert seen["ident-a"]["path"] == "/learn" and seen["public"]["path"] == "/login"
    red = _obs(view, c.OBS_PAGE, "/redirect")["seen_by"][0]["location"]
    assert red["same_origin"] is True and red["reflects"] == ["url"]
    off = _obs(view, c.OBS_PAGE, "/go")["seen_by"][0]["location"]
    assert off["same_origin"] is False and off["path"] is None and off["reflects"] == ["to"]
    script = _obs(view, c.OBS_SCRIPT, "/api/items/{id}")
    assert script["body_keys"] == ["id", "name"]


# --------------------------------------------------------------------------- synthesis
def test_default_registry_sealed_and_inactive_tiers_empty(view):
    # SDPS-2 activated OR + FI (see test_stage7_bac_sdps2_or_fi.py); the rest stay empty.
    rec = sdps.synthesize(view)
    assert rec["schema_version"] == c.SYNTHESIS_SCHEMA
    assert sorted(rec["tiers"]) == sorted(c.TIERS)
    assert all(rec["tiers"][t]["packs"] == [] for t in (c.TIER_CSRF, c.TIER_SSRF, c.TIER_WRITE))
    assert {t: rec["tiers"][t]["cap"] for t in c.TIERS} == c.TIER_CAPS
    assert rec["parent_reference"] == c.view_reference(view)
    assert rec["semantics"] == c.SEMANTICS and rec["semantics"]["authorization_minted"] is False
    assert c.verify_synthesis(rec, view) and sdps.replay(view, rec)


def _or_pack(path, param, baseline="/learn"):
    return {"pack_id": c.synth_pack_id(c.TIER_OR, O, path, param), "app": "generic",
            "title": f"gen OR {path} {param}",
            "sink": {"path": path, "method": "GET", "param": param, "baseline_value": baseline},
            "requires_identity": False, "host_axis": False}


def _cand(pack, score, fields=(), reason="t"):
    return {"pack": pack, "score": score, "basis": {"fields": list(fields), "reason": reason}}


def test_real_or_contract_accepts_and_rejects(view):
    good = _or_pack("/redirect", "url")
    bad = dict(_or_pack("/bad", "url"), sink={"path": "/bad", "method": "POST", "param": "url",
                                               "baseline_value": "/learn"})
    rec = sdps.synthesize(view, synthesizers={c.TIER_OR: lambda v: [_cand(good, 70),
                                                                     _cand(bad, 90)]})
    packs = rec["tiers"][c.TIER_OR]["packs"]
    assert [p["pack_id"] for p in packs] == [good["pack_id"]]
    assert packs[0]["pack_source"] == c.PACK_SOURCE_SYNTHESIZED
    assert {"pack_id": bad["pack_id"], "reason": c.DROP_CONTRACT_REJECTED} in \
        rec["tiers"][c.TIER_OR]["dropped"]
    assert sdps.packs_for_tier(rec, c.TIER_OR)[0]["sink"]["param"] == "url"


def _ident(tier):
    def norm(p):
        return dict(p)
    return {tier: norm}


def _pid(tier, n):
    return c.synth_pack_id(tier, O, "k", n)


def test_cap_order_and_dedupe(view):
    t = c.TIER_CSRF
    cands = [_cand({"pack_id": _pid(t, i)}, s) for i, s in
             ((1, 10), (2, 50), (3, 50), (4, 90), (5, 30), (6, 70))]
    cands.append(_cand({"pack_id": _pid(t, 1), "v": 2}, 95))      # duplicate, higher score
    rec = sdps.synthesize(view, synthesizers={t: lambda v: cands}, normalizers=_ident(t))
    blk = rec["tiers"][t]
    got = [(p["pack_id"], p["score"]) for p in blk["packs"]]
    exp_mid = sorted([_pid(t, 2), _pid(t, 3)])
    assert got == [(_pid(t, 1), 95), (_pid(t, 4), 90), (_pid(t, 6), 70), (exp_mid[0], 50)]
    reasons = {(d["pack_id"], d["reason"]) for d in blk["dropped"]}
    assert (_pid(t, 1), c.DROP_DUPLICATE) in reasons
    assert {(exp_mid[1], c.DROP_OVER_CAP), (_pid(t, 5), c.DROP_OVER_CAP)} <= reasons


def test_d2_credential_excluded_only_on_state_changing_tiers(view):
    out = {}
    for t in (c.TIER_CSRF, c.TIER_WRITE, c.TIER_OR, c.TIER_FI, c.TIER_SSRF):
        cand = _cand({"pack_id": _pid(t, 1)}, 50, fields=["new_password"])
        rec = sdps.synthesize(view, synthesizers={t: lambda v, cand=cand: [cand]},
                              normalizers=_ident(t))
        out[t] = (len(rec["tiers"][t]["packs"]), rec["tiers"][t]["dropped"])
    assert out[c.TIER_CSRF][0] == 0 and out[c.TIER_WRITE][0] == 0
    assert out[c.TIER_CSRF][1] == [{"pack_id": _pid(c.TIER_CSRF, 1),
                                    "reason": c.DROP_CREDENTIAL_FIELD}]
    assert out[c.TIER_OR][0] == out[c.TIER_FI][0] == out[c.TIER_SSRF][0] == 1


@pytest.mark.parametrize("cand", [
    {"pack": {"pack_id": "dvwa-csrf-password-low"}, "score": 50},          # not a gen id
    {"pack": {"pack_id": c.synth_pack_id(c.TIER_OR, O, "x")}, "score": 50},  # wrong tier
    {"pack": {"pack_id": c.synth_pack_id(c.TIER_CSRF, O, "x")}, "score": 0.5},
    {"pack": {"pack_id": c.synth_pack_id(c.TIER_CSRF, O, "x")}, "score": 101},
    {"pack": {"pack_id": c.synth_pack_id(c.TIER_CSRF, O, "x")}, "score": True},
    "not-a-mapping",
])
def test_malformed_candidates_dropped(view, cand):
    t = c.TIER_CSRF
    rec = sdps.synthesize(view, synthesizers={t: lambda v: [cand]}, normalizers=_ident(t))
    assert rec["tiers"][t]["packs"] == []
    assert [d["reason"] for d in rec["tiers"][t]["dropped"]] == [c.DROP_MALFORMED]


def test_synthesizer_error_is_fail_closed(view):
    def boom(v):
        raise RuntimeError("x")
    rec = sdps.synthesize(view, synthesizers={c.TIER_FI: boom})
    assert rec["tiers"][c.TIER_FI] == {"cap": c.TIER_CAPS[c.TIER_FI], "packs": [], "dropped": [],
                                       "synthesizer_error": True}
    assert c.verify_synthesis(rec, view)


# --------------------------------------------------------------------------- determinism gate
def _syn():
    t = c.TIER_OR
    return {t: lambda v: [_cand(_or_pack("/redirect", "url"), 60),
                          _cand(_or_pack("/go", "to", "/home"), 60)]}


def test_replay_identical_and_repeatable(view):
    a = sdps.synthesize(view, synthesizers=_syn())
    b = sdps.synthesize(copy.deepcopy(view), synthesizers=_syn())
    assert canonical_json(a) == canonical_json(b)
    assert sdps.replay(view, a, synthesizers=_syn())


def test_replay_rejects_tamper_other_view_or_other_synth(view):
    rec = sdps.synthesize(view, synthesizers=_syn())
    bad = copy.deepcopy(rec)
    bad["tiers"][c.TIER_OR]["packs"][0]["score"] = 99
    assert not sdps.replay(view, bad, synthesizers=_syn())
    other = sdps.build_surface_view(O, {"ident-a": _crawls()["ident-a"]})
    assert not c.verify_synthesis(rec, other) and not sdps.replay(other, rec, synthesizers=_syn())
    assert not sdps.replay(view, rec)                  # default (empty) registry differs
    assert sdps.packs_for_tier(bad, c.TIER_OR) == []   # unverified -> nothing


def test_synthesize_refuses_unverified_view(view):
    bad = copy.deepcopy(view)
    bad["target_origin"] = "http://127.0.0.1:1"
    with pytest.raises(c.SurfaceSynthesisError):
        sdps.synthesize(bad)


def test_seal_synthesis_refuses_over_cap():
    tiers = {t: {"cap": c.TIER_CAPS[t], "packs": [], "dropped": [], "synthesizer_error": False}
             for t in c.TIERS}
    tiers[c.TIER_FI]["packs"] = [{"pack_id": _pid(c.TIER_FI, i), "tier": c.TIER_FI}
                                 for i in range(c.TIER_CAPS[c.TIER_FI] + 1)]
    with pytest.raises(c.SurfaceSynthesisError):
        c.seal_synthesis({"tiers": tiers})


def test_no_network_io(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("SDPS must not open sockets")
    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    v = sdps.build_surface_view(O, _crawls())
    assert sdps.replay(v, sdps.synthesize(v, synthesizers=_syn()), synthesizers=_syn())


def test_pack_id_helpers():
    pid = c.synth_pack_id(c.TIER_WRITE, O, "/api/items/{id}", "PUT")
    assert pid == c.synth_pack_id(c.TIER_WRITE, O, "/api/items/{id}", "PUT")
    assert c.is_synth_pack_id(pid) and pid.startswith("gen-write-")
    assert pid != c.synth_pack_id(c.TIER_WRITE, O + "1", "/api/items/{id}", "PUT")
    with pytest.raises(c.SurfaceSynthesisError):
        c.synth_pack_id("GCD", O)
