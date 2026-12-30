"""SDPS-3 acceptance — gen-csrf + gen-ssrf (OOB) dari permukaan crawl (target-agnostic lane).

Rancangan: docs/RANCANGAN_BAC_LANE_TARGET_AGNOSTIC.md §4.3, §4.4, §7 (SDPS-3).

  * crawler: form mencatat ``form_page`` + NAMA field ter-prefill / non-nilai (in-memory saja;
    record crawl ter-seal tak berubah); surface view naik ke v2.
  * gen-csrf: form POST terotentikasi dengan SATU field editable yang ter-prefill (state
    teramati, tak ada field lain yang bisa terhapus probe); form ber-token = kontrol negatif;
    destruktif / public-only / multi-field / tak ter-prefill -> tidak ada pack; D2 credential.
  * gen-ssrf: sama, field ber-nama URL; form ber-token dilewati; pack NATIVE ter-seal, varian
    Docker = proyeksi deterministik (lolos kontrak). Kontrak SSRF: probe FORM_FIELD aditif (pack
    v2), pack HTML_ATTR (Juice) byte-identik v1.
  * gateway e2e: pack SSRF sintetis -> CONFIRMED_SSRF via callback OOB loopback + restore.
  * lane: csrf_auto_plan / ssrf_auto_plan / request_csrf / request_ssrf memakai pack sintetis
    hanya tanpa preset; mode docker -> id ``-docker``; preset Juice tetap.
"""
from __future__ import annotations

import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pytest

import test_stage7_bac_gateway_read as gr
import test_stage7_bac_ssrf_probe as sp
from pentest_subsystem import authz_crawler as crawler
from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import bac_surface_pack_synthesis as sdps
from pentest_subsystem import bac_surface_synthesis_contract as c
from pentest_subsystem import csrf_probe_contract as cc
from pentest_subsystem import ssrf_probe_contract as sc
from pentest_subsystem import ssrf_probe_service as ss
from pentest_subsystem import ssrf_target_packs as stp
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_identity_provider import IdentityProvider, PUBLIC_SESSION_REF
from pentest_subsystem.authz_transport import RawLoopbackTransport

STAGE_7_BAC_SDPS_3_ACCEPTANCE = "apts-stage7-bac-sdps-3-csrf-ssrf-acceptance-v1"

O = "http://127.0.0.1:9091"
OID = "paorch-" + "3" * 48


def _form(action, fields, *, page, hidden=(), prefilled=(), nonvalue=(), method="POST"):
    return {"method": method, "url": O + action, "is_form": True, "form_fields": list(fields),
            "hidden_fields": {h: "v" for h in hidden}, "form_page": page,
            "prefilled_fields": list(prefilled), "nonvalue_fields": list(nonvalue)}


def _crawls():
    authed = [
        _form("/app/profile", ["username", "save"], page="/app/settings",
              prefilled=["username"], nonvalue=["save"]),                         # CSRF
        _form("/app/bio", ["bio", "_csrf"], page="/app/bio", hidden=["_csrf"],
              prefilled=["bio"]),                                                 # CSRF neg ctl
        _form("/app/two", ["first", "last"], page="/app/two",
              prefilled=["first", "last"]),                                       # multi-field
        _form("/app/notpre", ["nick"], page="/app/notpre"),                       # unobservable
        _form("/app/delete-account", ["reason"], page="/app/danger",
              prefilled=["reason"]),                                              # destructive
        _form("/app/mail", ["email", "password_hash"], page="/app/mail",
              hidden=["password_hash"], prefilled=["email"]),                     # D2
        _form("/app/avatar", ["avatar_url"], page="/app/avatar",
              prefilled=["avatar_url"]),                                          # SSRF
        _form("/app/hook", ["webhook", "csrf_token"], page="/app/hook",
              hidden=["csrf_token"], prefilled=["webhook"]),                      # SSRF w/ token
    ]
    return {"ident-a": {"requests": authed},
            PUBLIC_SESSION_REF: {"requests": [
                _form("/contact", ["message"], page="/contact", prefilled=["message"])]}}


def _rec():
    return sdps.synthesize(sdps.build_surface_view(O, _crawls()))


def _paths(rec, tier):
    return {p["pack"]["action"]["path"]: p for p in rec["tiers"][tier]["packs"]}


# --------------------------------------------------------------------------- crawler/view
def test_crawler_records_form_page_and_prefilled_names_not_sealed():
    html = ('<html><form method="post" action="/app/profile">'
            '<input name="username" value="alice"><input type="password" name="pw" value="x">'
            '<input type="hidden" name="_csrf" value="T"><input type="submit" name="save" '
            'value="Save"><input name="empty"></form></html>')

    def send(desc):
        return {"status_code": 200, "headers": {"content_type": "text/html"}, "body_text": html}
    res = crawler.crawl(send, [O + "/app/settings"], origin=O)
    form = next(r for r in res.requests if r["is_form"])
    assert form["form_page"] == "/app/settings"
    assert form["prefilled_fields"] == ["username"]          # not password / hidden / submit
    assert form["nonvalue_fields"] == ["save"]
    rec = res.crawl_record()
    assert "alice" not in sdps.canonical_json(rec)
    assert all(set(e) == {"method", "url_template", "status", "location_digest", "te_hashes",
                          "ids_observed_digest", "content_type"} for e in rec["entries"])


def test_view_is_v2_and_carries_form_shape_names_only():
    # CB-0 bumped the view to v3 (superset of v2's FORM shape); the v2 names stay.
    view = sdps.build_surface_view(O, _crawls())
    assert view["schema_version"] == c.SURFACE_VIEW_SCHEMA and c.verify_surface_view(view)
    prof = next(o for o in view["observations"] if o.get("path") == "/app/profile")
    assert prof["form_page"] == "/app/settings" and prof["prefilled_fields"] == ["username"]
    assert prof["nonvalue_fields"] == ["save"]
    assert c.SYNTHESIZER_VERSION == "sdps-v6"


# --------------------------------------------------------------------------- gen-csrf
def test_gen_csrf_selection():
    rec = _rec()
    got = _paths(rec, c.TIER_CSRF)
    # single-prefilled-field POST forms of an authenticated principal (avatar/hook URL forms
    # are CSRF candidates too: the canary is not a URL). Excluded: not pre-filled,
    # destructive, credential (D2), public-only. Since sdps-v6 (CSRF-MF) the all-prefilled
    # multi-field form /app/two is a candidate too (score 70, below single-field 80), so the
    # lowest-scored token negative control /app/hook drops OVER_TIER_CAP (cap 4).
    assert set(got) == {"/app/profile", "/app/bio", "/app/avatar", "/app/two"}
    two = got["/app/two"]["pack"]["action"]
    assert two["value_fields"] == ["first"] and two["carry_fields"] == ["last"]
    assert two["credential_blank_fields"] == []
    drops = {(d["reason"], d.get("observation", "")) for d in
             rec["tiers"][c.TIER_CSRF]["dropped"]}
    assert ("NOT_PREFILLED", "FORM POST /app/notpre") in drops
    assert ("NOT_STATE_CHANGING", "FORM POST /app/delete-account") in drops
    assert ("CREDENTIAL_FIELD_EXCLUDED", "") in drops          # /app/mail: hidden password_hash (D2)
    assert any(r == "OVER_TIER_CAP" for r, _ in drops)
    prof = got["/app/profile"]
    assert prof["score"] > got["/app/bio"]["score"]
    order = [p["pack"]["action"]["path"] for p in _rec()["tiers"][c.TIER_CSRF]["packs"]]
    assert set(order[:2]) == {"/app/profile", "/app/avatar"}       # no-token forms first
    p = prof["pack"]
    assert p == cc.normalize_pack(p)
    assert p["action"]["value_fields"] == ["username"] and p["action"]["token_field_regex"] == ""
    assert p["state_probe"] == {"kind": "FORM_FIELD", "path": "/app/settings", "field": "username"}
    assert p["form_page"] == "/app/settings" and p["value_is_secret"] is False
    neg = got["/app/bio"]["pack"]
    assert neg["action"]["token_field_regex"] == "^(_csrf)$"
    assert "TOKEN_PRESENT_NEGATIVE_CONTROL" in got["/app/bio"]["basis"]["reason"]


def test_gen_csrf_d2_drops_credential_forms():
    dropped = {d["pack_id"]: d["reason"] for d in _rec()["tiers"][c.TIER_CSRF]["dropped"]}
    pid = c.synth_pack_id(c.TIER_CSRF, O, "/app/mail", "email")
    assert dropped.get(pid) == c.DROP_CREDENTIAL_FIELD


# --------------------------------------------------------------------------- gen-ssrf
def test_gen_ssrf_selection_and_contract_v2():
    got = _paths(_rec(), c.TIER_SSRF)
    assert set(got) == {"/app/avatar"}                    # token form skipped, no others URL-like
    p = got["/app/avatar"]["pack"]
    assert p == sc.normalize_pack(p) and p["schema_version"] == sc.SSRF_PACK_SCHEMA_VERSION_V2
    assert p["state_probe"] == {"kind": "FORM_FIELD", "path": "/app/avatar", "field": "avatar_url"}
    assert p["oob"]["callback_host"] == "127.0.0.1" and p["impact"] == {}
    d = sdps.ssrf_docker_variant(p)
    assert d["pack_id"] == p["pack_id"] + "-docker"
    assert d["oob"]["callback_host"] == "host.docker.internal"
    assert {k: v for k, v in d.items() if k not in ("pack_id", "title", "oob")} == \
        {k: v for k, v in p.items() if k not in ("pack_id", "title", "oob")}
    assert c.ssrf_base_id(d["pack_id"]) == p["pack_id"] == c.ssrf_base_id(p["pack_id"])
    assert c.ssrf_base_id("juice-profile-image-url") is None


def test_ssrf_html_attr_presets_unchanged_v1():
    for docker in (False, True):
        p = sc.normalize_pack(stp.juice_pack(docker))
        assert p["schema_version"] == sc.SSRF_PACK_SCHEMA_VERSION
        assert set(p["state_probe"]) == {"kind", "path", "tag", "attr", "class_contains"}


def test_state_value_dispatch():
    html = '<form><input name="avatar_url" value="/img/a.png"></form><img class="x" src="/s.png">'
    assert ss.state_value(html, {"kind": "FORM_FIELD", "field": "avatar_url"}) == "/img/a.png"
    assert ss.state_value(html, {"kind": "HTML_ATTR", "tag": "img", "attr": "src",
                                 "class_contains": "x"}) == "/s.png"


def test_sdps3_deterministic_replay():
    v = sdps.build_surface_view(O, _crawls())
    a = sdps.synthesize(v)
    assert sdps.replay(v, a) and a["tiers"][c.TIER_WRITE]["packs"] == []


# --------------------------------------------------------------------------- gateway e2e
_SESS = {"SESS-SSRF-SDPS3": "alice"}


class _App(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _who(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == "sess":
                    return _SESS.get(v)
        return None

    def _send(self, code, body=b"", location=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == "/app/avatar" and self._who():
            v = self.server.avatar.replace('"', "&quot;")
            return self._send(200, ('<html><form method="post" action="/app/avatar">'
                                    f'<input name="avatar_url" value="{v}"></form></html>').encode())
        return self._send(404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode(),
                                             keep_blank_values=True).items()}
        if urlsplit(self.path).path == "/app/avatar" and self._who():
            url = form.get("avatar_url", "")
            if url.startswith("http://"):
                try:
                    with urlopen(url, timeout=2):  # noqa: S310 — fake loopback target
                        pass
                except Exception:  # noqa: BLE001
                    pass
            self.server.avatar = url
            return self._send(302, b"", "/app/avatar")
        return self._send(404)


def test_gateway_synthesized_ssrf_confirmed_and_restored(tmp_path):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    httpd.daemon_threads, httpd.avatar = True, "/img/default.png"
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        view = sdps.build_surface_view(origin, {"ident-a": {"requests": [
            {"method": "POST", "url": origin + "/app/avatar", "is_form": True,
             "form_fields": ["avatar_url"], "hidden_fields": {}, "form_page": "/app/avatar",
             "prefilled_fields": ["avatar_url"], "nonvalue_fields": []}]}})
        pack = sdps.packs_for_tier(sdps.synthesize(view), c.TIER_SSRF)[0]
        pack = sc.normalize_pack(dict(pack, oob=dict(pack["oob"], wait_s=2.0)))
        gw, broker, _prov, _id = sp._setup(tmp_path, origin)
        ident, cval = gr._identity(origin, "alice", "user", 1, "SESS-SSRF-SDPS3")
        vault = InMemoryVault()
        vault.put(ident["credential_ref"], {"session": {"carrier": "cookie", "name": "sess",
                                                        "value": cval}})
        tok = sp._token(broker, origin, pack["pack_id"])
        run = gw.run_ssrf_campaign(sp.OID, {"target_type": "URL", "target_value": origin},
                                   identity=ident, provider=IdentityProvider(
                                       vault, RawLoopbackTransport()),
                                   pack=pack, approval_token=tok, nonce="n1")
        assert run["classification"] == sc.CONFIRMED_SSRF, run
        assert httpd.avatar == "/img/default.png"            # original restored
        assert sc.verify_run(run)
    finally:
        httpd.shutdown()


# --------------------------------------------------------------------------- lane wiring
class _Repo:
    def __init__(self, path):
        self.sqlite_path = str(path)


class _Service:
    def __init__(self, path):
        self.repository = _Repo(path)


@pytest.fixture()
def svc(tmp_path):
    s = _Service(tmp_path / "pentest_subsystem.db")
    bl._sdps_sink(s.repository.sqlite_path, OID)(sdps.build_surface_view(O, _crawls()))
    return s


@pytest.fixture(autouse=True)
def _clear():
    bl._INFLIGHT.clear()
    yield
    bl._INFLIGHT.clear()


def test_csrf_auto_plan_fallback_only_without_preset(svc):
    plan = bl.csrf_auto_plan(svc, OID, preset_getter=lambda s, o: None)
    synth = [p["pack_id"] for p in bl.synthesized_packs(svc, OID, c.TIER_CSRF)]
    assert plan == {"preset": None, "preset_basis": "surface_synthesized", "packs": synth}
    juice = bl.csrf_auto_plan(svc, OID, preset_getter=lambda s, o: "juice")
    assert juice["packs"] == ["juice-profile-username"]


def test_ssrf_auto_plan_native_and_docker(svc, monkeypatch):
    monkeypatch.setattr(bl, "_resolve_campaign_target",
                        lambda s, o, f: {"target_type": "URL", "target_value": O})
    base = [p["pack_id"] for p in bl.synthesized_packs(svc, OID, c.TIER_SSRF)]
    nat = bl.ssrf_auto_plan(svc, OID, preset_getter=lambda s, o: None,
                            mode_getter=lambda origin: ("native", "t"))
    dock = bl.ssrf_auto_plan(svc, OID, preset_getter=lambda s, o: None,
                             mode_getter=lambda origin: ("docker", "t"))
    assert nat["packs"] == base and nat["preset_basis"] == "surface_synthesized"
    assert dock["packs"] == [b + "-docker" for b in base] and dock["callback_mode"] == "docker"
    juice = bl.ssrf_auto_plan(svc, OID, preset_getter=lambda s, o: "juice",
                              mode_getter=lambda origin: ("docker", "t"))
    assert juice["packs"] == ["juice-profile-image-url-docker"]


def test_fi_plan_basis_not_leaked_from_csrf_synthesis(svc):
    plan = bl.fi_auto_plan(svc, OID, preset_getter=lambda s, o: None)
    assert plan["applicable"] is False and plan["preset_basis"] is None


def test_synthesized_ssrf_pack_resolution(svc):
    base = bl.synthesized_packs(svc, OID, c.TIER_SSRF)[0]
    assert bl.synthesized_ssrf_pack(svc, OID, base["pack_id"]) == base
    d = bl.synthesized_ssrf_pack(svc, OID, base["pack_id"] + "-docker")
    assert d["oob"]["callback_host"] == "host.docker.internal"
    assert bl.synthesized_ssrf_pack(svc, OID, "gen-ssrf-000000000000-docker") is None
    assert bl.synthesized_ssrf_pack(svc, OID, "juice-profile-image-url") is None


def _ident():
    return {"identity_id": "ident-a", "label": "a", "role_rank": 1, "target_origin": O,
            "state": "APPROVED"}


@pytest.mark.parametrize("tier", ["CSRF", "SSRF"])
def test_request_resolves_synthesized_pack_and_mints_card(svc, monkeypatch, tier):
    monkeypatch.setattr(bl, "write_tier_allowed",
                        lambda origin, **k: {"allowed": True, "reason": None})
    launched = []
    pid = bl.synthesized_packs(svc, OID, tier)[0]["pack_id"]
    if tier == "SSRF":
        pid += "-docker"
    fn = bl.request_csrf if tier == "CSRF" else bl.request_ssrf
    out = fn(svc, OID, pack_id=pid, identity_id="ident-a", launcher=launched.append,
             identities_getter=lambda: [_ident()])
    assert str(out["bac_lane"]).startswith("AWAITING_L3"), out
    assert len(launched) == 1
    bl._INFLIGHT.clear()
    bad = fn(svc, OID, pack_id="gen-%s-000000000000" % tier.lower(), identity_id="ident-a",
             launcher=launched.append, identities_getter=lambda: [_ident()])
    assert bad["bac_lane"] == f"{tier}_UNKNOWN_PACK"
