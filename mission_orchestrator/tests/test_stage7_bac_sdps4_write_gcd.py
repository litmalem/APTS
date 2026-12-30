"""SDPS-4 acceptance — gen-write dari form HTML + GCD tanpa axis (target-agnostic lane).

Rancangan: docs/RANCANGAN_BAC_LANE_TARGET_AGNOSTIC.md §4.2, §4.7 (SDPS-4).

  * gen-write (``synth_write``): form POST terotentikasi dengan TEPAT SATU field id-like
    (``id`` / ``*_id`` / ``*Id``, hidden ataupun visible) + 1..8 field nilai ter-prefill non-
    rahasia, diamati lewat halaman form sendiri (``observe_format=html_form``). Seed memakai
    preset ``surface_form_write``; objek korban lintas-pemilik = pilihan OPERATOR
    (``extra.owner_ref``) — tanpa itu run tak mengaktuasi apa pun (fail-closed), jadi gen-write
    memberi jalur MANUAL, bukan auto lintas-pemilik tanpa pengawasan. D2 membuang form ber-field
    credential; aksi destruktif / dua id / public-only / tanpa-prefill dilewati.
  * observe HTML form: gateway ``_authz_observe`` membaca NILAI field dari halaman form
    (byte apa adanya, bukan body JSON); pack HTML_ATTR/JSON lama tak berubah.
  * e2e gateway: form-write sintetis lintas-pemilik -> CONFIRMED via proyeksi html_form +
    rollback COMPENSATE terverifikasi; kartu tak di-approve -> ZERO send.
  * GCD tanpa axis: app tak dikenal menempuh jalur campaign biasa (gcd_oracle V1..V5 +
    redirect_consistent), sweep axis HANYA untuk preset dikenal (DVWA); laporan GCD terbentuk
    dengan sweeps kosong + canary-write sintetis.
"""
from __future__ import annotations

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pytest

os.environ.setdefault("APTS_ALLOW_INMEMORY_VAULT", "1")

from pentest_subsystem import authz_matrix_contract as amc
from pentest_subsystem import authz_identity_contract as idc
from pentest_subsystem import bac_gcd_report as gr
from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import bac_surface_pack_synthesis as sdps
from pentest_subsystem import bac_surface_synthesis_contract as c
from pentest_subsystem import bac_write_spec_catalog as wsc
from pentest_subsystem import bac_write_synthesis as bws
from pentest_subsystem.active_exploit_contract import (
    ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION)
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.l3_approval_repository import L3ApprovalRepository, l3_sidecar_path_for
from pentest_subsystem.l3_approval_service import PersistentApprovalBroker

STAGE_7_BAC_SDPS_4_ACCEPTANCE = "apts-stage7-bac-sdps-4-write-gcd-acceptance-v1"

O = "http://127.0.0.1:9091"
OID = "paorch-" + "4" * 48


def _form(action, fields, *, page, hidden=(), prefilled=(), nonvalue=(), method="POST"):
    return {"method": method, "url": O + action, "is_form": True, "form_fields": list(fields),
            "hidden_fields": {h: "v" for h in hidden}, "form_page": page,
            "prefilled_fields": list(prefilled), "nonvalue_fields": list(nonvalue)}


def _crawls():
    authed = [
        _form("/app/edit", ["id", "first_name", "surname", "save"], page="/app/edit",
              hidden=["id"], prefilled=["first_name", "surname"], nonvalue=["save"]),   # WRITE
        _form("/app/pw", ["id", "password"], page="/app/pw", hidden=["id"],
              prefilled=["password"]),                                                  # no value field
        _form("/app/mail", ["id", "email", "api_key"], page="/app/mail", hidden=["id"],
              prefilled=["email", "api_key"]),                                          # D2 (credential)
        _form("/app/two-id", ["id", "user_id", "bio"], page="/app/two-id",
              hidden=["id", "user_id"], prefilled=["bio"]),                             # ambiguous ids
        _form("/app/delete-account", ["id", "reason"], page="/app/danger", hidden=["id"],
              prefilled=["reason"]),                                                    # destructive
        _form("/app/noid", ["nickname"], page="/app/noid", prefilled=["nickname"]),     # no id-field
        _form("/app/notpre", ["id", "label"], page="/app/notpre", hidden=["id"]),       # not prefilled
    ]
    return {"ident-a": {"requests": authed},
            "public": {"requests": [
                _form("/signup", ["id", "name"], page="/signup", hidden=["id"],
                      prefilled=["name"])]}}                                            # public-only


def _rec():
    return sdps.synthesize(sdps.build_surface_view(O, _crawls()))


# --------------------------------------------------------------------------- gen-write selection
def test_gen_write_selects_single_id_prefilled_form():
    w = _rec()["tiers"][c.TIER_WRITE]
    assert len(w["packs"]) == 1
    e = w["packs"][0]
    seed = e["pack"]
    assert e["pack_id"].startswith("gen-write-")
    assert seed["preset"] == "surface_form_write" and seed["owner_ref_field"] == "id"
    assert seed["observe_attributes"] == ["first_name", "surname"]
    assert seed["observe_format"] == "html_form" and seed["observe_path"] == "/app/edit"
    assert seed["owner_ref_page"] == "/app/edit" and seed["owner_ref_source"] == "id"
    assert seed["canary_fields"] == ["first_name", "surname"]
    assert seed["body_template"] == {"id": "{owner_ref}", "first_name": "aptscanary",
                                     "surname": "aptscanary"}
    assert seed["rollback_body_template"] == {"id": "{owner_ref}",
                                              "first_name": "{prev_first_name}",
                                              "surname": "{prev_surname}"}
    assert seed["extra"] == {}                        # victim is the operator's choice


def test_gen_write_exclusions():
    rec = _rec()
    chosen = {e["pack"]["write_path"] for e in rec["tiers"][c.TIER_WRITE]["packs"]}
    assert chosen == {"/app/edit"}                    # the only eligible form
    dropped = {d["reason"] for d in rec["tiers"][c.TIER_WRITE]["dropped"]}
    pid = c.synth_pack_id(c.TIER_WRITE, O, "/app/mail", "id")
    assert c.DROP_CREDENTIAL_FIELD in dropped
    assert any(d["pack_id"] == pid and d["reason"] == c.DROP_CREDENTIAL_FIELD
               for d in rec["tiers"][c.TIER_WRITE]["dropped"])


def test_gen_write_seed_builds_spec_and_probe():
    seed = _rec()["tiers"][c.TIER_WRITE]["packs"][0]["pack"]
    params = wsc.resolve_params(seed)
    spec = wsc.build_spec(params)
    assert wsc.technique(params) == wsc.TECHNIQUE_DIRECT
    assert spec["write"]["body_mode"] == "form" and spec["write"]["owner_ref_field"] == "id"
    assert spec["observe"]["format"] == "html_form"
    assert spec["observe"]["canary_fields"] == ["first_name", "surname"]
    assert spec["rollback"]["mode"] == bws.ROLLBACK_COMPENSATE
    _rec_req, probe = bws.synthesize_write_probe(
        spec, {"origin": O, "owner_ref": 1})
    p = probe({})
    assert p["format"] == "html_form" and p["url"] == O + "/app/edit"
    assert p["canary_fields"] == ["first_name", "surname"]


def test_sdps4_deterministic_replay_all_tiers_populated():
    v = sdps.build_surface_view(O, _crawls())
    a = sdps.synthesize(v)
    assert sdps.replay(v, a)
    assert c.SYNTHESIZER_VERSION == "sdps-v5"
    assert all(a["tiers"][t]["packs"] is not None for t in c.TIERS)


# --------------------------------------------------------------------------- gateway e2e
_SESS = {"SA": 1, "SB": 2}                   # session cookie -> user id


class _App(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _uid(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "sess":
                return _SESS.get(v)
        return None

    def _send(self, code, body=b"", ctype="text/html", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        if body:
            self.send_header("Content-Type", ctype)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/app/login.php":
            return self._send(200, b"<form><input name='tok' value='t'></form>")
        if path == "/app/edit":
            uid = self._uid()
            if uid is None:
                return self._send(403)
            r = self.server.users[uid]
            html = (f"<form method='post' action='/app/edit'>"
                    f"<input type='hidden' name='id' value='{uid}'>"
                    f"<input name='first_name' value=\"{r['first_name']}\">"
                    f"<input name='surname' value=\"{r['surname']}\">"
                    f"<input type='submit' name='save' value='Save'></form>")
            return self._send(200, html.encode())
        return self._send(404)

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        n = int(self.headers.get("Content-Length") or 0)
        raw = (self.rfile.read(n) if n else b"").decode()
        if path == "/app/login.php":
            label = {k: v[0] for k, v in parse_qs(raw).items()}.get("username", "")
            sess = {"userA": "SA", "userB": "SB"}.get(label, "SA")
            return self._send(302, b"", headers=[("Location", "/app/index"),
                                                 ("Set-Cookie", f"sess={sess}; Path=/")])
        if path == "/app/edit":
            if self._uid() is None:
                return self._send(403)
            form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
            uid = int(form.get("id"))                    # MISSING AC: trust the body id
            if uid in self.server.users:
                self.server.users[uid]["first_name"] = str(form.get("first_name"))
                self.server.users[uid]["surname"] = str(form.get("surname"))
                self.server.writes.append((uid, dict(form)))
            return self._send(200, b"<html>ok</html>")
        return self._send(404)


def _app():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    httpd.users = {1: {"first_name": "Alice", "surname": "Anderson"},
                   2: {"first_name": "Bob", "surname": "Brown"}}
    httpd.writes = []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}", httpd.server_address[1]


def _roe(port):
    return {"active_exploitation_allowed": True,
            "allowed_action_classes": [ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION],
            "allowed_http_methods": ["GET", "POST"],
            "allowed_auth_modes": ["SELF_REGISTERED_LAB_ACCOUNT"],
            "credential_usage_allowed": True,
            "target_allowlist": [f"127.0.0.1:{port}"], "environment": "LAB",
            "authz": {"max_requests_total": 600, "max_pages_per_identity": 60},
            "blast_radius": {"max_mutations": 50, "max_requests": 2000, "max_duration_s": 900}}


def _identity(origin, label):
    recipe = idc.normalize_auth_recipe(
        {"kind": "FORM_COOKIE", "login_page_url": origin + "/app/login.php",
         "login_post_url": origin + "/app/login.php", "username_field": "username",
         "password_field": "password", "csrf_field_regex": "tok",
         "session_cookie_names": ["sess"],
         "success_check": "not_redirect_to:" + origin + "/app/login.php"},
        target_origin=origin)
    iid = idc.identity_id(origin, label)
    return idc.seal_identity({
        "identity_id": iid, "label": label, "target_origin": origin, "role_label": "user",
        "role_rank": 1, "auth_recipe": recipe, "credential_kind": "FORM_COOKIE",
        "credential_ref": "apts-dmi-at/" + iid, "username_hint": label,
        "state": idc.STATE_APPROVED, "approval_id": "appr-x", "last_login_check": None,
        "expires_at": None})


def _idents_vault(origin):
    vault = InMemoryVault()
    idents = []
    for label in ("userA", "userB"):
        rec = _identity(origin, label)
        vault.put(rec["credential_ref"], {"username": label, "password": "pw"})
        idents.append(rec)
    return idents, vault


class _Service:
    class _R:
        def __init__(self, p):
            self.sqlite_path = str(p)

    def __init__(self, p):
        self.repository = self._R(p)


def _approve_all(mission_db, cards):
    broker = PersistentApprovalBroker(L3ApprovalRepository(l3_sidecar_path_for(mission_db)))
    for c_ in cards:
        broker.approve(c_["approval_id"], approver="human")


def _synth_write_seed(origin):
    crawls = {"ident-a": {"requests": [
        _form("/app/edit", ["id", "first_name", "surname", "save"], page="/app/edit",
              hidden=["id"], prefilled=["first_name", "surname"], nonvalue=["save"])]}}
    # rebuild on THIS origin so the pack_id/action target match the live server
    crawls2 = json.loads(json.dumps(crawls).replace(O, origin))
    rec = sdps.synthesize(sdps.build_surface_view(origin, crawls2))
    return sdps.packs_for_tier(rec, c.TIER_WRITE)[0]


def test_gateway_synthesized_form_write_confirmed_and_restored(tmp_path, monkeypatch):
    httpd, origin, port = _app()
    try:
        seed = dict(_synth_write_seed(origin))   # owner_ref_page -> each principal's own id
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
        idents, vault = _idents_vault(origin)
        monkeypatch.setattr(bl, "default_vault", lambda: vault)
        monkeypatch.setattr(bl, "_online_loop_active", lambda *a, **k: False)
        monkeypatch.setattr(bl, "_resolve_campaign_target",
                            lambda *a, **k: {"target_type": "URL", "target_value": origin})
        monkeypatch.setattr(bl, "_authenticated_identities", lambda *a, **k: list(idents))
        monkeypatch.setattr(bl, "maybe_server_auto_csrf", lambda *a, **k: None)
        monkeypatch.setattr(bl, "maybe_server_auto_ssrf", lambda *a, **k: None)
        monkeypatch.setattr(bl, "maybe_server_auto_fi", lambda *a, **k: None)
        svc = _Service(tmp_path / "mission.db")
        target = {"target_type": "URL", "target_value": origin}

        held = {}
        out = bl.auto_write(svc, OID, target, write_seed=seed,
                            launcher=lambda fn, *a: held.update(fn=fn, args=a))
        assert out["bac_lane"] == "RUNNING_WRITE_TIER", out
        assert httpd.writes == []                          # nothing before approval
        _approve_all(svc.repository.sqlite_path, out["cards"])
        res = held["fn"](*held["args"])
        assert res.get("status") == "COMPLETED", res
        assert res["summary"]["confirmed"] >= 1, res["summary"]
        assert httpd.writes, "a cross-owner write must have been sent"
        # reversible-first: EVERY row restored to its pre-write values (no canary left behind)
        assert httpd.users[1] == {"first_name": "Alice", "surname": "Anderson"}, httpd.users[1]
        assert httpd.users[2] == {"first_name": "Bob", "surname": "Brown"}, httpd.users[2]
        assert OID not in bl._INFLIGHT
    finally:
        httpd.shutdown()


def test_gateway_unapproved_form_write_blocks_zero_send(tmp_path, monkeypatch):
    httpd, origin, port = _app()
    try:
        seed = dict(_synth_write_seed(origin))
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
        idents, vault = _idents_vault(origin)
        monkeypatch.setattr(bl, "default_vault", lambda: vault)
        monkeypatch.setattr(bl, "_online_loop_active", lambda *a, **k: False)
        monkeypatch.setattr(bl, "_resolve_campaign_target",
                            lambda *a, **k: {"target_type": "URL", "target_value": origin})
        monkeypatch.setattr(bl, "_authenticated_identities", lambda *a, **k: list(idents))
        monkeypatch.setattr(bl, "maybe_server_auto_csrf", lambda *a, **k: None)
        monkeypatch.setattr(bl, "maybe_server_auto_ssrf", lambda *a, **k: None)
        monkeypatch.setattr(bl, "maybe_server_auto_fi", lambda *a, **k: None)
        svc = _Service(tmp_path / "mission.db")
        target = {"target_type": "URL", "target_value": origin}
        out = bl.auto_write(svc, OID, target, write_seed=seed,
                            launcher=lambda fn, *a: fn(*a), awaiter=lambda _b, _a: "PENDING")
        assert out["bac_lane"] == "RUNNING_WRITE_TIER", out
        assert httpd.writes == []
        assert httpd.users[1] == {"first_name": "Alice", "surname": "Anderson"}
    finally:
        httpd.shutdown()


# --------------------------------------------------------------------------- lane wiring
def test_synthesized_write_seed_resolution_and_owner_ref(tmp_path):
    svc = _Service(tmp_path / "mission.db")
    bl._sdps_sink(svc.repository.sqlite_path, OID)(sdps.build_surface_view(O, _crawls()))
    pid = bl.synthesized_packs(svc, OID, c.TIER_WRITE)[0]["pack_id"]
    seed = bl.synthesized_write_seed(svc, OID, pid, owner_ref=7)
    assert seed["preset"] == "surface_form_write" and seed["extra"]["owner_ref"] == 7
    bare = bl.synthesized_write_seed(svc, OID, pid)
    assert bare["extra"] == {}                          # no victim -> fail-closed at run time
    assert bl.synthesized_write_seed(svc, OID, "gen-write-000000000000") is None


def test_auto_write_preset_unchanged_and_generic_gating():
    # surface_form_write is GENERIC (any identified app) but still fail-closed for an unknown one.
    assert wsc.preset_applicable("surface_form_write", "juice") is True
    assert wsc.preset_applicable("surface_form_write", "dvwa") is True
    assert wsc.preset_applicable("surface_form_write", None) is False
    assert wsc.preset_applicable("surface_form_write", None, allow_unknown_app=True) is True
    # the AUTO server path still only maps recognised apps -> no unattended cross-owner write.
    assert bl._auto_write_preset_for_app(None) is None
    assert bl._auto_write_preset_for_app("unknown") is None


# --------------------------------------------------------------------------- GCD without axis
def test_gcd_axis_only_for_recognised_preset():
    assert set(bl._READ_AXIS_SWEEPS) == {"dvwa"}         # unknown app -> plain campaign + gcd_oracle


def _canary_cand(run_id):
    pair = {"u1": "A", "u2": "B", "relation": amc.RELATION_BOLA}
    cand = {"template": None, "method": "POST", "endpoint_template": "/app/edit",
            "mutation": amc.MUTATION_M1, "mutated_params": []}
    cid = amc.candidate_id(pair, cand)
    blk = {"version": amc.CANARY_VERSION, "fields": ["first_name"],
           "digest": amc.sha256_hex(["authz-canary-values", [("first_name", "aptsdeadbeef00")]])}
    core = {"pair": pair, "candidate": cand, "candidate_id": cid,
            "validators": [{"id": "V6", "result": amc.VERDICT_CONFIRMED, "metric": 1}],
            "verdict": amc.VERDICT_CONFIRMED, "rollback_status": amc.ROLLBACK_DONE_VERIFIED,
            "crawl_refs": [], "theta3": None, "theta5": None, "tags": [],
            "gcd": None, "params": {"canary": blk}}
    return amc.seal_candidate(core)


def test_gcd_report_without_axis_builds_from_synth_canary_write():
    run_id = "authzrun-" + "z" * 8
    rep = gr.build_gcd_report(OID, [], [(run_id, [_canary_cand(run_id)])], {})
    assert rep["sweeps"] == [] and rep["totals"]["sweeps"] == 0     # no axis
    assert rep["totals"]["canary_writes"] == 1
    assert rep["totals"]["canary_confirmed"] == 1
    assert rep["projection_only"] and not rep["verdicts_rewritten"]


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
