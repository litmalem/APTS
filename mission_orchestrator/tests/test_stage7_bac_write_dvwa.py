"""Stage 7 BAC Lane — WRITE tier DVWA "Authorisation Bypass" preset (missing-authorization).

The ``dvwa_authbypass_details`` preset drives a single-request owner-id write against DVWA's
``vulnerabilities/authbypass`` module, which performs NO caller authorization at low/medium/high:
``change_user_details.php`` UPDATEs any user's row, and ``get_user_data.php`` returns the whole
users array so V6 can observe the change. The preset forces ``security=low`` (DVWA's login page
otherwise seeds ``impossible``, under which the observe endpoint 403s a non-admin). This suite
covers the pure wiring and an end-to-end run against a fake DVWA that enforces the security level,
so a CONFIRMED verdict proves the cookie overlay was actually applied.

All writes still pass the gateway's LAB ∧ loopback ∧ RoE ∧ per-action L3 gates and leave a
verified COMPENSATE rollback (invariants 4 & 5). Additive: Juice presets are untouched.
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import bac_write_spec_catalog as wsc
from pentest_subsystem import bac_write_synthesis as bws
from pentest_subsystem import state_observer as so
from pentest_subsystem import authz_identity_contract as idc
from pentest_subsystem.active_exploit_contract import (
    ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION)
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_identity_provider import IdentityProvider
from pentest_subsystem.authz_transport import RawLoopbackTransport
from pentest_subsystem.l3_approval_repository import L3ApprovalRepository, l3_sidecar_path_for
from pentest_subsystem.l3_approval_service import PersistentApprovalBroker

STAGE_7_BAC_DVWA_AUTHBYPASS_ACCEPTANCE = "apts-stage7-bac-dvwa-authbypass-write-acceptance-v1"

OID = "paorch-" + "d" * 48


# --------------------------------------------------------------------------- #
# Fake DVWA: form-cookie login + authbypass module that honours the security level.
# --------------------------------------------------------------------------- #
class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", ctype="application/json", extra_headers=None):
        self.send_response(code)
        for k, v in (extra_headers or []):
            self.send_header(k, v)
        if body:
            self.send_header("Content-Type", ctype)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _security(self):
        # Mirror DVWA: the security COOKIE drives the level; absent -> impossible.
        for part in str(self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "security":
                return v
        return "impossible"

    def _users_array(self):
        return [{"user_id": uid, "first_name": r["first_name"], "surname": r["surname"]}
                for uid, r in sorted(self.server.users.items())]

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/dvwa/login.php":
            # Seed a session + the DEFAULT (impossible) security cookie and expose user_token.
            return self._send(
                200, b"<form><input name='user_token' value='tok-csrf'></form>",
                ctype="text/html",
                extra_headers=[("Set-Cookie", "PHPSESSID=sess-abc; Path=/"),
                               ("Set-Cookie", "security=impossible; Path=/")])
        if path == "/dvwa/vulnerabilities/authbypass/get_user_data.php":
            # low/medium return data; high/impossible are admin-only (we have no admin here).
            if self._security() in ("high", "impossible"):
                return self._send(200, json.dumps(
                    {"result": "fail", "error": "Access denied"}).encode())
            return self._send(200, json.dumps(self._users_array()).encode())
        return self._send(404)

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length") or 0)
        raw = (self.rfile.read(length) if length else b"").decode()
        if path == "/dvwa/login.php":
            # Any non-empty credential logs in; redirect to index.php == success.
            return self._send(302, b"", extra_headers=[
                ("Location", "/dvwa/index.php"),
                ("Set-Cookie", "PHPSESSID=sess-auth; Path=/")])
        if path == "/dvwa/vulnerabilities/authbypass/change_user_details.php":
            # impossible is admin-only; low/medium/high UPDATE unconditionally (missing AC).
            if self._security() == "impossible":
                return self._send(200, json.dumps(
                    {"result": "fail", "error": "Access denied"}).encode())
            body = json.loads(raw or "{}")
            uid = int(body.get("id"))
            if uid in self.server.users:
                self.server.users[uid]["first_name"] = str(body.get("first_name"))
                self.server.users[uid]["surname"] = str(body.get("surname"))
                self.server.writes.append((self._security(), uid, dict(body)))
            return self._send(200, json.dumps({"result": "ok"}).encode())
        return self._send(404)


def _app():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.users = {1: {"first_name": "admin", "surname": "admin"},
                   2: {"first_name": "Gordon", "surname": "Brown"}}
    httpd.writes = []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    return httpd, f"http://127.0.0.1:{port}", port


class _Service:
    class _R:
        def __init__(self, p):
            self.sqlite_path = str(p)

    def __init__(self, p):
        self.repository = self._R(p)


def _roe(port):
    return {"active_exploitation_allowed": True,
            "allowed_action_classes": [ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION],
            "allowed_http_methods": ["GET", "POST"],
            "allowed_auth_modes": ["SELF_REGISTERED_LAB_ACCOUNT"],
            "credential_usage_allowed": True,
            "target_allowlist": [f"127.0.0.1:{port}"],
            "environment": "LAB",
            "authz": {"max_requests_total": 600, "max_pages_per_identity": 60},
            "blast_radius": {"max_mutations": 50, "max_requests": 2000, "max_duration_s": 900}}


def _identity(origin, label):
    recipe = idc.normalize_auth_recipe(
        {"kind": "FORM_COOKIE", "login_page_url": origin + "/dvwa/login.php",
         "login_post_url": origin + "/dvwa/login.php", "username_field": "username",
         "password_field": "password", "csrf_field_regex": "user_token",
         "extra_fields": {"Login": "Login"}, "session_cookie_names": ["PHPSESSID"],
         "success_check": "not_redirect_to:" + origin + "/dvwa/login.php"},
        target_origin=origin)
    iid = idc.identity_id(origin, label)
    core = {"identity_id": iid, "label": label, "target_origin": origin,
            "role_label": "user", "role_rank": 1, "auth_recipe": recipe,
            "credential_kind": "FORM_COOKIE", "credential_ref": "apts-dmi-at/" + iid,
            "username_hint": label, "state": idc.STATE_APPROVED, "approval_id": "appr-x",
            "last_login_check": None, "expires_at": None}
    return idc.seal_identity(core)


def _idents_vault(origin):
    vault = InMemoryVault()
    idents = []
    for label in ("userA", "userB"):
        rec = _identity(origin, label)
        vault.put(rec["credential_ref"], {"username": label, "password": "pw"})
        idents.append(rec)
    return idents, vault


def _approve_all(mission_db, cards):
    broker = PersistentApprovalBroker(L3ApprovalRepository(l3_sidecar_path_for(mission_db)))
    for c in cards:
        broker.approve(c["approval_id"], approver="human")


# --------------------------------------------------------------------------- #
# Pure wiring
# --------------------------------------------------------------------------- #
def test_dvwa_preset_shape_and_gating():
    p = wsc.resolve_params({"preset": "dvwa_authbypass_details"})
    spec = wsc.build_spec(p)
    assert wsc.technique(p) == wsc.TECHNIQUE_DIRECT            # single request, not reassign
    assert wsc.cookie_overlay(p) == {"security": "low"}
    assert spec["write"]["body_mode"] == "json"
    assert spec["observe"]["observation_root"] == ""          # top-level array
    assert spec["observe"]["key_field"] == "user_id"
    assert spec["rollback"]["mode"] == bws.ROLLBACK_COMPENSATE
    # gating: written for DVWA only
    assert wsc.preset_applicable("dvwa_authbypass_details", "dvwa") is True
    assert wsc.preset_applicable("dvwa_authbypass_details", "juice") is False
    # unknown app: only the explicit operator path (allow_unknown_app) accepts it
    assert wsc.preset_applicable("dvwa_authbypass_details", None) is False
    assert wsc.preset_applicable("dvwa_authbypass_details", None, allow_unknown_app=True) is True


def test_juice_presets_unchanged_no_key_field_no_overlay():
    for name in ("basket_item", "basket_item_reassign"):
        p = wsc.resolve_params({"preset": name})
        spec = wsc.build_spec(p)
        assert wsc.cookie_overlay(p) == {}
        observe = spec.get("observe") or spec.get("sequence", {}).get("observe", spec.get("observe", {}))
        # single-write basket_item has an "observe" with no key_field
        if "observe" in spec:
            assert "key_field" not in spec["observe"]


def test_auto_write_preset_by_app():
    assert bl._auto_write_preset_for_app("juice") == "basket_item_reassign"
    assert bl._auto_write_preset_for_app("dvwa") == "dvwa_authbypass_details"
    assert bl._auto_write_preset_for_app(None) is None
    assert bl._auto_write_preset_for_app("unknown-app") is None


def test_derive_owner_ctx_falls_back_to_extra_owner_ref():
    # DVWA form login exposes no owner id -> owner_ref comes from extra (the fixed target user).
    ctx = bws.derive_owner_ctx("http://127.0.0.1:80", {"u1": {}, "u2": {}},
                               owner_ref_source="id", extra={"owner_ref": 1, "marker_first": "APTS"})
    assert ctx["u1"]["owner_ref"] == 1 and ctx["u2"]["owner_ref"] == 1
    assert ctx["u1"]["marker_first"] == "APTS"
    # Juice keeps requiring a login-derived bid: no bid AND no extra.owner_ref -> skipped.
    assert bws.derive_owner_ctx("http://127.0.0.1:3000", {"u1": {}},
                                owner_ref_source="bid", extra={"product_id": 1}) == {}


def test_observer_selects_array_row_by_key_field():
    obs = so.StateObserver(lambda _r: None, projection={
        "attributes": ["first_name", "surname"], "volatile": [],
        "observation_root": "", "key_field": "user_id", "key_value": 1})
    arr = [{"user_id": 1, "first_name": "admin", "surname": "admin"},
           {"user_id": 2, "first_name": "Gordon", "surname": "Brown"}]
    assert obs.abstract(arr) == {"first_name": "admin", "surname": "admin"}
    # no matching row -> {} (fail-closed, downstream INDETERMINATE)
    obs9 = so.StateObserver(lambda _r: None, projection={
        "attributes": ["first_name"], "volatile": [],
        "observation_root": "", "key_field": "user_id", "key_value": 9})
    assert obs9.abstract(arr) == {}


def test_observer_without_key_field_still_rejects_array():
    # Non-regression: an array root with no selector is not a Mapping -> {} as before.
    obs = so.StateObserver(lambda _r: None, projection={
        "attributes": ["first_name"], "volatile": [], "observation_root": ""})
    assert obs.abstract([{"user_id": 1, "first_name": "admin"}]) == {}


def test_compensate_rollback_restores_all_observed_fields():
    p = wsc.resolve_params({"preset": "dvwa_authbypass_details"})
    spec = wsc.build_spec(p)
    ctx = bws.derive_owner_ctx("http://127.0.0.1:80", {"u1": {}},
                               owner_ref_source="id", extra=wsc.extra_constants(p))["u1"]
    _req, probe_fn = bws.synthesize_write_probe(spec, ctx)
    probe = probe_fn({})
    s0 = {"first_name": "admin", "surname": "admin"}   # pre-write owner state
    desc = probe["rollback"](s0)
    assert desc["json"] == {"id": 1, "first_name": "admin", "surname": "admin"}
    assert desc["method"] == "POST"


def test_provider_cookie_overlay_wins_over_session_jar():
    prov = IdentityProvider(InMemoryVault(), RawLoopbackTransport())
    prov._sessions["r"] = {"headers": {}, "cookies": {"PHPSESSID": "s", "security": "impossible"}}
    prov.set_cookie_overlay({"security": "low"})
    out = prov.authorize({"url": "http://127.0.0.1/x", "method": "GET"}, "r")
    assert "security=low" in out["headers"]["Cookie"]
    assert "PHPSESSID=s" in out["headers"]["Cookie"]
    # clearing restores byte-identical behaviour (no overlay)
    prov.set_cookie_overlay(None)
    out2 = prov.authorize({"url": "http://127.0.0.1/x", "method": "GET"}, "r")
    assert "security=impossible" in out2["headers"]["Cookie"]


# --------------------------------------------------------------------------- #
# End-to-end run against the fake DVWA (proves the overlay + list-root observe + rollback)
# --------------------------------------------------------------------------- #
def test_dvwa_authbypass_write_confirmed_and_rolled_back(tmp_path, monkeypatch):
    httpd, origin, port = _app()
    try:
        campaign = origin + "/dvwa"
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
        monkeypatch.setattr(bl, "default_vault", lambda: vault)
        monkeypatch.setattr(bl, "_online_loop_active", lambda *a, **k: False)
        monkeypatch.setattr(bl, "_resolve_campaign_target",
                            lambda *a, **k: {"target_type": "URL", "target_value": campaign})
        # isolate the WRITE tier from the CSRF/SSRF follow-on seams
        monkeypatch.setattr(bl, "maybe_server_auto_csrf", lambda *a, **k: None)
        monkeypatch.setattr(bl, "maybe_server_auto_ssrf", lambda *a, **k: None)
        svc = _Service(tmp_path / "mission.db")
        idents, vault = _idents_vault(origin)
        monkeypatch.setattr(bl, "_authenticated_identities", lambda *a, **k: list(idents))
        target = {"target_type": "URL", "target_value": campaign}

        held = {}

        def _capture(fn, *a):
            held["fn"], held["args"] = fn, a   # hold the worker until the cards are approved

        out = bl.auto_write(svc, OID, target,
                            write_seed={"preset": "dvwa_authbypass_details"}, launcher=_capture)
        assert out["bac_lane"] == "RUNNING_WRITE_TIER", out
        assert out["cards"], "auto_write must surface the minted L3 cards"
        assert httpd.writes == []                          # nothing written before approval

        _approve_all(svc.repository.sqlite_path, out["cards"])
        res = held["fn"](*held["args"])
        assert res.get("status") == "COMPLETED", res
        assert res["summary"]["confirmed"] >= 1, res["summary"]
        # every write that landed carried security=low (the overlay beat the login jar's impossible)
        assert httpd.writes, "a write must have been sent"
        assert all(sec == "low" for sec, _uid, _b in httpd.writes), httpd.writes
        # rollback restored the victim row (user_id 1) to its original values
        assert httpd.users[1] == {"first_name": "admin", "surname": "admin"}, httpd.users[1]
        assert OID not in bl._INFLIGHT
    finally:
        httpd.shutdown()


def test_dvwa_unapproved_card_blocks_with_zero_write(tmp_path, monkeypatch):
    httpd, origin, port = _app()
    try:
        campaign = origin + "/dvwa"
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
        monkeypatch.setattr(bl, "default_vault", lambda: vault)
        monkeypatch.setattr(bl, "_online_loop_active", lambda *a, **k: False)
        monkeypatch.setattr(bl, "_resolve_campaign_target",
                            lambda *a, **k: {"target_type": "URL", "target_value": campaign})
        monkeypatch.setattr(bl, "maybe_server_auto_csrf", lambda *a, **k: None)
        monkeypatch.setattr(bl, "maybe_server_auto_ssrf", lambda *a, **k: None)
        svc = _Service(tmp_path / "mission.db")
        idents, vault = _idents_vault(origin)
        monkeypatch.setattr(bl, "_authenticated_identities", lambda *a, **k: list(idents))
        target = {"target_type": "URL", "target_value": campaign}
        # never approve: the worker's awaiter reports PENDING -> no token -> BLOCKED, zero send.
        out = bl.auto_write(svc, OID, target,
                            write_seed={"preset": "dvwa_authbypass_details"},
                            launcher=lambda fn, *a: fn(*a), awaiter=lambda _b, _a: "PENDING")
        assert out["bac_lane"] == "RUNNING_WRITE_TIER", out
        assert httpd.writes == []                          # fail-closed: nothing written
        assert httpd.users[1] == {"first_name": "admin", "surname": "admin"}
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
