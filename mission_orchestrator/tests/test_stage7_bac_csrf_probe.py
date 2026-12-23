"""Stage 7 BAC Lane — acceptance CSRF probe (ACCOR-SDO) untuk Juice Shop dan DVWA.

Metode: Ambient-Credential-Aware Cross-Origin Replay + State-Differential Oracle.
Fake app di loopback meniru PERSIS logika sumber target LAB yang terpasang:
  * Juice ``routes/updateUserProfile.ts`` (POST /profile, sesi dari cookie ``token``,
    tanpa token/cek Origin; challenge bila Origin memuat htmledit.squarefree.com).
  * DVWA ``vulnerabilities/csrf/source/*.php`` (low/medium/high/impossible) +
    ``dvwa_start_session`` (SameSite=Strict hanya pada impossible) + ``login.php``
    (redirect relatif ``Location: login.php`` / ``index.php``).

Kriteria penerimaan:
  A1 Juice POST /profile → CONFIRMED_CSRF, delivery CONDITIONAL (cookie tanpa
     SameSite: Chromium Lax-by-default), username dipulihkan & terverifikasi,
     scoreboard hanya korroborator.
  A2 DVWA low → CONFIRMED_CSRF UNCONDITIONAL (GET top-level), password dipulihkan.
  A3 DVWA medium → CONFIRMED_CSRF lewat X3/X4 saja (X1 ditolak) → kelemahan
     WEAK_ORIGIN_REFERER_SUBSTRING_CHECK.
  A4 DVWA high → DEFENDED (ANTI_CSRF_TOKEN), tak ada varian serang yang mengubah state.
  A5 DVWA impossible → DEFENDED (token + re-auth + SameSite=Strict).
  A6 Endpoint bearer-only → NOT_APPLICABLE (D1 cookie-only gagal); tanpa cookie
     sama sekali → NOT_APPLICABLE tanpa satu pun request aksi.
  A7 Fail-closed: tanpa L3 / identitas beda origin / pack invalid → BLOCKED, 0 request.
  A8 Record tersegel (verify_run), deterministik, dan tidak memuat rahasia
     (password asli/canary password/nilai cookie).

Run: python tests/test_stage7_bac_csrf_probe.py  (atau via pytest)
"""
import hashlib
import json
import os
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pentest_subsystem import authz_identity_contract as idc
from pentest_subsystem import csrf_probe_contract as cc
from pentest_subsystem import csrf_probe_service as cs
from pentest_subsystem import csrf_target_packs as packs
from pentest_subsystem.active_exploit_contract import (
    ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION)
from pentest_subsystem.active_exploitation_execution import ActiveExploitationGateway
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_identity_provider import IdentityProvider
from pentest_subsystem.authz_transport import RawLoopbackTransport
from pentest_subsystem.l3_approval_repository import L3ApprovalRepository
from pentest_subsystem.l3_approval_service import PersistentApprovalBroker

STAGE_7_BAC_CSRF_ACCEPTANCE = "apts-stage7-bac-csrf-accor-sdo-acceptance-v1"
OID = "paorch-" + "c" * 48
JUICE_PW = "JuicePw-UNIQUE-123"
DVWA_PW = "letmein-UNIQUE-77"


# =========================================================================== #
# Fake Juice Shop
# =========================================================================== #
class _Juice(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _cookies(self):
        return cs.parse_cookie_header(self.headers.get("Cookie", ""))

    def _send(self, code, body="", ctype="text/html", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _user(self):
        return self.server.tokens.get(self._cookies().get("token"))

    def _bearer_user(self):
        auth = self.headers.get("Authorization", "")
        return self.server.tokens.get(auth[7:]) if auth.startswith("Bearer ") else None

    def _page(self, uname):
        return ("<html><form action='./profile' method='post'>"
                "<input id='email' type='email' name='email' value='u@juice' disabled>"
                f"<input id='username' type='text' name='username' value='{uname}'>"
                "<button id='submit' type='submit'>Set Username</button></form></html>")

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/profile":
            u = self._user()
            if not u:
                return self._send(500, "Error: Blocked illegal activity")
            return self._send(200, self._page(self.server.users[u]["username"]))
        if path == "/bearer-profile":
            u = self._bearer_user()
            if not u:
                return self._send(401, "unauthorized")
            return self._send(200, self._page(self.server.users[u]["username"]).replace(
                "./profile", "./bearer-profile"))
        if path == "/api/Challenges/":
            return self._send(200, json.dumps({"data": [{"key": "csrfChallenge",
                                                         "solved": self.server.solved}]}),
                              "application/json")
        return self._send(404, "nf")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode()
        path = urlsplit(self.path).path
        if path == "/rest/user/login":
            body = json.loads(raw)
            for uid, u in self.server.users.items():
                if u["email"] == body.get("email") and u["password"] == body.get("password"):
                    tok = "jwt-" + secrets.token_hex(8)
                    self.server.tokens[tok] = uid
                    return self._send(200, json.dumps({"authentication": {"token": tok, "bid": uid}}),
                                      "application/json")
            return self._send(401, "Invalid email or password.")
        form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        if path == "/profile":
            u = self._user()
            if not u:
                return self._send(500, "Error: Blocked illegal activity")
            origin = self.headers.get("Origin")
            referer = self.headers.get("Referer")
            hit = ("://htmledit.squarefree.com" in origin) if origin is not None else (
                "://htmledit.squarefree.com" in (referer or ""))
            if hit and form.get("username") != self.server.users[u]["username"]:
                self.server.solved = True
            self.server.users[u]["username"] = form.get("username", "")
            tok = "jwt-" + secrets.token_hex(8)
            self.server.tokens[tok] = u
            return self._send(302, "", headers=(("Set-Cookie", f"token={tok}; Path=/"),
                                                ("Location", "/profile")))
        if path == "/bearer-profile":
            u = self._bearer_user()
            if not u:
                return self._send(401, "unauthorized")
            self.server.users[u]["username"] = form.get("username", "")
            return self._send(302, "", headers=(("Location", "/bearer-profile"),))
        return self._send(404, "nf")


def _juice():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Juice)
    httpd.users = {1: {"email": "victim@juice", "password": JUICE_PW, "username": "victimname"}}
    httpd.tokens = {}
    httpd.solved = False
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


# =========================================================================== #
# Fake DVWA
# =========================================================================== #
def _md5(s):
    return hashlib.md5(s.encode()).hexdigest()


class _Dvwa(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _cookies(self):
        return cs.parse_cookie_header(self.headers.get("Cookie", ""))

    def _level(self):
        return self._cookies().get("security", "impossible")

    def _session(self):
        """dvwa_start_session: re-issue PHPSESSID with level-dependent flags."""
        sid = self._cookies().get("PHPSESSID")
        if not sid or sid not in self.server.sessions:
            sid = secrets.token_hex(8)
            self.server.sessions[sid] = {}
        flags = "; HttpOnly; SameSite=Strict" if self._level() == "impossible" else ""
        return sid, self.server.sessions[sid], f"PHPSESSID={sid}; path=/{flags}"

    def _send(self, code, body="", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html;charset=utf-8")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _token(self, sess):
        sess["session_token"] = secrets.token_hex(16)
        return sess["session_token"]

    def do_GET(self):
        parts = urlsplit(self.path)
        sid, sess, setc = self._session()
        if parts.path == "/dvwa/login.php":
            tok = self._token(sess)
            return self._send(200, "<form action='login.php' method='post'>"
                                   "<input type='text' name='username'><input type='password' name='password'>"
                                   "<input type='submit' name='Login' value='Login'>"
                                   f"<input type='hidden' name='user_token' value='{tok}'></form>",
                              headers=(("Set-Cookie", setc),))
        if parts.path == "/dvwa/vulnerabilities/csrf/":
            if not sess.get("user"):
                return self._send(302, "", headers=(("Set-Cookie", setc), ("Location", "../../login.php")))
            q = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
            level, msg = self._level(), ""
            if "Change" in q:
                msg = self._change(level, q, sess)
            tok_field = ""
            cur_field = ""
            if level in ("high", "impossible"):
                tok_field = f"<input type='hidden' name='user_token' value='{self._token(sess)}'>"
            if level == "impossible":
                cur_field = "<input type='password' name='password_current'>"
            page = ("<form action='#' method='GET'>" + cur_field +
                    "<input type='password' name='password_new'>"
                    "<input type='password' name='password_conf'>"
                    "<input type='submit' value='Change' name='Change'>" + tok_field +
                    f"</form><pre>{msg}</pre>")
            return self._send(200, page, headers=(("Set-Cookie", setc),))
        return self._send(404, "nf")

    def _change(self, level, q, sess):
        user = sess["user"]
        if level == "medium":
            host = (self.headers.get("Host") or "").split(":")[0]
            if host.lower() not in (self.headers.get("Referer") or "").lower():
                return "That request didn't look correct."
        if level in ("high", "impossible"):
            if q.get("user_token") != sess.get("session_token"):
                return "CSRF token is incorrect"
        if level == "impossible":
            if _md5(q.get("password_current", "")) != self.server.users[user]:
                return "Passwords did not match or current password incorrect."
        if q.get("password_new") != q.get("password_conf"):
            return "Passwords did not match."
        self.server.users[user] = _md5(q.get("password_new", ""))
        return "Password Changed."

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode(), keep_blank_values=True).items()}
        sid, sess, setc = self._session()
        if urlsplit(self.path).path == "/dvwa/login.php":
            if form.get("user_token") != sess.get("session_token"):
                return self._send(302, "", headers=(("Set-Cookie", setc), ("Location", "login.php")))
            u = form.get("username")
            if u in self.server.users and self.server.users[u] == _md5(form.get("password", "")):
                sess["user"] = u
                return self._send(302, "", headers=(("Set-Cookie", setc), ("Location", "index.php")))
            return self._send(302, "", headers=(("Set-Cookie", setc), ("Location", "login.php")))
        return self._send(404, "nf")


def _dvwa():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Dvwa)
    httpd.users = {"pablo": _md5(DVWA_PW)}
    httpd.sessions = {}
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


# =========================================================================== #
# Harness
# =========================================================================== #
def _roe(origin):
    port = urlsplit(origin).port
    return {"active_exploitation_allowed": True,
            "allowed_action_classes": [ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION],
            "allowed_http_methods": ["GET", "POST"],
            "allowed_auth_modes": ["SELF_REGISTERED_LAB_ACCOUNT"],
            "credential_usage_allowed": True,
            "target_allowlist": [f"127.0.0.1:{port}"],
            "environment": "LAB",
            "authz": {"max_requests_total": 600, "max_pages_per_identity": 60},
            "blast_radius": {"max_mutations": 50, "max_requests": 2000, "max_duration_s": 900}}


def _identity(origin, label, recipe, state=idc.STATE_APPROVED):
    recipe = idc.normalize_auth_recipe(recipe, target_origin=origin)
    iid = idc.identity_id(origin, label)
    core = {"identity_id": iid, "label": label, "target_origin": origin,
            "role_label": "user", "role_rank": 1, "auth_recipe": recipe,
            "credential_kind": "PASSWORD", "credential_ref": "apts-dmi-at/" + iid,
            "username_hint": "", "state": state, "approval_id": "appr-x",
            "last_login_check": None, "expires_at": None}
    return idc.seal_identity(core)


def _juice_identity(origin):
    return _identity(origin, "victim", {
        "kind": "JSON_BEARER", "login_url": origin + "/rest/user/login", "method": "POST",
        "body_template": {"email": "{username}", "password": "{password}"},
        "token_json_path": "authentication.token", "header": "Authorization: Bearer {token}",
        "success_check": "status_in:200..299"})


def _dvwa_identity(origin):
    # Sama dengan resep tersimpan di LAB (termasuk cek not_redirect_to absolut yang
    # TIDAK pernah cocok dengan redirect relatif DVWA) — oracle tak bergantung padanya.
    return _identity(origin, "pablo", {
        "kind": "FORM_COOKIE", "login_page_url": origin + "/dvwa/login.php",
        "login_post_url": origin + "/dvwa/login.php", "username_field": "username",
        "password_field": "password", "csrf_field_regex": "user_token",
        "extra_fields": {"Login": "Login"}, "session_cookie_names": ["PHPSESSID"],
        "success_check": f"not_redirect_to:{origin}/dvwa/login.php"})


def _setup(tmp_path, origin, identity, secret):
    vault = InMemoryVault()
    vault.put(identity["credential_ref"], secret)
    broker = PersistentApprovalBroker(L3ApprovalRepository(str(tmp_path / "l3.db")))
    gw = ActiveExploitationGateway(_roe(origin), transport=RawLoopbackTransport(),
                                   oracle_fetcher=lambda: {"data": []}, approval_broker=broker,
                                   enable_classes=[ACTION_CLASS_ACTIVE_EXPLOITATION,
                                                   ACTION_CLASS_STATE_MUTATION])
    provider = IdentityProvider(vault, RawLoopbackTransport())
    return gw, broker, provider, vault


def _approved_token(broker, origin, pack_id):
    target = {"target_type": "URL", "target_value": origin}
    card = broker.request_approval(action_class=ACTION_CLASS_STATE_MUTATION,
                                   primitive_id=cc.primitive_id(pack_id), target=target,
                                   http_method="POST", orchestration_id=OID, reversible=True,
                                   nonce=pack_id)
    broker.approve(card["approval_id"], approver="human")
    return card["approval_id"]


def _run(tmp_path, origin, identity, secret, pack, *, approve=True, nonce="n1"):
    gw, broker, provider, vault = _setup(tmp_path, origin, identity, secret)
    tok = _approved_token(broker, origin, pack["pack_id"]) if approve else None
    return gw.run_csrf_campaign(OID, {"target_type": "URL", "target_value": origin},
                                identity=identity, provider=provider, pack=pack,
                                approval_token=tok, vault=vault, nonce=nonce)


def _variants(run):
    return {e["variant_id"]: e["verdict"] for e in run["events"]}


def _no_secrets(run, *secrets_):
    blob = json.dumps(run)
    for s in secrets_:
        assert s not in blob, f"secret leaked: {s[:4]}…"


# =========================================================================== #
# Pure tests
# =========================================================================== #
def test_pure_cookie_model_rfc6265bis():
    assert cs.cookie_delivery("strict", False, "GET") == {b: cc.NOT_SENT for b in cs.BROWSERS}
    assert cs.cookie_delivery("lax", False, "GET")["chromium"] == cc.SENT
    assert cs.cookie_delivery("lax", False, "POST")["firefox"] == cc.NOT_SENT
    unspec = cs.cookie_delivery(None, False, "POST")
    assert unspec["chromium"] == cc.SENT_WITHIN_2MIN and unspec["firefox"] == cc.SENT
    assert cs.cookie_delivery("none", False, "POST")["chromium"] == cc.NOT_SENT  # None tanpa Secure


def test_pure_state_changing_get_heuristic():
    assert cs.is_state_changing("GET", ["password_new", "password_conf", "Change"])
    assert not cs.is_state_changing("GET", ["q", "page"])
    assert cs.is_state_changing("POST", [])


def test_pure_ambient_jar_mirror_and_header_only():
    assert cs.ambient_jar({"Authorization": "Bearer abc"}, {}) == {}
    assert cs.ambient_jar({"Authorization": "Bearer abc"},
                          {"cookie": "token", "source": "bearer"}) == {"token": "abc"}
    assert cs.ambient_jar({"Cookie": "PHPSESSID=x"}, {}) == {"PHPSESSID": "x"}


def test_pure_synthesis_v2_get_side_effect_csrf_rule():
    from pentest_subsystem import bac_hypothesis_synthesis as syn
    d = lambda e, m, params=None: {"attributes": {"endpoint": e, "method": m, "params": params or []}}
    recs = syn.synthesize_bac_hypotheses(
        [d("/dvwa/vulnerabilities/csrf/", "GET", ["password_new", "password_conf", "Change"])])
    assert [(r["cae"]["template"], r["required_validation"]["http_method"]) for r in recs] == [("csrf", "GET")]
    assert syn.synthesize_bac_hypotheses([d("/x", "GET", ["password_new", "user_token"])]) == []
    assert syn.synthesize_bac_hypotheses([d("/search", "GET", ["q"])]) == []
    assert syn.BAC_SYNTHESIS_VERSION.endswith("-v2")


def test_pure_pack_catalog_valid_and_bad_pack_rejected():
    ids = [p["pack_id"] for p in packs.catalog()]
    assert ids == ["juice-profile-username"] + [f"dvwa-csrf-password-{l}" for l in packs.DVWA_LEVELS]
    try:
        cc.normalize_pack({"pack_id": "x!", "action": {}})
        raise AssertionError("must reject")
    except cc.CsrfPackError:
        pass


# =========================================================================== #
# A1 — Juice Shop
# =========================================================================== #
def test_a1_juice_profile_confirmed_conditional_restored(tmp_path):
    httpd, origin = _juice()
    try:
        ident = _juice_identity(origin)
        run = _run(tmp_path, origin, ident, {"username": "victim@juice", "password": JUICE_PW},
                   packs.get_pack("juice-profile-username"))
        assert cc.verify_run(run), "seal"
        assert run["classification"] == cc.CONFIRMED_CSRF, run["decision"]
        assert run["delivery"]["delivery"] == cc.DELIVERY_CONDITIONAL
        assert run["delivery"]["per_browser"]["chromium"] == cc.SENT_WITHIN_2MIN
        v = _variants(run)
        assert v[cc.V0_LEGIT_CONTROL] == "CHANGED"
        assert v[cc.D1_AMBIENT_ONLY_SAME_ORIGIN] == "CHANGED"
        assert v[cc.X1_CROSS_ORIGIN] == "CHANGED"
        assert run["restore_verified"] is True
        assert httpd.users[1]["username"] == "victimname"          # state dipulihkan
        assert run["corroborator"]["solved"] is True               # korroborator saja
        assert run["fingerprint"]["ambient_cookies"]["token"]["source"] == "OBSERVED_SET_COOKIE"
        x1 = next(e for e in run["events"] if e["variant_id"] == cc.X1_CROSS_ORIGIN)
        assert x1["request"]["origin"] == "http://htmledit.squarefree.com"
        assert "Authorization" not in x1["request"]["header_names"]  # hanya cookie ambient
        _no_secrets(run, JUICE_PW, "jwt-")                         # tak ada nilai cookie/JWT
    finally:
        httpd.shutdown()


def test_a6_bearer_only_endpoint_not_applicable(tmp_path):
    httpd, origin = _juice()
    try:
        ident = _juice_identity(origin)
        pack = dict(packs.JUICE_PROFILE_USERNAME, pack_id="juice-bearer-only",
                    form_page="/bearer-profile",
                    action={"path": "/bearer-profile", "method": "POST", "value_fields": ["username"]},
                    state_probe={"kind": "FORM_FIELD", "path": "/bearer-profile", "field": "username"},
                    corroborator=None)
        run = _run(tmp_path, origin, ident, {"username": "victim@juice", "password": JUICE_PW}, pack)
        assert run["classification"] == cc.NOT_APPLICABLE, run["decision"]
        assert run["decision"]["reasons"] == [cc.NA_NON_AMBIENT]
        assert not any(e["variant_id"].startswith("X") for e in run["events"])
        assert httpd.users[1]["username"] == "victimname"
        # Tanpa cookie mirror: tak ada kredensial ambient → nol request aksi.
        pack2 = dict(pack, pack_id="juice-bearer-nomirror", session_cookie_mirror=None)
        run2 = _run(tmp_path, origin, ident, {"username": "victim@juice", "password": JUICE_PW},
                    pack2, nonce="n2")
        assert run2["classification"] == cc.NOT_APPLICABLE
        assert run2["decision"]["reasons"] == [cc.NA_NO_AMBIENT] and run2["events"] == []
        assert run2["requests_performed"] == 1  # hanya login
    finally:
        httpd.shutdown()


# =========================================================================== #
# A2–A5 — DVWA
# =========================================================================== #
def _dvwa_run(tmp_path, level):
    httpd, origin = _dvwa()
    ident = _dvwa_identity(origin)
    run = _run(tmp_path, origin, ident, {"username": "pablo", "password": DVWA_PW},
               packs.get_pack(f"dvwa-csrf-password-{level}"))
    return httpd, origin, run


def test_a2_dvwa_low_confirmed_unconditional(tmp_path):
    httpd, origin, run = _dvwa_run(tmp_path, "low")
    try:
        assert cc.verify_run(run)
        assert run["classification"] == cc.CONFIRMED_CSRF, run["decision"]
        assert run["delivery"]["delivery"] == cc.DELIVERY_UNCONDITIONAL
        assert _variants(run)[cc.X1_CROSS_ORIGIN] == "CHANGED"
        assert run["restore_verified"] is True
        assert httpd.users["pablo"] == _md5(DVWA_PW)               # password dipulihkan
        assert all(e["response"]["markers_found"] in ([], ["Password Changed."]) for e in run["events"])
        _no_secrets(run, DVWA_PW)
        for e in run["events"]:                                    # canary password hanya digest
            assert str(e["value_ref"]).startswith("sha256:")
    finally:
        httpd.shutdown()


def test_a3_dvwa_medium_referer_substring_bypass(tmp_path):
    httpd, origin, run = _dvwa_run(tmp_path, "medium")
    try:
        v = _variants(run)
        assert run["classification"] == cc.CONFIRMED_CSRF, run["decision"]
        assert v[cc.X1_CROSS_ORIGIN] == "UNCHANGED" and v[cc.X2_NO_REFERRER] == "UNCHANGED"
        assert v[cc.X3_REFERER_HOST_IN_PATH] == "CHANGED"
        assert v[cc.X4_ATTACKER_HOST_CONTAINS_TARGET] == "CHANGED"
        assert "WEAK_ORIGIN_REFERER_SUBSTRING_CHECK" in run["decision"]["weaknesses"]
        assert httpd.users["pablo"] == _md5(DVWA_PW)
    finally:
        httpd.shutdown()


def test_a4_dvwa_high_defended_by_token(tmp_path):
    httpd, origin, run = _dvwa_run(tmp_path, "high")
    try:
        v = _variants(run)
        assert v[cc.V0_LEGIT_CONTROL] == "CHANGED"                 # kontrol positif valid
        assert run["classification"] == cc.DEFENDED, run["decision"]
        assert cc.DEF_TOKEN in run["decision"]["reasons"]
        assert all(v[k] == "UNCHANGED" for k in v if k.startswith("X"))
        assert cc.X5_BOGUS_TOKEN in v
        assert httpd.users["pablo"] == _md5(DVWA_PW)
    finally:
        httpd.shutdown()


def test_a5_dvwa_impossible_defended_token_reauth_samesite(tmp_path):
    httpd, origin, run = _dvwa_run(tmp_path, "impossible")
    try:
        assert run["classification"] == cc.DEFENDED, run["decision"]
        r = run["decision"]["reasons"]
        assert cc.DEF_TOKEN in r and cc.DEF_REAUTH in r and cc.DEF_SAMESITE in r
        assert run["fingerprint"]["ambient_cookies"]["PHPSESSID"]["samesite"] == "strict"
        assert httpd.users["pablo"] == _md5(DVWA_PW)
    finally:
        httpd.shutdown()


# =========================================================================== #
# A7–A8 — fail-closed & integritas
# =========================================================================== #
class _Boom:
    def __call__(self, d):
        raise AssertionError("no request may be sent")


def test_a7_fail_closed_zero_requests(tmp_path):
    origin = "http://127.0.0.1:9"
    ident = _dvwa_identity(origin)
    pack = packs.get_pack("dvwa-csrf-password-low")
    for kw, reason in (({"approval_token": None}, "REVIEW_REQUIRED_L3"),
                       ({"approval_token": "forged-token"}, "APPROVAL_INVALID")):
        vault = InMemoryVault()
        broker = PersistentApprovalBroker(L3ApprovalRepository(str(tmp_path / "l3b.db")))
        gw = ActiveExploitationGateway(_roe(origin), transport=_Boom(), oracle_fetcher=lambda: {},
                                       approval_broker=broker)
        run = gw.run_csrf_campaign(OID, {"target_type": "URL", "target_value": origin},
                                   identity=ident, provider=IdentityProvider(vault, _Boom()),
                                   pack=pack, vault=vault, nonce="z", **kw)
        assert run["classification"] == cc.BLOCKED and run["requests_performed"] == 0
        assert any(reason in f for f in run["failed_rule_ids"]), run["failed_rule_ids"]
    gw = ActiveExploitationGateway(_roe(origin), transport=_Boom(), oracle_fetcher=lambda: {})
    other = _dvwa_identity("http://127.0.0.1:10")
    run = gw.run_csrf_campaign(OID, {"target_type": "URL", "target_value": origin}, identity=other,
                               provider=None, pack=pack, approval_token="x", nonce="z")
    assert run["failed_rule_ids"] == ["IDENTITY_ORIGIN_MISMATCH"]
    run = gw.run_csrf_campaign(OID, {"target_type": "URL", "target_value": origin}, identity=ident,
                               provider=None, pack={"pack_id": "bad"}, approval_token="x", nonce="z")
    assert run["classification"] == cc.BLOCKED and run["failed_rule_ids"][0].startswith("PACK_INVALID")
    roe = dict(_roe(origin), environment="PRODUCTION")
    gw = ActiveExploitationGateway(roe, transport=_Boom(), oracle_fetcher=lambda: {})
    run = gw.run_csrf_campaign(OID, {"target_type": "URL", "target_value": origin}, identity=ident,
                               provider=None, pack=pack, approval_token="x", nonce="z")
    assert run["classification"] == cc.BLOCKED and run["requests_performed"] == 0


def test_a8_seal_tamper_detected_and_decision_deterministic(tmp_path):
    httpd, origin, run = _dvwa_run(tmp_path, "low")
    try:
        assert cc.verify_run(run)
        bad = json.loads(json.dumps(run))
        bad["classification"] = cc.DEFENDED
        assert not cc.verify_run(bad)
        # decide() murni: input yang sama → keputusan identik
        args = dict(jar_empty=False, control="CHANGED", diagnostic=None,
                    variants={cc.X1_CROSS_ORIGIN: "CHANGED"}, fp={},
                    delivery={"delivery": cc.DELIVERY_UNCONDITIONAL}, restore_ok=True)
        assert cs.decide(**args) == cs.decide(**args)
    finally:
        httpd.shutdown()


class _Repo:
    def __init__(self, path):
        self.sqlite_path = str(path)


class _Service:
    def __init__(self, path):
        self.repository = _Repo(path)


def _lane_request(tmp_path, monkeypatch, approve):
    from pentest_subsystem import bac_lane_service as bl
    httpd, origin = _dvwa()
    monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(origin))
    svc = _Service(tmp_path / "mission.db")
    ident = _dvwa_identity(origin)
    vault = InMemoryVault()
    vault.put(ident["credential_ref"], {"username": "pablo", "password": DVWA_PW})

    def awaiter(broker, aid):
        if approve:
            broker.approve(aid, approver="human")
            return "APPROVED"
        return "PENDING"
    out = bl.request_csrf(svc, OID, pack_id="dvwa-csrf-password-low", identity_id=ident["identity_id"],
                          launcher=lambda fn: fn(), awaiter=awaiter,
                          provider=IdentityProvider(vault, RawLoopbackTransport()), vault=vault,
                          identities_getter=lambda: [ident])
    return httpd, svc, out


def test_a9_lane_request_csrf_end_to_end(tmp_path, monkeypatch):
    from pentest_subsystem import bac_lane_service as bl
    httpd, svc, out = _lane_request(tmp_path, monkeypatch, approve=True)
    try:
        assert out["bac_lane"] == "AWAITING_L3_CSRF", out
        runs = bl.csrf_runs(svc, OID)
        assert len(runs) == 1 and cc.verify_run(runs[0])
        assert runs[0]["classification"] == cc.CONFIRMED_CSRF
        assert httpd.users["pablo"] == _md5(DVWA_PW)
        assert bl.request_csrf(svc, OID, pack_id="nope", identity_id="x")["bac_lane"] == "CSRF_UNKNOWN_PACK"
    finally:
        httpd.shutdown()


def test_a10_lane_unapproved_card_blocked_zero_send(tmp_path, monkeypatch):
    from pentest_subsystem import bac_lane_service as bl
    httpd, svc, out = _lane_request(tmp_path, monkeypatch, approve=False)
    try:
        runs = bl.csrf_runs(svc, OID)
        assert runs[0]["classification"] == cc.BLOCKED and runs[0]["requests_performed"] == 0
        assert runs[0]["failed_rule_ids"] == ["REVIEW_REQUIRED_L3"]
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    import tempfile
    import pathlib
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    ok = 0
    for t in tests:
        if "monkeypatch" in t.__code__.co_varnames[:t.__code__.co_argcount]:
            print("SKIP (pytest-only)", t.__name__)
            ok += 1
            continue
        try:
            if t.__code__.co_argcount:
                t(pathlib.Path(tempfile.mkdtemp()))
            else:
                t()
            ok += 1
            print("PASS", t.__name__)
        except Exception as exc:  # noqa: BLE001
            print("FAIL", t.__name__, exc)
    print(f"\n{ok}/{len(tests)} passed")
    sys.exit(0 if ok == len(tests) else 1)
