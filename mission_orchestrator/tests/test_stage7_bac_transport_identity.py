"""WS-BAC-LANE acceptance B1 — RawLoopbackTransport + IdentityProvider.

A multi-route fake HTTP app on 127.0.0.1 (random port, served in a thread)
exercises: 3xx surfaced as-is with Location (no redirect following); a
non-loopback host refused before any I/O; a > 256 KiB body truncated; the four
login recipes (JSON_BEARER / FORM_COOKIE+CSRF / FORM_COOKIE no-CSRF /
SESSION_PASTE) with the next request carrying the right session; a wrong password
surfacing LOGIN_CHECK_FAILED with no secret in the message; and the public
transport response never carrying a cookie value.

Run: python3 tests/test_stage7_bac_transport_identity.py  (or via pytest)
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import authz_identity_contract as idc
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_transport import (
    RawLoopbackTransport, AuthzTransportError, strip_internal, AUTHZ_BODY_MAX_BYTES)
from pentest_subsystem.authz_identity_provider import (
    IdentityProvider, IdentityLoginError, LOGIN_CHECK_FAILED, CSRF_TOKEN_NOT_FOUND)

STAGE_7_BAC_B1_ACCEPTANCE = "apts-stage7-bac-b1-transport-identity-acceptance-v1"

_GOOD_PW = "Lab-Pass-UNIQUE-123"
_BAD_PW = "wrong-pass"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # keep test output quiet
        pass

    def _send(self, status, body=b"", headers=None, cookies=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        for c in (cookies or []):
            self.send_header("Set-Cookie", c)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _echo(self):
        return json.dumps({
            "authorization": self.headers.get("Authorization"),
            "cookie": self.headers.get("Cookie"),
        }).encode()

    def do_GET(self):
        if self.path == "/redir":
            return self._send(302, headers={"Location": "/dest"})
        if self.path == "/big":
            return self._send(200, body=b"x" * (AUTHZ_BODY_MAX_BYTES + 5000),
                              headers={"Content-Type": "text/plain"})
        if self.path == "/setcookie":
            return self._send(200, body=b"ok", cookies=["sess=COOKIE-SECRET-VAL; Path=/"])
        if self.path == "/echo":
            return self._send(200, body=self._echo(), headers={"Content-Type": "application/json"})
        if self.path in ("/dvwa/login.php", "/dvwarel/login.php"):
            return self._send(200, cookies=["PHPSESSID=seed123; Path=/"],
                              body=b'<form><input type="hidden" name="user_token" value="CSRF-TOK-1"/></form>')
        if self.path == "/dvna/login":
            return self._send(200, cookies=["connect.sid=seedX; Path=/"], body=b"<form></form>")
        return self._send(404, body=b"nope")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode() if length else ""
        if self.path == "/rest/user/login":
            data = json.loads(raw or "{}")
            if data.get("password") == _GOOD_PW:
                return self._send(200, body=json.dumps(
                    {"authentication": {"token": "JWT-TOKEN-OK"}}).encode(),
                    headers={"Content-Type": "application/json"})
            return self._send(401, body=json.dumps({"error": "invalid"}).encode(),
                              headers={"Content-Type": "application/json"})
        if self.path == "/dvwa/login.php":
            if _GOOD_PW in raw and "user_token=CSRF-TOK-1" in raw:
                return self._send(302, headers={"Location": "/dvwa/index.php"},
                                  cookies=["PHPSESSID=authed456; Path=/"])
            return self._send(302, headers={"Location": "/dvwa/login.php"})
        if self.path == "/dvwarel/login.php":
            # Real DVWA: RELATIVE Location on both success and failure.
            if _GOOD_PW in raw and "user_token=CSRF-TOK-1" in raw:
                return self._send(302, headers={"Location": "index.php"},
                                  cookies=["PHPSESSID=authed789; Path=/"])
            return self._send(302, headers={"Location": "login.php"})
        if self.path == "/dvna/login":
            if _GOOD_PW in raw:
                return self._send(302, headers={"Location": "/dvna/dashboard"},
                                  cookies=["connect.sid=authedY; Path=/"])
            return self._send(302, headers={"Location": "/dvna/login"})
        return self._send(404, body=b"nope")


@pytest.fixture(scope="module")
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def _tx():
    return RawLoopbackTransport()


# --------------------------- transport --------------------------------------
def test_redirect_surfaced_not_followed(server):
    resp = _tx()({"url": server + "/redir", "method": "GET"})
    assert resp["status_code"] == 302
    assert resp["headers"]["location"] == "/dest"


def test_non_loopback_refused_before_io():
    with pytest.raises(AuthzTransportError):
        _tx()({"url": "http://example.com/", "method": "GET"})


def test_body_truncated(server):
    resp = _tx()({"url": server + "/big", "method": "GET"})
    assert resp["truncated"] is True
    assert len(resp["body_text"]) == AUTHZ_BODY_MAX_BYTES


def test_body_cap_override_reads_full_large_bundle(server):
    # WS-BAC-LANE W3+: a per-call override RAISES the cap so a large SPA JS bundle is read
    # in full (its object endpoints, e.g. /rest/basket/:id, live past the 256 KiB default
    # and were being truncated away before discovery could see them).
    full = AUTHZ_BODY_MAX_BYTES + 5000
    resp = _tx()({"url": server + "/big", "method": "GET", "_authz_max_bytes": full + 10000})
    assert resp["truncated"] is False
    assert len(resp["body_text"]) == full


def test_body_cap_override_never_lowers_default(server):
    # An override below the default must NOT shrink the cap (non-regression: crawl/probe
    # fetches keep the full default even if some caller passes a small value).
    resp = _tx()({"url": server + "/big", "method": "GET", "_authz_max_bytes": 10})
    assert resp["truncated"] is True
    assert len(resp["body_text"]) == AUTHZ_BODY_MAX_BYTES


def test_body_cap_override_clamped_to_ceiling(server):
    # An absurd override is clamped to the hard ceiling (bounded memory, no unbounded read).
    from pentest_subsystem.authz_transport import AUTHZ_BODY_MAX_BYTES_CEILING
    resp = _tx()({"url": server + "/big", "method": "GET",
                  "_authz_max_bytes": AUTHZ_BODY_MAX_BYTES_CEILING * 1000})
    assert resp["truncated"] is False
    assert len(resp["body_text"]) == AUTHZ_BODY_MAX_BYTES + 5000


def test_public_response_has_no_cookie_value(server):
    resp = _tx()({"url": server + "/setcookie", "method": "GET"})
    assert resp["headers"]["set_cookie_names"] == ["sess"]
    public = json.dumps(strip_internal(resp))
    assert "COOKIE-SECRET-VAL" not in public
    assert "_raw_set_cookies" not in public


# --------------------------- logins -----------------------------------------
def _provider(server):
    vault = InMemoryVault()
    return IdentityProvider(vault, _tx()), vault


def _identity(server, origin_recipe, ref="ident-test-0001"):
    recipe = idc.normalize_auth_recipe(origin_recipe, target_origin=server)
    return {"identity_id": ref, "credential_ref": "r-" + ref, "auth_recipe": recipe}


def test_json_bearer_login_and_session(server):
    prov, vault = _provider(server)
    vault.put("r-ident-jb", {"username": "admin@juice-sh.op", "password": _GOOD_PW})
    ident = _identity(server, {
        "kind": "JSON_BEARER", "login_url": server + "/rest/user/login", "method": "POST",
        "body_template": {"email": "{username}", "password": "{password}"},
        "token_json_path": "authentication.token", "header": "Authorization: Bearer {token}",
        "success_check": "status_in:200..299",
    }, ref="ident-jb")
    ref = prov.login(ident)
    echoed = json.loads(prov._send(prov.authorize(
        {"url": server + "/echo", "method": "GET"}, ref))["body_text"])
    assert echoed["authorization"] == "Bearer JWT-TOKEN-OK"


def test_form_cookie_with_csrf_login(server):
    prov, vault = _provider(server)
    vault.put("r-ident-dvwa", {"username": "admin", "password": _GOOD_PW})
    ident = _identity(server, {
        "kind": "FORM_COOKIE", "login_page_url": server + "/dvwa/login.php",
        "csrf_field_regex": "user_token", "login_post_url": server + "/dvwa/login.php",
        "username_field": "username", "password_field": "password",
        "extra_fields": {"Login": "Login"}, "session_cookie_names": ["PHPSESSID"],
        "success_check": "not_redirect_to:login.php",
    }, ref="ident-dvwa")
    ref = prov.login(ident)
    echoed = json.loads(prov._send(prov.authorize(
        {"url": server + "/echo", "method": "GET"}, ref))["body_text"])
    assert "PHPSESSID=authed456" in echoed["cookie"]


def test_form_cookie_without_csrf_login(server):
    prov, vault = _provider(server)
    vault.put("r-ident-dvna", {"username": "lit", "password": _GOOD_PW})
    ident = _identity(server, {
        "kind": "FORM_COOKIE", "login_page_url": server + "/dvna/login",
        "login_post_url": server + "/dvna/login", "username_field": "email",
        "password_field": "password", "session_cookie_names": ["connect.sid"],
        "success_check": "not_redirect_to:/dvna/login",
    }, ref="ident-dvna")
    ref = prov.login(ident)
    echoed = json.loads(prov._send(prov.authorize(
        {"url": server + "/echo", "method": "GET"}, ref))["body_text"])
    assert "connect.sid=authedY" in echoed["cookie"]


def test_session_paste_login(server):
    prov, vault = _provider(server)
    vault.put("r-ident-paste", {"session": {"carrier": "cookie", "name": "PHPSESSID",
                                            "value": "PASTED-SESSION"}})
    ident = _identity(server, {
        "kind": "SESSION_PASTE", "cookie_name": "PHPSESSID", "success_check": "cookie_present",
    }, ref="ident-paste")
    ref = prov.login(ident)
    echoed = json.loads(prov._send(prov.authorize(
        {"url": server + "/echo", "method": "GET"}, ref))["body_text"])
    assert "PHPSESSID=PASTED-SESSION" in echoed["cookie"]


def test_wrong_password_fails_without_secret_in_message(server):
    prov, vault = _provider(server)
    vault.put("r-ident-bad", {"username": "admin@juice-sh.op", "password": _BAD_PW})
    ident = _identity(server, {
        "kind": "JSON_BEARER", "login_url": server + "/rest/user/login", "method": "POST",
        "body_template": {"email": "{username}", "password": "{password}"},
        "token_json_path": "authentication.token", "header": "Authorization: Bearer {token}",
        "success_check": "status_in:200..299",
    }, ref="ident-bad")
    with pytest.raises(IdentityLoginError) as exc:
        prov.login(ident)
    assert exc.value.code == LOGIN_CHECK_FAILED
    assert _BAD_PW not in str(exc.value)
    assert "admin@juice-sh.op" not in str(exc.value)


def test_missing_csrf_token(server):
    prov, vault = _provider(server)
    vault.put("r-ident-nocsrf", {"username": "admin", "password": _GOOD_PW})
    ident = _identity(server, {
        "kind": "FORM_COOKIE", "login_page_url": server + "/dvna/login",
        "csrf_field_regex": "user_token", "login_post_url": server + "/dvna/login",
        "username_field": "username", "password_field": "password",
        "session_cookie_names": ["connect.sid"], "success_check": "cookie_present",
    }, ref="ident-nocsrf")
    with pytest.raises(IdentityLoginError) as exc:
        prov.login(ident)
    assert exc.value.code == CSRF_TOKEN_NOT_FOUND


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))


# --- not_redirect_to vs a RELATIVE Location (live DVWA regression) -----------------
# DVWA answers a failed login with ``Location: login.php`` while the recipe stores the
# absolute login URL; the old substring check read that as success (fail-open).
def _dvwarel_identity(server, ref, check):
    return _identity(server, {
        "kind": "FORM_COOKIE", "login_page_url": server + "/dvwarel/login.php",
        "csrf_field_regex": "user_token", "login_post_url": server + "/dvwarel/login.php",
        "username_field": "username", "password_field": "password",
        "extra_fields": {"Login": "Login"}, "session_cookie_names": ["PHPSESSID"],
        "success_check": check,
    }, ref=ref)


@pytest.mark.parametrize("check_kind", ["absolute", "relative", "rooted"])
def test_relative_location_failed_login_is_rejected(server, check_kind):
    prov, vault = _provider(server)
    vault.put("r-ident-rel-bad", {"username": "pablo", "password": "WRONG-pw-xyz"})
    pat = {"absolute": server + "/dvwarel/login.php", "relative": "login.php",
           "rooted": "/dvwarel/login.php"}[check_kind]
    ident = _dvwarel_identity(server, "ident-rel-bad", "not_redirect_to:" + pat)
    with pytest.raises(IdentityLoginError) as exc:
        prov.login(ident)
    assert exc.value.code == LOGIN_CHECK_FAILED
    assert "WRONG-pw-xyz" not in str(exc.value)


def test_relative_location_successful_login_still_passes(server):
    prov, vault = _provider(server)
    vault.put("r-ident-rel-ok", {"username": "admin", "password": _GOOD_PW})
    ident = _dvwarel_identity(server, "ident-rel-ok",
                              "not_redirect_to:" + server + "/dvwarel/login.php")
    ref = prov.login(ident)
    echoed = json.loads(prov._send(prov.authorize(
        {"url": server + "/echo", "method": "GET"}, ref))["body_text"])
    assert "PHPSESSID=authed789" in echoed["cookie"]


def test_redirect_match_normalises_default_port():
    from pentest_subsystem.authz_identity_provider import _redirect_matches
    base = "http://127.0.0.1:80/dvwa/login.php"
    assert _redirect_matches("http://127.0.0.1:80/dvwa/login.php", "login.php", base)
    assert _redirect_matches("http://127.0.0.1/dvwa/login.php", "login.php?err=1", base)
    assert not _redirect_matches("http://127.0.0.1:80/dvwa/login.php", "index.php", base)


# --- a timeout WAITING for the response must not escape the transport ----------------
# Live DVWA: Apache took 5.4 s to 500 on README.pl.md; urllib raised a raw TimeoutError
# (not URLError) from getresponse() and it aborted the whole campaign.
def test_response_timeout_is_status_zero_not_exception():
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class _Slow(BaseHTTPRequestHandler):
        def do_GET(self):
            time.sleep(1.0)
            try:
                self.send_response(500)
                self.end_headers()
            except OSError:
                pass

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Slow)
    srv.handle_error = lambda *a: None
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        out = RawLoopbackTransport(timeout=0.2)(
            {"url": f"http://127.0.0.1:{srv.server_port}/README.pl.md", "method": "GET"})
    finally:
        srv.shutdown()
        srv.server_close()
    assert out["status_code"] == 0
    assert "Timeout" in out["error"]
    assert out["body_text"] == "" and out["headers"]["location"] is None
