"""Stage 7 BAC Lane — CSRF-MF fase MF-1: gateway carry live + guard field + guard kredensial.

Rancangan: docs/RANCANGAN_BAC_CSRF_MULTIFIELD_CREDENTIAL_BLANK.md (D8–D10).
Fake app di loopback meniru pola DVNA ``userEditSubmit`` (core/appHandler.js):
  * ``id`` diambil dari body (tanpa cek kepemilikan), tanpa token anti-CSRF;
  * password ``""`` → blok ganti-password dilewati; password HILANG → error (DVNA: TypeError,
    request menggantung) dan tak ada perubahan; email/name di-update dari body;
  * cookie sesi ``connect.sid`` tanpa SameSite (Chromium Lax-by-default).

Kriteria penerimaan:
  F1 Pack v2 (value=name, carry=email, blank=password,cpassword) → CONFIRMED_CSRF CONDITIONAL;
     name & email kembali ke nilai awal, password tak berubah; tiap POST membawa password ""
     dan email asli; record hanya memuat digest nilai carry.
  F2 App yang ikut mengubah email (kolateral) → tak pernah CONFIRMED; reasons memuat
     COLLATERAL_FIELD_CHANGED; state tetap dipulihkan & terverifikasi.
  F3 Form membawa hidden field kredensial bernilai → BLOCKED CREDENTIAL_VALUE_REFUSED, nol POST.
  F4 Field carry tak ada di form → INCONCLUSIVE ACTION_FORM_CARRY_MISSING, nol POST.
  F5 Pack v1 (tanpa carry) pada app yang sama → engine lama: request tanpa password → app
     error → kontrol positif gagal (INCONCLUSIVE), membuktikan perlunya pack v2.

Run: python tests/test_stage7_bac_csrf_mf1_gateway.py  (atau via pytest)
"""
import json
import os
import secrets
import sys
import threading
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import csrf_probe_contract as cc
from test_stage7_bac_csrf_probe import _identity, _run, _variants

STAGE_7_BAC_CSRF_MF1_ACCEPTANCE = "apts-stage7-bac-csrf-mf1-gateway-acceptance-v1"
PW = "DvnaPw-UNIQUE-991"
EMAIL = "alice-unique@lab.test"


class _Dvna(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body="", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _user(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "connect.sid" and v in self.server.sessions:
                return self.server.sessions[v]
        return None

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode(),
                                             keep_blank_values=True).items()}

    def do_GET(self):
        uid = self._user()
        if self.path.startswith("/login"):
            return self._send(200, '<form method="post" action="/login"><input name="username">'
                                   '<input type="password" name="password"></form>')
        if uid is None:
            return self._send(302, "", [("Location", "/login")])
        if self.path.startswith("/app/useredit"):
            u = self.server.users[uid]
            extra = self.server.extra_hidden
            return self._send(200, (
                '<form method="post" action="/app/useredit">'
                f'<input type="hidden" name="id" value="{uid}">{extra}'
                f'<input name="name" value="{escape(u["name"])}">'
                f'<input name="email" value="{escape(u["email"])}">'
                '<input type="password" name="password"><input type="password" name="cpassword">'
                '<input type="submit" value="Submit"></form>'))
        return self._send(200, "<p>learn</p>")

    def do_POST(self):
        b = self._body()
        if self.path == "/login":
            for uid, u in self.server.users.items():
                if b.get("username") == u["login"] and b.get("password") == u["password"]:
                    sid = secrets.token_hex(8)
                    self.server.sessions[sid] = uid
                    return self._send(302, "", [("Location", "/learn"),
                                                ("Set-Cookie", f"connect.sid={sid}; Path=/; HttpOnly")])
            return self._send(302, "", [("Location", "/login")])
        uid = self._user()
        if uid is None:
            return self._send(302, "", [("Location", "/login")])
        if self.path == "/app/useredit":
            self.server.posts.append(dict(b))
            if "password" not in b:  # DVNA: undefined.length -> TypeError
                return self._send(500, "TypeError")
            u = self.server.users.get(int(b.get("id") or 0))
            if u is None:
                return self._send(404, "no user")
            if len(b["password"]) > 0:
                u["password"] = b["password"]
            u["name"], u["email"] = b.get("name", ""), b.get("email", "")
            if self.server.collateral and u["name"].startswith("aptscsrf"):
                u["email"] = u["email"] + ".x"
            return self._send(200, "<p>updated</p>")
        return self._send(404, "")


def _dvna(*, collateral=False, extra_hidden=""):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Dvna)
    httpd.users = {1: {"login": "alice", "password": PW, "name": "Alice", "email": EMAIL}}
    httpd.sessions, httpd.posts = {}, []
    httpd.collateral, httpd.extra_hidden = collateral, extra_hidden
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


def _ident(origin):
    return _identity(origin, "alice", {
        "kind": "FORM_COOKIE", "login_page_url": origin + "/login",
        "login_post_url": origin + "/login", "username_field": "username",
        "password_field": "password", "session_cookie_names": ["connect.sid"],
        "success_check": f"not_redirect_to:{origin}/login"})


def _pack(**action_over):
    action = {"path": "/app/useredit", "method": "POST", "encoding": "form",
              "value_fields": ["name"], "carry_fields": ["email"],
              "credential_blank_fields": ["cpassword", "password"]}
    action.update(action_over)
    return {"pack_id": "gen-csrf-aaaaaaaaaaaa", "title": "mf1", "form_page": "/app/useredit",
            "action": {k: v for k, v in action.items() if v is not None},
            "state_probe": {"kind": "FORM_FIELD", "path": "/app/useredit", "field": "name"},
            "canary_prefix": "aptscsrf", "budget": 160}


def _go(tmp_path, httpd, origin, pack):
    return _run(tmp_path, origin, _ident(origin), {"username": "alice", "password": PW}, pack)


def test_f1_dvna_useredit_confirmed_restored_password_untouched(tmp_path):
    httpd, origin = _dvna()
    try:
        run = _go(tmp_path, httpd, origin, _pack())
        assert cc.verify_run(run)
        assert run["classification"] == cc.CONFIRMED_CSRF, run["decision"]
        assert run["delivery"]["delivery"] == cc.DELIVERY_CONDITIONAL
        v = _variants(run)
        assert v[cc.V0_LEGIT_CONTROL] == "CHANGED" and v[cc.X1_CROSS_ORIGIN] == "CHANGED"
        assert run["restore_verified"] is True
        u = httpd.users[1]
        assert (u["name"], u["email"], u["password"]) == ("Alice", EMAIL, PW)
        assert httpd.posts and all(p["password"] == "" and p["cpassword"] == ""
                                   and p["email"] == EMAIL and p["id"] == "1" for p in httpd.posts)
        assert all(e["guard"]["collateral_changed"] is False for e in run["events"])
        blob = json.dumps(run)
        assert EMAIL not in blob and PW not in blob
        x1 = next(e for e in run["events"] if e["variant_id"] == cc.X1_CROSS_ORIGIN)
        assert x1["request"]["field_names"] == ["cpassword", "email", "id", "name", "password"]
    finally:
        httpd.shutdown()


def test_f2_collateral_change_never_confirmed_and_restored(tmp_path):
    httpd, origin = _dvna(collateral=True)
    try:
        run = _go(tmp_path, httpd, origin, _pack())
        assert run["classification"] != cc.CONFIRMED_CSRF
        assert "COLLATERAL_FIELD_CHANGED" in run["decision"]["reasons"]
        assert run["decision"]["collateral_variants"] == [cc.V0_LEGIT_CONTROL]
        assert run["events"][0]["guard"]["collateral_changed"] is True
        assert run["restore_verified"] is True
        assert (httpd.users[1]["name"], httpd.users[1]["email"]) == ("Alice", EMAIL)
    finally:
        httpd.shutdown()


def test_f3_credential_value_refused_zero_post(tmp_path):
    httpd, origin = _dvna(extra_hidden='<input type="hidden" name="pwd_hash" value="abc123">')
    try:
        run = _go(tmp_path, httpd, origin, _pack())
        assert run["classification"] == cc.BLOCKED
        assert run["failed_rule_ids"] == ["CREDENTIAL_VALUE_REFUSED:pwd_hash"]
        assert httpd.posts == []
        assert httpd.users[1]["name"] == "Alice"
    finally:
        httpd.shutdown()


def test_f4_carry_missing_zero_post(tmp_path):
    httpd, origin = _dvna()
    try:
        run = _go(tmp_path, httpd, origin, _pack(carry_fields=["bio"]))
        assert run["classification"] == cc.INCONCLUSIVE
        assert run["decision"]["reasons"] == ["ACTION_FORM_CARRY_MISSING"]
        assert run["stop_reason"] == "ACTION_FORM_CARRY_MISSING"
        assert httpd.posts == []
    finally:
        httpd.shutdown()


def test_f5_v1_pack_fails_positive_control_on_dvna_pattern(tmp_path):
    httpd, origin = _dvna()
    try:
        run = _go(tmp_path, httpd, origin, _pack(carry_fields=None, credential_blank_fields=None))
        assert run["classification"] == cc.INCONCLUSIVE
        assert "POSITIVE_CONTROL_FAILED" in run["decision"]["reasons"]
        assert all("password" not in p for p in httpd.posts)
        assert httpd.users[1]["email"] == EMAIL
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
