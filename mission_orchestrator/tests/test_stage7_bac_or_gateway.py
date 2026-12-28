"""Stage 7 BAC Lane — Open Redirect (ROCG-DR) OR-D acceptance: gateway ``run_redirect_campaign``.

End-to-end on loopback only: a fake DVWA (the four ``open_redirect/source/*.php`` sinks, via
``tests.or_dvwa_fixtures.dvwa_respond``), a fake Juice ``/redirect`` (substring allowlist of
``lib/insecurity.ts``), the real ``RawLoopbackTransport`` (``_NoRedirect``), persistent L3
broker, ``IdentityProvider`` for the identity path. Every request the fake server receives is
logged, so "zero I/O" and "never followed" are observed, not assumed.

Gates (docs/OPEN_REDIRECT_MODULE_DESIGN.md §8):
  * A5  any gate failure → BLOCKED, zero target requests, L3 token NOT consumed;
  * A6  redirects are never followed — the server log only ever holds the sink path;
  * A11 4-level DVWA sweep through the gateway → ground truth + axis REDIRECT_DIVERGENT;
  * A12 ``host_axis=false`` → no Host/X-Forwarded-Host header ever sent; ``true`` → R4 runs;
  * L3 token single-use + bound to the pack primitive; exec lock busy → BLOCKED, token kept;
  * WS5: ``open_redirect`` is a SAFE family, yet the tier still requires L3 (§10).
"""
from __future__ import annotations

import hashlib
import os
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pentest_subsystem import active_exploitation_execution as ae  # noqa: E402
from pentest_subsystem import authz_identity_contract as idc  # noqa: E402
from pentest_subsystem import csrf_probe_service as cs  # noqa: E402
from pentest_subsystem import redirect_probe_contract as oc  # noqa: E402
from pentest_subsystem import redirect_probe_service as osv  # noqa: E402
from pentest_subsystem import redirect_target_packs as rp  # noqa: E402
from pentest_subsystem.active_exploit_contract import (  # noqa: E402
    ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION)
from pentest_subsystem.active_exploitation_execution import ActiveExploitationGateway  # noqa: E402
from pentest_subsystem.authz_credential_vault import InMemoryVault  # noqa: E402
from pentest_subsystem.authz_identity_provider import IdentityProvider  # noqa: E402
from pentest_subsystem.authz_transport import RawLoopbackTransport  # noqa: E402
from pentest_subsystem.l3_approval_repository import L3ApprovalRepository  # noqa: E402
from pentest_subsystem.l3_approval_service import PersistentApprovalBroker  # noqa: E402
from pentest_subsystem.redirect_probe_repository import RedirectProbeRepository  # noqa: E402
from tests.or_dvwa_fixtures import dvwa_respond  # noqa: E402

STAGE_7_BAC_OR_GATEWAY_ACCEPTANCE = "apts-stage7-bac-or-rocg-dr-gateway-acceptance-v1"
OID = "paorch-" + "o" * 48
PW = "Or-Gw-Pw-123"
_JUICE_ALLOW = ("https://github.com/juice-shop/juice-shop", "http://leanpub.com/juice-shop")


def _md5(s):
    return hashlib.md5(s.encode()).hexdigest()  # noqa: S324 — mirrors DVWA


class _Target(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body="", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html;charset=utf-8")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _session(self):
        sid = cs.parse_cookie_header(self.headers.get("Cookie", "")).get("PHPSESSID")
        if not sid or sid not in self.server.sessions:
            sid = secrets.token_hex(8)
            self.server.sessions[sid] = {}
        return self.server.sessions[sid], f"PHPSESSID={sid}; path=/"

    def do_GET(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query, keep_blank_values=True)
        self.server.log.append({"path": parts.path, "host": self.headers.get("Host"),
                                "xfh": self.headers.get("X-Forwarded-Host")})
        sess, setc = self._session()
        if parts.path == "/dvwa/login.php":
            sess["token"] = secrets.token_hex(16)
            return self._send(200, "<form><input name='username'><input type='password' name='password'>"
                                   f"<input type='hidden' name='user_token' value='{sess['token']}'></form>",
                              headers=(("Set-Cookie", setc),))
        if parts.path.startswith("/dvwa/vulnerabilities/open_redirect/source/"):
            level = parts.path.rsplit("/", 1)[1][:-4]
            r = dvwa_respond(level, q.get("redirect", [None])[0])
            hdrs = (("Location", r["location"]),) if r.get("location") else ()
            return self._send(r["status_code"], r.get("body") or "", headers=hdrs)
        if parts.path == "/redirect":
            v = q.get("to", [""])[0]
            if any(a in v for a in _JUICE_ALLOW):
                return self._send(302, "", headers=(("Location", v),))
            return self._send(406, "Unrecognized target URL for redirect")
        if parts.path == "/private/next":       # identity-gated sink for the identity path
            if not sess.get("user"):
                return self._send(302, "", headers=(("Set-Cookie", setc), ("Location", "/dvwa/login.php")))
            return self._send(302, "", headers=(("Location", q.get("next", ["/"])[0]),))
        if parts.path == "/hostpoison":         # absolute self-redirect built from X-Forwarded-Host
            h = self.headers.get("X-Forwarded-Host") or self.headers.get("Host")
            return self._send(302, "", headers=(("Location", f"http://{h}/home"),))
        return self._send(404, "nf")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode(), keep_blank_values=True).items()}
        self.server.log.append({"path": urlsplit(self.path).path, "host": self.headers.get("Host"),
                                "xfh": None})
        sess, setc = self._session()
        ok = (form.get("user_token") == sess.get("token")
              and self.server.users.get(form.get("username")) == _md5(form.get("password", "")))
        if ok:
            sess["user"] = form["username"]
        return self._send(302, "", headers=(("Set-Cookie", setc), ("Location", "index.php" if ok else "login.php")))


@pytest.fixture()
def srv():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Target)
    httpd.daemon_threads = True
    httpd.users = {"smithy": _md5(PW)}
    httpd.sessions, httpd.log = {}, []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd, f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


# ---------------------------------------------------------------------------
# harness
# ---------------------------------------------------------------------------
def _roe(origin, **over):
    port = urlsplit(origin).port
    roe = {"active_exploitation_allowed": True,
           "allowed_action_classes": [ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION],
           "allowed_http_methods": ["GET", "POST"],
           "allowed_auth_modes": ["SELF_REGISTERED_LAB_ACCOUNT"],
           "credential_usage_allowed": True,
           "target_allowlist": [f"127.0.0.1:{port}"],
           "environment": "LAB",
           "authz": {"max_requests_total": 600, "max_pages_per_identity": 60},
           "blast_radius": {"max_mutations": 50, "max_requests": 2000, "max_duration_s": 900}}
    roe.update(over)
    return roe


def _gw(tmp_path, origin, roe=None):
    broker = PersistentApprovalBroker(L3ApprovalRepository(str(tmp_path / "l3.db")))
    gw = ActiveExploitationGateway(roe or _roe(origin), transport=RawLoopbackTransport(),
                                   oracle_fetcher=lambda: {"data": []}, approval_broker=broker,
                                   enable_classes=[ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION])
    return gw, broker


def _target(origin, path="/dvwa/vulnerabilities/open_redirect/"):
    return {"target_type": "URL", "target_value": origin + path}


def _token(broker, origin, pack_id, target=None):
    card = broker.request_approval(action_class=ACTION_CLASS_ACTIVE_EXPLOITATION,
                                   primitive_id=oc.primitive_id(pack_id), target=target or _target(origin),
                                   http_method="GET", orchestration_id=OID, reversible=True, nonce=pack_id)
    broker.approve(card["approval_id"], approver="human")
    return card["approval_id"]


def _run(gw, origin, pack, tok, target=None, **kw):
    return gw.run_redirect_campaign(OID, target or _target(origin), pack=pack, approval_token=tok,
                                    nonce=kw.pop("nonce", pack["pack_id"]), **kw)


def _sink_paths(httpd):
    return {e["path"] for e in httpd.log}


# ---------------------------------------------------------------------------
# A11 + A6 — DVWA sweep through the gateway
# ---------------------------------------------------------------------------
def test_OR_A11_gateway_sweep_reproduces_dvwa_ground_truth(srv, tmp_path):
    httpd, origin = srv
    gw, broker = _gw(tmp_path, origin)
    repo = RedirectProbeRepository(tmp_path / "m_bac_or.db")
    runs = {}
    for level in rp.DVWA_LEVELS:
        pack = rp.dvwa_pack(level)
        before = len(httpd.log)
        run = _run(gw, origin, pack, _token(broker, origin, pack["pack_id"]), repository=repo)
        runs[level] = run
        assert oc.verify_run(run) and run["stop_reason_gateway"] == "COMPLETED", (level, run)
        assert run["requests_performed"] == len(httpd.log) - before     # every send is observed
        assert run["requests_performed"] <= pack["budget"] + 1
        assert run["semantics"]["redirects_followed"] is False
    assert runs["low"]["classification"] == oc.CONFIRMED_OPEN_REDIRECT
    assert runs["low"]["confirmed_variants"] == [oc.V_R2_ABS_HTTPS]
    assert runs["medium"]["bypass_profile"] == [oc.V_PROTO_REL]
    assert runs["high"]["bypass_profile"] == [oc.V_TOKEN_QUERY_SEG]
    assert runs["impossible"]["classification"] == oc.NOT_APPLICABLE
    # A6: only the four sink paths were ever requested — nothing followed, canary never contacted
    assert _sink_paths(httpd) == {f"/dvwa/vulnerabilities/open_redirect/source/{lv}.php"
                                  for lv in rp.DVWA_LEVELS}
    assert all(e["host"] == origin.split("//")[1] for e in httpd.log)
    assert all(e["xfh"] is None for e in httpd.log)                    # A12
    stored = repo.list_runs(orchestration_id=OID)
    assert {r["run_id"] for r in stored} == {r["run_id"] for r in runs.values()}
    axis = osv.axis_divergence(list(runs.values()), orchestration_id=OID)
    assert axis["classification"] == oc.AXIS_REDIRECT_DIVERGENT


def test_OR_juice_substring_allowlist_through_gateway(srv, tmp_path):
    httpd, origin = srv
    gw, broker = _gw(tmp_path, origin)
    pack = rp.juice_pack()
    tgt = _target(origin, "/")
    run = _run(gw, origin, pack, _token(broker, origin, pack["pack_id"], tgt), target=tgt)
    assert run["classification"] == oc.CONFIRMED_OPEN_REDIRECT
    assert run["confirmed_variants"] == [oc.V_TOKEN_QUERY_FULL]
    assert _sink_paths(httpd) == {"/redirect"}


# ---------------------------------------------------------------------------
# A5 — fail-closed gates: BLOCKED, zero target requests, token not consumed
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("case", ["non_lab", "master_off", "class_not_allowed", "not_in_allowlist",
                                  "no_token", "kill_switch", "bad_pack", "wrong_primitive",
                                  "identity_required", "non_loopback"])
def test_OR_A5_gate_failure_is_blocked_with_zero_io(srv, tmp_path, case):
    httpd, origin = srv
    roe = _roe(origin)
    if case == "non_lab":
        roe["environment"] = "PROD"
    elif case == "master_off":
        roe["active_exploitation_allowed"] = False
    elif case == "class_not_allowed":
        roe["allowed_action_classes"] = [ACTION_CLASS_STATE_MUTATION]
    elif case == "not_in_allowlist":
        roe["target_allowlist"] = ["127.0.0.2:9"]
    gw, broker = _gw(tmp_path, origin, roe)
    pack = rp.dvwa_pack("low")
    tok = _token(broker, origin, pack["pack_id"])
    target = None
    if case == "no_token":
        tok = None
    elif case == "kill_switch":
        gw.halt()
    elif case == "bad_pack":
        pack = {**pack, "sink": {**pack["sink"], "baseline_value": "https://x.apts-canary.invalid/"}}
    elif case == "wrong_primitive":
        tok = _token(broker, origin, "dvwa-open-redirect-high")
    elif case == "identity_required":
        pack = {**pack, "requires_identity": True}
    elif case == "non_loopback":
        target = {"target_type": "URL", "target_value": "http://example.com/dvwa/"}
    run = _run(gw, origin, pack, tok, target=target)
    assert run["classification"] == oc.BLOCKED, (case, run.get("reason"))
    assert run["requests_performed"] == 0 and httpd.log == [], case
    assert oc.verify_run(run)


def test_OR_L3_token_single_use_and_bound(srv, tmp_path):
    httpd, origin = srv
    gw, broker = _gw(tmp_path, origin)
    pack = rp.dvwa_pack("impossible")
    tok = _token(broker, origin, pack["pack_id"])
    first = _run(gw, origin, pack, tok)
    assert first["classification"] == oc.NOT_APPLICABLE
    n = len(httpd.log)
    again = _run(gw, origin, pack, tok, nonce="replay")
    assert again["classification"] == oc.BLOCKED and "APPROVAL_INVALID" in again["reason"]
    assert len(httpd.log) == n


def test_OR_exec_lock_busy_blocks_before_token_is_spent(srv, tmp_path):
    httpd, origin = srv
    gw, broker = _gw(tmp_path, origin)
    pack = rp.dvwa_pack("low")
    tok = _token(broker, origin, pack["pack_id"])
    lock = threading.Lock()
    lock.acquire()
    busy = _run(gw, origin, pack, tok, exec_lock=lock)
    assert busy["classification"] == oc.BLOCKED and busy["reason"] == "ORIGIN_BUSY"
    assert httpd.log == []
    lock.release()
    ok = _run(gw, origin, pack, tok, exec_lock=lock)        # the same token still works
    assert ok["classification"] == oc.CONFIRMED_OPEN_REDIRECT
    assert lock.acquire(blocking=False)                      # released after the run
    lock.release()


def test_OR_A4_payload_refused_before_token(srv, tmp_path, monkeypatch):
    httpd, origin = srv
    gw, broker = _gw(tmp_path, origin)
    pack = rp.dvwa_pack("low")
    tok = _token(broker, origin, pack["pack_id"])
    real = oc.render_variant

    def evil(vid, **kw):
        r = real(vid, **kw)
        return dict(r, value="//evil.example/x") if r and vid == oc.V_PROTO_REL else r
    monkeypatch.setattr(oc, "render_variant", evil)
    run = _run(gw, origin, pack, tok)
    assert run["classification"] == oc.BLOCKED and run["reason"].startswith("PAYLOAD_REFUSED")
    assert httpd.log == []
    monkeypatch.setattr(oc, "render_variant", real)
    assert _run(gw, origin, pack, tok)["classification"] == oc.CONFIRMED_OPEN_REDIRECT   # token unspent


# ---------------------------------------------------------------------------
# kill-switch mid-run, budget, A12 host axis, identity path
# ---------------------------------------------------------------------------
def test_OR_budget_caps_requests(srv, tmp_path):
    httpd, origin = srv
    gw, broker = _gw(tmp_path, origin)
    pack = rp.dvwa_pack("impossible")
    pack = oc.normalize_pack({**pack, "budget": 3})
    run = _run(gw, origin, pack, _token(broker, origin, pack["pack_id"]))
    assert run["requests_performed"] == 4 == len(httpd.log)            # N0 + 3
    assert run["stop_reason_gateway"] == "COMPLETED"        # the pack budget trims the plan itself
    assert any(a["reason"] == "BUDGET" for a in run["attempts"])


def test_OR_roe_request_cap_is_respected(srv, tmp_path):
    httpd, origin = srv
    gw, broker = _gw(tmp_path, origin, _roe(origin, authz={"max_requests_total": 2}))
    pack = rp.dvwa_pack("impossible")
    run = _run(gw, origin, pack, _token(broker, origin, pack["pack_id"]))
    assert run["requests_performed"] == 2 == len(httpd.log)
    assert run["stop_reason_gateway"] == "BUDGET_EXHAUSTED"  # RoE cap below the plan → gateway halt
    assert any(a["reason"] == "STOPPED_BUDGET" for a in run["attempts"])
    assert run["classification"] != oc.CONFIRMED_OPEN_REDIRECT


def test_OR_kill_switch_mid_run(srv, tmp_path, monkeypatch):
    httpd, origin = srv
    gw, broker = _gw(tmp_path, origin)
    pack = rp.dvwa_pack("impossible")
    real = osv.classify_attempt
    calls = {"n": 0}

    def tripping(*a, **k):
        calls["n"] += 1
        if calls["n"] == 3:
            gw.halt()
        return real(*a, **k)
    monkeypatch.setattr(osv, "classify_attempt", tripping)
    run = _run(gw, origin, pack, _token(broker, origin, pack["pack_id"]))
    assert run["stop_reason_gateway"] == "KILL_SWITCH"
    assert run["requests_performed"] == 3 == len(httpd.log)
    assert run["classification"] != oc.CONFIRMED_OPEN_REDIRECT


def test_OR_A12_host_axis_on_runs_r4(srv, tmp_path):
    httpd, origin = srv
    gw, broker = _gw(tmp_path, origin)
    pack = oc.normalize_pack({"pack_id": "lab-hostpoison", "app": "lab",
                              "sink": {"path": "/hostpoison", "param": "u", "baseline_value": "/home"},
                              "requires_identity": False, "host_axis": True})
    tgt = _target(origin, "/")
    run = _run(gw, origin, pack, _token(broker, origin, pack["pack_id"], tgt), target=tgt)
    assert run["classification"] == oc.CONFIRMED_HOST_POISONED_REDIRECT
    assert run["confirmed_variants"] == [oc.V_R4_XFH]
    H = run["canary_host"]
    assert [e["xfh"] for e in httpd.log if e["xfh"]] == [H]            # header carried only H
    assert _sink_paths(httpd) == {"/hostpoison"}


def _identity(origin, state=idc.STATE_APPROVED):
    recipe = idc.normalize_auth_recipe({
        "kind": "FORM_COOKIE", "login_page_url": origin + "/dvwa/login.php",
        "login_post_url": origin + "/dvwa/login.php", "username_field": "username",
        "password_field": "password", "csrf_field_regex": "user_token",
        "extra_fields": {"Login": "Login"}, "session_cookie_names": ["PHPSESSID"],
        "success_check": f"not_redirect_to:{origin}/dvwa/login.php"}, target_origin=origin)
    iid = idc.identity_id(origin, "smithy")
    return idc.seal_identity({
        "identity_id": iid, "label": "smithy", "target_origin": origin, "role_label": "user",
        "role_rank": 1, "auth_recipe": recipe, "credential_kind": "PASSWORD",
        "credential_ref": "apts-dmi-at/" + iid, "username_hint": "", "state": state,
        "approval_id": "appr-x", "last_login_check": None, "expires_at": None})


def _private_pack():
    return oc.normalize_pack({"pack_id": "lab-private-next", "app": "lab",
                              "sink": {"path": "/private/next", "param": "next", "baseline_value": "/home"},
                              "requires_identity": True})


def test_OR_identity_path_logs_in_and_confirms(srv, tmp_path):
    httpd, origin = srv
    gw, broker = _gw(tmp_path, origin)
    ident = _identity(origin)
    vault = InMemoryVault()
    vault.put(ident["credential_ref"], {"username": "smithy", "password": PW})
    provider = IdentityProvider(vault, RawLoopbackTransport())
    pack = _private_pack()
    tgt = _target(origin, "/")
    run = _run(gw, origin, pack, _token(broker, origin, pack["pack_id"], tgt), target=tgt,
               identity=ident, provider=provider)
    assert run["classification"] == oc.CONFIRMED_OPEN_REDIRECT, run["reason"]
    assert run["identity_id"] == ident["identity_id"]
    assert run["requests_performed"] == len(httpd.log)                 # login round-trips counted


def test_OR_identity_pending_is_blocked(srv, tmp_path):
    httpd, origin = srv
    gw, broker = _gw(tmp_path, origin)
    provider = IdentityProvider(InMemoryVault(), RawLoopbackTransport())
    pack = _private_pack()
    tgt = _target(origin, "/")
    run = _run(gw, origin, pack, _token(broker, origin, pack["pack_id"], tgt), target=tgt,
               identity=_identity(origin, state=idc.STATE_PENDING), provider=provider)
    assert run["classification"] == oc.BLOCKED and run["reason"] == "IDENTITY_NOT_APPROVED"
    assert httpd.log == []


def test_OR_bad_password_is_inconclusive_never_confirmed(srv, tmp_path):
    httpd, origin = srv
    gw, broker = _gw(tmp_path, origin)
    ident = _identity(origin)
    vault = InMemoryVault()
    vault.put(ident["credential_ref"], {"username": "smithy", "password": "wrong"})
    pack = _private_pack()
    tgt = _target(origin, "/")
    run = _run(gw, origin, pack, _token(broker, origin, pack["pack_id"], tgt), target=tgt,
               identity=ident, provider=IdentityProvider(vault, RawLoopbackTransport()))
    assert run["classification"] == oc.INCONCLUSIVE
    assert run["stop_reason_gateway"].startswith("LOGIN_FAILED")


# ---------------------------------------------------------------------------
# WS5 family map
# ---------------------------------------------------------------------------
def test_OR_family_is_safe_but_tier_still_needs_l3(srv, tmp_path):
    assert ae.weakness_family_safety_class({"family": "open_redirect"}) == ae.SAFETY_SAFE_AUTONOMOUS
    assert "open_redirect" not in ae._L3_WEAKNESS_FAMILIES
    httpd, origin = srv
    gw, _broker = _gw(tmp_path, origin)
    run = _run(gw, origin, rp.dvwa_pack("low"), None)
    assert run["classification"] == oc.BLOCKED and run["reason"] == "REVIEW_REQUIRED_L3"
    assert httpd.log == []
