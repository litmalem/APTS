"""Stage 7 BAC Lane — File Inclusion gateway (FI-C + FI-D) acceptance: ``run_fi_campaign``.

End-to-end on loopback only: a fake DVWA (exact per-level filters of
``vulnerabilities/fi/source/*.php``, PHP include semantics on Windows with
``display_errors=On``, real RFI via ``urlopen`` to the APTS listener), the real
``RawLoopbackTransport``, ``IdentityProvider`` (FORM_COOKIE login), persistent L3 broker and
the real ``OobListener`` with the additive ``serve_body``.

Proves (docs/BAC_FILE_INCLUSION_PROPOSAL.md §7):
  * G1  4-level sweep through the gateway reproduces the DVWA ground truth, RFI proven by
        a real listener hit + served T2, records sealed + persisted (A11 live-shape);
  * G2  every gate failure → BLOCKED with ZERO target requests and no listener (A5);
  * G3  the L3 token is single-use and bound to the pack primitive;
  * G4  a closed-grammar refusal happens BEFORE the L3 token is spent (A7 at gateway);
  * G5  an unauthenticated session is INCONCLUSIVE, never exploited;
  * G6  budget exhaustion stops early with a sealed partial;
  * G7  listener without ``serve_body`` is byte-identical to the SSRF behaviour (A9);
  * G8  WS5: ``file_inclusion`` is an L3 family.
"""
from __future__ import annotations

import base64
import fnmatch
import hashlib
import ntpath
import os
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, unquote, urlsplit
from urllib.request import urlopen

import pytest

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pentest_subsystem import authz_identity_contract as idc  # noqa: E402
from pentest_subsystem import csrf_probe_service as cs
from pentest_subsystem import fi_probe_contract as fc
from pentest_subsystem import fi_target_packs as packs
from pentest_subsystem import active_exploitation_execution as ae
from pentest_subsystem.active_exploit_contract import ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION
from pentest_subsystem.active_exploitation_execution import ActiveExploitationGateway
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_identity_provider import IdentityProvider
from pentest_subsystem.authz_transport import RawLoopbackTransport
from pentest_subsystem.fi_probe_repository import FiProbeRepository
from pentest_subsystem.l3_approval_repository import L3ApprovalRepository
from pentest_subsystem.l3_approval_service import PersistentApprovalBroker
from pentest_subsystem.ssrf_oob_listener import OobListener

STAGE_7_BAC_FI_GATEWAY_ACCEPTANCE = "apts-stage7-bac-fi-scc-dr-gateway-acceptance-v1"
OID = "paorch-" + "f" * 48
PW = "DvwaPw-FI-123"

_CWD = r"C:\xampp\htdocs\DVWA\vulnerabilities\fi"
_ROBOTS = "User-agent: *\nDisallow: /\n"
_WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
_FS = {
    r"c:\xampp\htdocs\dvwa\robots.txt": _ROBOTS,
    r"c:\windows\win.ini": _WIN_INI,
    r"c:\xampp\htdocs\dvwa\vulnerabilities\fi\index.php": "<?php\ndefine('DVWA_WEB_PAGE_TO_ROOT', '../../');\n?>\n",
    r"c:\xampp\htdocs\dvwa\vulnerabilities\fi\include.php": "<?php echo 'menu'; ?>",
}
_PAGE = "<html><h1>Vulnerability: File Inclusion</h1>[file1.php] - [file2.php]</html>"


def _md5(s):
    return hashlib.md5(s.encode()).hexdigest()  # noqa: S324 — mirrors DVWA


def _warning(arg):
    return (f"<br />\n<b>Warning</b>:  include({arg}): Failed to open stream: No such file or "
            f"directory in <b>{_CWD}\\index.php</b> on line <b>36</b><br />\n")


def _read(path):
    if any(seg not in (".", "..") and set(seg) == {"."} for seg in path.replace("/", "\\").split("\\")):
        return None
    full = ntpath.normpath(path if path[1:2] == ":" else ntpath.join(_CWD, path))
    return _FS.get(full.lower())


def _include(v):
    if v.startswith("php://filter/convert.base64-encode/resource="):
        c = _read(v.split("resource=", 1)[1])
        return _warning(v) if c is None else base64.b64encode(c.encode()).decode()
    if v.startswith("http://"):
        try:
            with urlopen(v, timeout=3) as r:  # noqa: S310 — fake target, loopback listener only
                return r.read().decode()
        except (HTTPError, URLError, OSError, ValueError):
            return _warning(v)
    if v.startswith("file://"):
        p = v[len("file://"):]
        c = _read(p[1:] if p[:1] == "/" and p[2:3] == ":" else p)
    elif "://" in v:
        c = None
    else:
        c = _read(v)
    if c is None:
        return _warning(v)
    return "menu" if c.startswith("<?php") else c


class _Dvwa(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _cookies(self):
        return cs.parse_cookie_header(self.headers.get("Cookie", ""))

    def _session(self):
        sid = self._cookies().get("PHPSESSID")
        if not sid or sid not in self.server.sessions:
            sid = secrets.token_hex(8)
            self.server.sessions[sid] = {}
        return self.server.sessions[sid], f"PHPSESSID={sid}; path=/"

    def _send(self, code, body="", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html;charset=utf-8")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.server.requests += 1
        parts = urlsplit(self.path)
        sess, setc = self._session()
        if parts.path == "/dvwa/login.php":
            sess["token"] = secrets.token_hex(16)
            return self._send(200, "<form action='login.php' method='post'>"
                                   "<input type='text' name='username'><input type='password' name='password'>"
                                   f"<input type='hidden' name='user_token' value='{sess['token']}'></form>",
                              headers=(("Set-Cookie", setc),))
        if parts.path == "/dvwa/robots.txt":
            return self._send(200, _ROBOTS)
        if parts.path == "/dvwa/vulnerabilities/fi/":
            if not sess.get("user"):
                return self._send(302, "", headers=(("Set-Cookie", setc), ("Location", "../../login.php")))
            raw = parse_qs(parts.query, keep_blank_values=True).get("page", [""])[0]
            v = unquote(raw) if "%" in raw else raw
            level = self._cookies().get("security", "impossible")
            if level == "medium":
                for s in ("http://", "https://"):
                    v = v.replace(s, "")
                for s in ("../", "..\\"):
                    v = v.replace(s, "")
            elif level == "high":
                if not fnmatch.fnmatchcase(v, "file*") and v != "include.php":
                    return self._send(200, "ERROR: File not found!")
            elif level == "impossible":
                if v not in ("include.php", "file1.php", "file2.php", "file3.php"):
                    return self._send(200, "ERROR: File not found!")
            self.server.levels_seen.add(level)
            return self._send(200, _include(v) + _PAGE)
        return self._send(404, "nf")

    def do_POST(self):
        self.server.requests += 1
        n = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode(), keep_blank_values=True).items()}
        sess, setc = self._session()
        if urlsplit(self.path).path == "/dvwa/login.php":
            ok = (form.get("user_token") == sess.get("token")
                  and self.server.users.get(form.get("username")) == _md5(form.get("password", "")))
            if ok:
                sess["user"] = form["username"]
            return self._send(302, "", headers=(("Set-Cookie", setc), ("Location", "index.php" if ok else "login.php")))
        return self._send(404, "nf")


@pytest.fixture()
def dvwa():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Dvwa)
    httpd.daemon_threads = True
    httpd.users = {"smithy": _md5(PW)}
    httpd.sessions, httpd.requests, httpd.levels_seen = {}, 0, set()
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


def _identity(origin, state=idc.STATE_APPROVED, label="smithy"):
    recipe = idc.normalize_auth_recipe({
        "kind": "FORM_COOKIE", "login_page_url": origin + "/dvwa/login.php",
        "login_post_url": origin + "/dvwa/login.php", "username_field": "username",
        "password_field": "password", "csrf_field_regex": "user_token",
        "extra_fields": {"Login": "Login"}, "session_cookie_names": ["PHPSESSID"],
        "success_check": f"not_redirect_to:{origin}/dvwa/login.php"}, target_origin=origin)
    iid = idc.identity_id(origin, label)
    return idc.seal_identity({
        "identity_id": iid, "label": label, "target_origin": origin, "role_label": "user",
        "role_rank": 1, "auth_recipe": recipe, "credential_kind": "PASSWORD",
        "credential_ref": "apts-dmi-at/" + iid, "username_hint": "", "state": state,
        "approval_id": "appr-x", "last_login_check": None, "expires_at": None})


class _CountingListener(OobListener):
    created = 0

    def __init__(self, *a, **k):
        type(self).created += 1
        super().__init__(*a, **k)


def _setup(tmp_path, origin, *, password=PW, roe=None):
    ident = _identity(origin)
    vault = InMemoryVault()
    vault.put(ident["credential_ref"], {"username": "smithy", "password": password})
    broker = PersistentApprovalBroker(L3ApprovalRepository(str(tmp_path / "l3.db")))
    gw = ActiveExploitationGateway(roe or _roe(origin), transport=RawLoopbackTransport(),
                                   oracle_fetcher=lambda: {"data": []}, approval_broker=broker,
                                   enable_classes=[ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION])
    return gw, broker, IdentityProvider(vault, RawLoopbackTransport()), ident


def _target(origin):
    return {"target_type": "URL", "target_value": origin + "/dvwa/vulnerabilities/fi/"}


def _token(broker, origin, pack_id, nonce=None):
    card = broker.request_approval(action_class=ACTION_CLASS_ACTIVE_EXPLOITATION,
                                   primitive_id=fc.primitive_id(pack_id), target=_target(origin),
                                   http_method="GET", orchestration_id=OID, reversible=True,
                                   nonce=nonce or pack_id)
    broker.approve(card["approval_id"], approver="human")
    return card["approval_id"]


def _run(gw, provider, ident, origin, pack, tok, **kw):
    _CountingListener.created = 0
    return gw.run_fi_campaign(OID, _target(origin), identity=ident, provider=provider, pack=pack,
                              approval_token=tok, nonce=kw.pop("nonce", pack["pack_id"]),
                              listener_factory=_CountingListener, **kw)


def _confirmed(run):
    return {a["variant_id"] for a in run["attempts"] if a["verdict"] == fc.A_CONFIRMED}


# ---------------------------------------------------------------------------
# G1 — 4-level sweep through the gateway
# ---------------------------------------------------------------------------
def test_FI_G1_gateway_sweep_reproduces_dvwa_ground_truth(dvwa, tmp_path):
    httpd, origin = dvwa
    gw, broker, provider, ident = _setup(tmp_path, origin)
    repo = FiProbeRepository(tmp_path / "m_bac_fi.db")
    runs, docroot = {}, None
    for level in packs.DVWA_LEVELS:
        pack = packs.dvwa_pack(level)
        tok = _token(broker, origin, pack["pack_id"])
        run = _run(gw, provider, ident, origin, pack, tok, repository=repo, prior_docroot=docroot)
        runs[level] = run
        docroot = docroot or run["docroot"]
        assert fc.verify_run(run) and run["stop_reason"] == "COMPLETED", (level, run.get("stop_reason"))
        assert run["requests_performed"] <= pack["budget"] + 8
        assert run["semantics"]["authorization_minted"] is False
    assert httpd.levels_seen == set(packs.DVWA_LEVELS)   # cookie overlay forced each level
    assert runs["low"]["classification"] == fc.CONFIRMED_RFI
    assert {fc.V_PLAIN_REL, fc.V_FILE_SCHEME_ABS, fc.V_PHP_FILTER_B64, fc.V_RFI_HTTP} <= _confirmed(runs["low"])
    assert runs["low"]["docroot"] == {"flavor": "windows", "docroot": r"C:\xampp\htdocs"}
    assert {fc.V_NESTED_DOTDOT, fc.V_RFI_SCHEME_NESTED} <= _confirmed(runs["medium"])
    assert fc.V_RFI_HTTP not in _confirmed(runs["medium"])
    assert _confirmed(runs["high"]) == {fc.V_FILE_SCHEME_ABS, fc.V_GLOB_PREFIX_DOTDOT}
    assert runs["high"]["docroot_source"] == "AXIS_PRIOR_RUN"
    assert runs["impossible"]["classification"] == fc.NOT_APPLICABLE
    rfi = [a for a in runs["low"]["attempts"] if a["variant_id"] == fc.V_RFI_HTTP][0]
    assert rfi["reason"] == "REMOTE_CONTENT_INCLUDED"
    assert runs["low"]["oob"]["listener_port"] and runs["low"]["oob"]["listener_bind"] == "127.0.0.1"
    stored = repo.list_runs(orchestration_id=OID)
    assert {r["run_id"] for r in stored} == {r["run_id"] for r in runs.values()}
    from pentest_subsystem import fi_probe_service as fs
    axis = fs.axis_divergence(list(runs.values()), orchestration_id=OID)
    assert axis["classification"] == fc.AXIS_INCLUSION_DIVERGENT


# ---------------------------------------------------------------------------
# G2 — fail-closed gates: zero target requests, no listener
# ---------------------------------------------------------------------------
def _blocked_case(tmp_path, origin, case):
    roe = _roe(origin)
    ident = None
    if case == "non_lab":
        roe["environment"] = "PROD"
    elif case == "master_off":
        roe["active_exploitation_allowed"] = False
    elif case == "class_not_allowed":
        roe["allowed_action_classes"] = [ACTION_CLASS_STATE_MUTATION]
    elif case == "not_in_allowlist":
        # NB: AE-LOOPBACK matches the allowlist by SUBSTRING (pre-existing), so a value
        # that is a prefix of the live port (e.g. "127.0.0.1:1") would wrongly pass.
        roe["target_allowlist"] = ["127.0.0.2:9"]
    gw, broker, provider, ident0 = _setup(tmp_path, origin, roe=roe)
    ident = ident0
    pack = packs.dvwa_pack("low")
    tok = _token(broker, origin, pack["pack_id"])
    if case == "no_token":
        tok = None
    elif case == "kill_switch":
        gw.halt()
    elif case == "identity_pending":
        ident = _identity(origin, state=idc.STATE_PENDING)
    elif case == "origin_mismatch":
        ident = _identity("http://127.0.0.1:1")
    elif case == "invalid_pack":
        pack = {**pack, "variants": ["EVAL_ME"]}
    return _run(gw, provider, ident, origin, pack, tok)


@pytest.mark.parametrize("case, reason", [
    ("no_token", "REVIEW_REQUIRED_L3"), ("kill_switch", "KILL_SWITCH"), ("non_lab", "AE-ENV"),
    ("master_off", "AE-MASTER"), ("class_not_allowed", "AE-CLASS"), ("not_in_allowlist", "AE-LOOPBACK"),
    ("identity_pending", "IDENTITY_NOT_APPROVED"), ("origin_mismatch", "IDENTITY_ORIGIN_MISMATCH"),
    ("invalid_pack", "PACK_INVALID"),
])
def test_FI_G2_gate_failure_blocks_with_zero_io(dvwa, tmp_path, case, reason):
    httpd, origin = dvwa
    run = _blocked_case(tmp_path, origin, case)
    assert run["classification"] == fc.BLOCKED
    assert any(reason in r for r in run["failed_rule_ids"]), run["failed_rule_ids"]
    assert run["requests_performed"] == 0 and httpd.requests == 0
    assert _CountingListener.created == 0
    assert fc.verify_run(run)


def test_FI_G2_non_loopback_target_blocked():
    gw = ActiveExploitationGateway(_roe("http://127.0.0.1:80", target_allowlist=[]),
                                   transport=lambda d: (_ for _ in ()).throw(AssertionError("no I/O")),
                                   oracle_fetcher=lambda: {"data": []})
    run = gw.run_fi_campaign(OID, {"target_value": "http://10.0.0.7/dvwa/vulnerabilities/fi/"},
                             identity=_identity("http://127.0.0.1:80"), provider=None,
                             pack=packs.dvwa_pack("low"), approval_token="t")
    assert run["classification"] == fc.BLOCKED and run["requests_performed"] == 0


# ---------------------------------------------------------------------------
# G3 — L3 token single-use + bound to the pack primitive
# ---------------------------------------------------------------------------
def test_FI_G3_token_single_use_and_primitive_bound(dvwa, tmp_path):
    httpd, origin = dvwa
    gw, broker, provider, ident = _setup(tmp_path, origin)
    low, high = packs.dvwa_pack("low"), packs.dvwa_pack("high")
    tok = _token(broker, origin, low["pack_id"])
    first = _run(gw, provider, ident, origin, low, tok)
    assert first["classification"] in fc.CONFIRMED_CLASSES
    before = httpd.requests
    again = _run(gw, provider, ident, origin, low, tok, nonce="again")
    assert again["classification"] == fc.BLOCKED and any("APPROVAL_INVALID" in r for r in again["failed_rule_ids"])
    other = _run(gw, provider, ident, origin, high, _token(broker, origin, low["pack_id"], nonce="x2"))
    assert other["classification"] == fc.BLOCKED and any("APPROVAL_INVALID" in r for r in other["failed_rule_ids"])
    assert httpd.requests == before


# ---------------------------------------------------------------------------
# G4 — grammar refusal before the token is spent
# ---------------------------------------------------------------------------
def test_FI_G4_refusal_before_token_is_consumed(dvwa, tmp_path):
    httpd, origin = dvwa
    gw, broker, provider, ident = _setup(tmp_path, origin)
    pack = packs.dvwa_pack("high")
    tok = _token(broker, origin, pack["pack_id"])
    bad = _run(gw, provider, ident, origin, pack, tok,
               prior_docroot={"flavor": "posix", "docroot": "/srv/.git"})
    assert bad["classification"] == fc.BLOCKED
    assert any("PAYLOAD_REFUSED" in r for r in bad["failed_rule_ids"])
    assert httpd.requests == 0
    ok = _run(gw, provider, ident, origin, pack, tok, nonce="retry")   # token still valid
    assert ok["classification"] != fc.BLOCKED


# ---------------------------------------------------------------------------
# G5 — unauthenticated session is never exploited
# ---------------------------------------------------------------------------
def test_FI_G5_unauthenticated_session_is_inconclusive(dvwa, tmp_path):
    _httpd, origin = dvwa
    gw, broker, provider, ident = _setup(tmp_path, origin, password="wrong-password")
    pack = packs.dvwa_pack("low")
    run = _run(gw, provider, ident, origin, pack, _token(broker, origin, pack["pack_id"]))
    assert run["classification"] == fc.INCONCLUSIVE and not run["confirmed_kinds"]
    assert run["stop_reason"] in ("SESSION_NOT_AUTHENTICATED",) or run["stop_reason"].startswith("LOGIN_FAILED")


# ---------------------------------------------------------------------------
# G6 — budget exhaustion
# ---------------------------------------------------------------------------
def test_FI_G6_budget_exhaustion_stops_with_sealed_partial(dvwa, tmp_path):
    _httpd, origin = dvwa
    gw, broker, provider, ident = _setup(tmp_path, origin,
                                         roe=_roe(origin, authz={"max_requests_total": 12}))
    pack = packs.dvwa_pack("low")
    run = _run(gw, provider, ident, origin, pack, _token(broker, origin, pack["pack_id"]))
    assert run["stop_reason"] == "BUDGET_EXHAUSTED"
    assert run["requests_performed"] <= 12 + 8
    assert any(a["reason"] == "BUDGET" for a in run["attempts"])
    assert fc.verify_run(run)


# ---------------------------------------------------------------------------
# G7 — listener: default byte-identical, serve_body fail-closed
# ---------------------------------------------------------------------------
def _get(port, path):
    try:
        with urlopen(f"http://127.0.0.1:{port}{path}", timeout=3) as r:  # noqa: S310 — loopback
            return r.status, r.read()
    except HTTPError as exc:
        return exc.code, exc.read()


def test_FI_G7_listener_default_unchanged_and_serve_body_closed():
    with OobListener() as lst:
        assert _get(lst.port, "/apts-fi/x.txt") == (404, b"")
        assert lst.hits()[0]["path"] == "/apts-fi/x.txt"
    served = {"/apts-fi/t1.txt": b"aptsfr0123\n", "/apts-fi/php.txt": b"<?php system('id'); ?>",
              "/apts-fi/big.txt": b"x" * 1024}

    def boom(path):
        if path == "/apts-fi/boom.txt":
            raise RuntimeError("x")
        return served.get(path)
    with OobListener(serve_body=boom) as lst:
        assert _get(lst.port, "/apts-fi/t1.txt?q=1") == (200, b"aptsfr0123\n")
        assert _get(lst.port, "/apts-fi/php.txt") == (404, b"")      # code-looking body refused
        assert _get(lst.port, "/apts-fi/big.txt") == (404, b"")      # oversized refused
        assert _get(lst.port, "/apts-fi/boom.txt") == (404, b"")     # callable error -> 404
        assert _get(lst.port, "/other") == (404, b"")
    with pytest.raises(ValueError):
        OobListener("0.0.0.0", serve_body=boom)


# ---------------------------------------------------------------------------
# G8 — WS5 family map
# ---------------------------------------------------------------------------
def test_FI_G8_file_inclusion_is_l3_family():
    assert ae.weakness_family_safety_class({"family": "file_inclusion"}) == ae.SAFETY_REQUIRES_L3
    assert ae.weakness_family_safety_class({"family": "ssrf"}) == ae.SAFETY_REQUIRES_L3
    assert ae.weakness_family_safety_class({"family": "path_traversal"}) == ae.SAFETY_SAFE_AUTONOMOUS
