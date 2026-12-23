"""Stage 7 BAC Lane — acceptance SSRF probe (LOCC-DR) untuk Juice Shop.

Metode: Loopback-Confined OOB Canary + Differential Reachability + State-Differential
Impact. Fake app di loopback meniru PERSIS logika sumber Juice yang terpasang:
  * ``routes/profileImageUrlUpload.ts`` — POST /profile/image/url, sesi dari cookie
    ``token``; server ``fetch(imageUrl)`` tanpa validasi; gagal / !ok → profileImage = url;
    URL cocok ``solve/challenges/server-side`` → ``abused_ssrf_bug``; selalu 302 → /profile.
  * ``views/userProfile.pug`` — ``img.img-rounded(src=profileImage)``.
  * ``routes/verify.ts`` ``serverSideChallenges`` — key benar ∧ abused_ssrf_bug → solved, 204.

Kriteria penerimaan:
  A1 Juice → CONFIRMED_SSRF dari callback OOB ber-token; T3 IMPACT_CONFIRMED lewat oracle
     state-differential; profileImage dipulihkan & terverifikasi; T2 tanpa sinyal (blind).
  A2 Challenge sudah solved sebelumnya → tetap CONFIRMED_SSRF, impact IMPACT_ALREADY_PRESENT.
  A3 Aplikasi tak rentan (tidak fetch) → INCONCLUSIVE (OOB_NOT_RECEIVED), T3 tidak dikirim.
  A4 Fail-closed: tanpa L3 / identitas beda origin / kill-switch / pack invalid → BLOCKED,
     0 request, listener tak pernah dibuat.
  A5 Guard payload (grammar tertutup): file/gopher/metadata/userinfo/backslash/traversal/
     port & host di luar allowlist ditolak; alias Docker diterima hanya di port listener.
  A6 profileImage asli berupa URL absolut → INCONCLUSIVE RESTORE_UNSAFE_ORIGINAL tanpa
     satu pun POST payload.
  A7 Record tersegel (verify_run; tamper → False), canary deterministik, key internal tak
     terekam mentah.
  A8 T0: discover_sinks memeringkat parameter URL, mengabaikan parameter biasa.
  A9 Lane: request_ssrf → kartu L3 → run tersimpan; kartu tak disetujui → BLOCKED 0 request.

Run: pytest tests/test_stage7_bac_ssrf_probe.py
"""
import json
import os
import re
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen

import pytest

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pentest_subsystem import authz_identity_contract as idc
from pentest_subsystem import csrf_probe_service as cs
from pentest_subsystem import ssrf_probe_contract as sc
from pentest_subsystem import ssrf_probe_service as ss
from pentest_subsystem import ssrf_target_packs as packs
from pentest_subsystem.active_exploit_contract import (
    ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION)
from pentest_subsystem.active_exploitation_execution import ActiveExploitationGateway
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_identity_provider import IdentityProvider
from pentest_subsystem.authz_transport import RawLoopbackTransport
from pentest_subsystem.l3_approval_repository import L3ApprovalRepository
from pentest_subsystem.l3_approval_service import PersistentApprovalBroker
from pentest_subsystem.ssrf_oob_listener import OobListener

STAGE_7_BAC_SSRF_ACCEPTANCE = "apts-stage7-bac-ssrf-locc-dr-acceptance-v1"
OID = "paorch-" + "s" * 48
PW = "JuicePw-SSRF-123"
KEY = "tRy_H4rd3r_n0thIng_iS_Imp0ssibl3"
DEFAULT_IMG = "/assets/public/images/uploads/default.svg"


# =========================================================================== #
# Fake Juice Shop (logika = sumber terpasang)
# =========================================================================== #
class _Juice(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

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
        return self.server.tokens.get(cs.parse_cookie_header(self.headers.get("Cookie", "")).get("token"))

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/profile":
            u = self._user()
            if not u:
                return self._send(500, "Error: Blocked illegal activity")
            img = self.server.users[u]["profileImage"]
            return self._send(200, "<html><div class='container'><img class=\"img-rounded\" src=\""
                              + img.replace('"', "&quot;") + "\" alt='profile picture'></div></html>")
        if parts.path == "/solve/challenges/server-side":
            q = parse_qs(parts.query)
            if q.get("key") == [KEY] and not self.server.solved and self.server.abused:
                self.server.solved = True
                return self._send(204, "")
            return self._send(404, "nf")
        if parts.path == "/api/Challenges/":
            return self._send(200, json.dumps({"data": [{"key": "ssrfChallenge",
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
        if path == "/profile/image/url":
            form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
            url = form.get("imageUrl")
            if url is not None:
                if re.search(r"solve/challenges/server-side", url):
                    self.server.abused = True
                u = self._user()
                if not u:
                    return self._send(500, "Error: Blocked illegal activity")
                self.server.fetched.append(url)
                try:
                    if not self.server.vulnerable or not re.match(r"^https?://", url):
                        raise ValueError("Invalid URL")  # Node fetch('/rel') → TypeError
                    with urlopen(url, timeout=3) as resp:  # noqa: S310 — fake target (loopback)
                        body = resp.read()
                        if resp.status >= 300 or not body:
                            raise ValueError("non-OK / empty body")
                    ext = url.split(".")[-1].lower()
                    ext = ext if ext in ("jpg", "jpeg", "png", "svg", "gif") else "jpg"
                    self.server.users[u]["profileImage"] = f"/assets/public/images/uploads/{u}.{ext}"
                except (HTTPError, URLError, ValueError, OSError):
                    self.server.users[u]["profileImage"] = url
            return self._send(302, "", headers=(("Location", "/profile"),))
        return self._send(404, "nf")


def _juice(*, vulnerable=True, solved=False, image=DEFAULT_IMG):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Juice)
    httpd.daemon_threads = True
    httpd.users = {1: {"email": "victim@juice", "password": PW, "profileImage": image}}
    httpd.tokens, httpd.fetched = {}, []
    httpd.vulnerable, httpd.solved, httpd.abused = vulnerable, solved, False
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


def _identity(origin, state=idc.STATE_APPROVED):
    recipe = idc.normalize_auth_recipe({
        "kind": "JSON_BEARER", "login_url": origin + "/rest/user/login", "method": "POST",
        "body_template": {"email": "{username}", "password": "{password}"},
        "token_json_path": "authentication.token", "header": "Authorization: Bearer {token}",
        "success_check": "status_in:200..299"}, target_origin=origin)
    iid = idc.identity_id(origin, "victim")
    return idc.seal_identity({
        "identity_id": iid, "label": "victim", "target_origin": origin, "role_label": "user",
        "role_rank": 1, "auth_recipe": recipe, "credential_kind": "PASSWORD",
        "credential_ref": "apts-dmi-at/" + iid, "username_hint": "", "state": state,
        "approval_id": "appr-x", "last_login_check": None, "expires_at": None})


class _CountingListener(OobListener):
    created = 0

    def __init__(self, *a, **k):
        type(self).created += 1
        super().__init__(*a, **k)


def _native_pack(**over):
    p = packs.juice_pack(False)
    p["oob"]["wait_s"] = 2.0
    p.update(over)
    return p


def _setup(tmp_path, origin):
    ident = _identity(origin)
    vault = InMemoryVault()
    vault.put(ident["credential_ref"], {"username": "victim@juice", "password": PW})
    broker = PersistentApprovalBroker(L3ApprovalRepository(str(tmp_path / "l3.db")))
    gw = ActiveExploitationGateway(_roe(origin), transport=RawLoopbackTransport(),
                                   oracle_fetcher=lambda: {"data": []}, approval_broker=broker,
                                   enable_classes=[ACTION_CLASS_ACTIVE_EXPLOITATION,
                                                   ACTION_CLASS_STATE_MUTATION])
    return gw, broker, IdentityProvider(vault, RawLoopbackTransport()), ident


def _token(broker, origin, pack_id):
    card = broker.request_approval(action_class=ACTION_CLASS_STATE_MUTATION,
                                   primitive_id=sc.primitive_id(pack_id),
                                   target={"target_type": "URL", "target_value": origin},
                                   http_method="POST", orchestration_id=OID, reversible=True,
                                   nonce=pack_id)
    broker.approve(card["approval_id"], approver="human")
    return card["approval_id"]


def _run(tmp_path, origin, pack=None, *, approve=True, identity=None, halt=False, nonce="n1"):
    pack = pack or _native_pack()
    gw, broker, provider, ident = _setup(tmp_path, origin)
    if halt:
        gw.halt()
    tok = _token(broker, origin, pack["pack_id"]) if approve else None
    _CountingListener.created = 0
    return gw.run_ssrf_campaign(OID, {"target_type": "URL", "target_value": origin},
                                identity=identity or ident, provider=provider, pack=pack,
                                approval_token=tok, nonce=nonce, listener_factory=_CountingListener)


def _ev(run):
    return {e["variant_id"]: e for e in run["events"]}


# =========================================================================== #
# A1–A3 — Juice
# =========================================================================== #
def test_a1_juice_confirmed_with_impact_and_restore(tmp_path):
    httpd, origin = _juice()
    try:
        run = _run(tmp_path, origin)
        assert sc.verify_run(run)
        assert run["classification"] == sc.CONFIRMED_SSRF, run["decision"]
        assert run["decision"]["evidence"] == "OOB_CALLBACK_WITH_CANARY"
        ev = _ev(run)
        hit = ev[sc.T1_OOB_CANARY]["oob_hit"]
        assert hit and hit["client_ip"] == "127.0.0.1" and hit["user_agent"].startswith("Python-urllib")
        assert ev[sc.T2_CLOSED_PORT]["differential_signal"] is False     # Juice selalu 302: blind
        assert run["impact"] == sc.IMPACT_CONFIRMED and httpd.solved is True
        assert ev[sc.T3_INTERNAL_RESOURCE]["state_evidence"]["verdict"]["verdict"] == "STATE_CHANGE_CONFIRMED"
        assert run["restore_verified"] is True
        assert httpd.users[1]["profileImage"] == DEFAULT_IMG             # state dipulihkan
        assert run["oob"]["listener_bind"] == "127.0.0.1"
    finally:
        httpd.shutdown()


def test_a2_already_solved_is_not_claimed_as_new_impact(tmp_path):
    httpd, origin = _juice(solved=True)
    try:
        run = _run(tmp_path, origin)
        assert run["classification"] == sc.CONFIRMED_SSRF
        assert run["impact"] == sc.IMPACT_ALREADY_PRESENT
        assert httpd.users[1]["profileImage"] == DEFAULT_IMG
    finally:
        httpd.shutdown()


def test_a3_not_vulnerable_is_inconclusive_and_t3_never_sent(tmp_path):
    httpd, origin = _juice(vulnerable=False)
    try:
        run = _run(tmp_path, origin)
        assert run["classification"] == sc.INCONCLUSIVE
        assert run["decision"]["reasons"][0] == "OOB_NOT_RECEIVED"
        assert run["impact"] == sc.IMPACT_NOT_RUN
        assert sc.T3_INTERNAL_RESOURCE not in _ev(run)
        assert not any("solve/challenges" in u for u in httpd.fetched)
        assert httpd.users[1]["profileImage"] == DEFAULT_IMG
    finally:
        httpd.shutdown()


# =========================================================================== #
# A4 — fail-closed
# =========================================================================== #
@pytest.mark.parametrize("case", ["no_l3", "origin_mismatch", "kill_switch", "bad_callback",
                                  "bad_impact_host", "not_approved"])
def test_a4_fail_closed_zero_requests_no_listener(tmp_path, case):
    httpd, origin = _juice()
    try:
        kw = {}
        if case == "no_l3":
            kw["approve"] = False
        elif case == "origin_mismatch":
            kw["identity"] = _identity("http://127.0.0.1:1")
        elif case == "not_approved":
            kw["identity"] = _identity(origin, state="PENDING_APPROVAL")
        elif case == "kill_switch":
            kw["halt"] = True
        elif case == "bad_callback":
            p = _native_pack()
            p["oob"]["callback_host"] = "evil.example"
            kw["pack"] = p
        elif case == "bad_impact_host":
            p = _native_pack()
            p["impact"]["internal_host"] = "169.254.169.254"
            kw["pack"] = p
        run = _run(tmp_path, origin, **kw)
        assert run["classification"] == sc.BLOCKED, run["decision"]
        assert run["requests_performed"] == 0
        assert _CountingListener.created == 0
        assert httpd.fetched == [] and httpd.tokens == {}
        assert sc.verify_run(run)
    finally:
        httpd.shutdown()


# =========================================================================== #
# A5 — guard payload (murni)
# =========================================================================== #
_OK = {"hosts": ["127.0.0.1"], "ports": [4000], "path_prefixes": ["/apts-ssrf/"]}


@pytest.mark.parametrize("url", [
    "file:///etc/passwd", "gopher://127.0.0.1:4000/_x", "http://169.254.169.254:80/latest/meta-data",
    "http://127.0.0.1:4000@evil.com/apts-ssrf/x", "http://evil.com:4000/apts-ssrf/x",
    "http://127.0.0.1:4001/apts-ssrf/x", "http://127.0.0.1:4000/other/x",
    "http://127.0.0.1:4000/apts-ssrf/../admin", "http://127.0.0.1:4000\\@evil.com/apts-ssrf/x",
    "http://2130706433:4000/apts-ssrf/x", "http://127.0.0.1/apts-ssrf/x",
    "https://127.0.0.1:4000/apts-ssrf/x", "http://127.0.0.1:4000/apts-ssrf/x#frag",
    "http://127.0.0.1:4000/apts-ssrf/x y", "http://127.0.0.1:4000/apts-ssrf/%2e%2e/x",
])
def test_a5_payload_guard_refuses(url):
    with pytest.raises(sc.SsrfPayloadRefused):
        sc.check_payload_url(url, allowed=_OK)


def test_a5_payload_guard_accepts_listener_and_docker_alias():
    assert sc.check_payload_url("http://127.0.0.1:4000/apts-ssrf/cabc", allowed=_OK)["port"] == 4000
    dock = packs.get_pack("juice-profile-image-url-docker")
    url = ss.oob_url(dock, 4000, "cabc")
    assert url.startswith("http://host.docker.internal:4000/")
    sc.check_payload_url(url, allowed=ss.oob_allowlist(dock, [4000]))
    with pytest.raises(sc.SsrfPayloadRefused):  # alias hanya di port listener
        sc.check_payload_url(ss.oob_url(dock, 3000, "cabc"), allowed=ss.oob_allowlist(dock, [4000]))
    with pytest.raises(sc.SsrfPackError):
        bad = packs.juice_pack(True)
        bad["oob"]["callback_host"] = "10.0.0.5"
        sc.normalize_pack(bad)


def test_a5_listener_refuses_non_loopback_bind():
    with pytest.raises(ValueError):
        OobListener("0.0.0.0")


# =========================================================================== #
# A6 — pemulihan tak aman
# =========================================================================== #
def test_a6_absolute_original_image_stops_before_any_payload(tmp_path):
    httpd, origin = _juice(image="https://cdn.example.com/me.png")
    try:
        run = _run(tmp_path, origin)
        assert run["classification"] == sc.INCONCLUSIVE
        assert run["decision"]["reasons"] == ["RESTORE_UNSAFE_ORIGINAL"]
        assert httpd.fetched == [] and _CountingListener.created == 0
        assert run["events"] == []
    finally:
        httpd.shutdown()


def test_a6_juice_seed_relative_image_without_slash_is_restorable(tmp_path):
    # Juice live: user seed menyimpan ``assets/...`` TANPA '/' di depan.
    seed = "assets/public/images/uploads/default.svg"
    httpd, origin = _juice(image=seed)
    try:
        run = _run(tmp_path, origin)
        assert run["classification"] == sc.CONFIRMED_SSRF, run["decision"]
        assert run["restore_verified"] is True and httpd.users[1]["profileImage"] == seed
    finally:
        httpd.shutdown()


@pytest.mark.parametrize("val,ok", [
    ("/assets/public/images/uploads/default.svg", True), ("assets/public/images/uploads/1.jpg", True),
    ("http://evil.com/x.png", False), ("http:evil.com/x", False), ("//evil.com/x", False),
    ("data:image/png;base64,AAAA", False), ("assets/../../etc/passwd", False),
    ("assets\\x", False), ("", False), (None, False), ("a b", False),
])
def test_a6_restore_grammar(val, ok):
    assert ss.restore_value_safe(val) is ok


# =========================================================================== #
# A7 — segel, determinisme, tanpa nilai mentah
# =========================================================================== #
def test_a7_sealed_deterministic_no_raw_internal_key(tmp_path):
    httpd, origin = _juice()
    try:
        run = _run(tmp_path, origin, nonce="fixed")
        blob = json.dumps(run)
        assert KEY not in blob
        assert PW not in blob
        tampered = dict(run, classification=sc.INCONCLUSIVE)
        assert not sc.verify_run(tampered)
        rid = run["run_id"]
        assert rid == sc.run_id(OID, origin, run["pack_id"], run["identity_id"], "fixed")
        tok = ss.canary(rid, run["pack_id"], sc.T1_OOB_CANARY)
        assert tok == ss.canary(rid, run["pack_id"], sc.T1_OOB_CANARY)
        assert _ev(run)[sc.T1_OOB_CANARY]["payload"]["path"].endswith(tok)
    finally:
        httpd.shutdown()


# =========================================================================== #
# A8 — T0 penemuan sink
# =========================================================================== #
def test_a8_discover_sinks_ranks_url_params():
    sinks = ss.discover_sinks([
        {"path": "/profile/image/url", "method": "POST", "params": ["imageUrl"]},
        {"path": "/hook", "method": "POST", "params": ["name", "target"],
         "samples": {"target": "https://x.example/cb"}},
        {"path": "/search", "method": "GET", "params": ["q", "page"]},
    ])
    assert [(k["path"], k["param"]) for k in sinks] == [("/hook", "target"), ("/profile/image/url", "imageUrl")]
    assert sinks == ss.discover_sinks([
        {"path": "/hook", "method": "POST", "params": ["name", "target"],
         "samples": {"target": "https://x.example/cb"}},
        {"path": "/profile/image/url", "method": "POST", "params": ["imageUrl"]}])


# =========================================================================== #
# A9 — Lane end-to-end
# =========================================================================== #
class _Repo:
    def __init__(self, path):
        self.sqlite_path = str(path)


class _Service:
    def __init__(self, path):
        self.repository = _Repo(path)


def _lane(tmp_path, monkeypatch, approve, pack_id="juice-profile-image-url"):
    from pentest_subsystem import bac_lane_service as bl
    httpd, origin = _juice()
    monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(origin))
    svc = _Service(tmp_path / "mission.db")
    ident = _identity(origin)
    vault = InMemoryVault()
    vault.put(ident["credential_ref"], {"username": "victim@juice", "password": PW})

    def awaiter(broker, aid):
        if approve:
            broker.approve(aid, approver="human")
            return "APPROVED"
        return "PENDING"
    out = bl.request_ssrf(svc, OID, pack_id=pack_id, identity_id=ident["identity_id"],
                          launcher=lambda fn: fn(), awaiter=awaiter,
                          provider=IdentityProvider(vault, RawLoopbackTransport()), vault=vault,
                          identities_getter=lambda: [ident])
    return bl, httpd, svc, out


def test_a9_lane_request_ssrf_end_to_end(tmp_path, monkeypatch):
    bl, httpd, svc, out = _lane(tmp_path, monkeypatch, approve=True)
    try:
        assert out["bac_lane"] == "AWAITING_L3_SSRF", out
        runs = bl.ssrf_runs(svc, OID)
        assert len(runs) == 1 and sc.verify_run(runs[0])
        assert runs[0]["classification"] == sc.CONFIRMED_SSRF
        assert httpd.users[1]["profileImage"] == DEFAULT_IMG
        assert bl.request_ssrf(svc, OID, pack_id="nope", identity_id="x")["bac_lane"] == "SSRF_UNKNOWN_PACK"
        assert [p["pack_id"] for p in bl.ssrf_packs()] == ["juice-profile-image-url-docker",
                                                          "juice-profile-image-url"]
    finally:
        httpd.shutdown()


def test_a9_lane_unapproved_card_blocked_zero_send(tmp_path, monkeypatch):
    bl, httpd, svc, out = _lane(tmp_path, monkeypatch, approve=False)
    try:
        runs = bl.ssrf_runs(svc, OID)
        assert runs[0]["classification"] == sc.BLOCKED and runs[0]["requests_performed"] == 0
        assert runs[0]["failed_rule_ids"] == ["REVIEW_REQUIRED_L3"]
        assert httpd.fetched == []
    finally:
        httpd.shutdown()


def test_a9_ssrf_sinks_projection_only():
    from pentest_subsystem import bac_lane_service as bl
    enum = {"endpoint_discoveries": [{"path": "/profile/image/url", "method": "POST",
                                      "params": ["imageUrl"]}]}
    sinks = bl.ssrf_sinks(None, OID, load_inputs=lambda s, o: {"enum_output": enum})
    assert sinks and sinks[0]["param"] == "imageUrl"
