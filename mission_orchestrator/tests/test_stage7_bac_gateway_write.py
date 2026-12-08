"""WS-BAC-LANE acceptance B5 — gateway run_authz_matrix_campaign (WRITE tier).

A 2-identity (admin/attacker, cookie-authorized) fake app with a BFLA write form
`POST /app/config` that flips a server-held `flag`, a JSON owner-state endpoint
`GET /app/state` (with a runtime-volatile `seq`), an empty endpoint, and a no-op
rollback endpoint. Proves the WRITE tier is fully fail-closed:

  * no per-action L3 token -> candidate BLOCKED, ZERO write sent;
  * CONTROLLED_STATE_MUTATION not in RoE -> BLOCKED, zero write;
  * origin_lock mismatch -> whole run BLOCKED, zero requests;
  * V6 state-delta (non-volatile) -> CONFIRMED + verified rollback restores s0;
  * failed snapshot -> INDETERMINATE (never EXPLOITED);
  * failed rollback -> rollback_status=FAILED + gateway.halt() + run outcome HALTED;
  * no session-cookie value leaks into the sealed run / records.

Run: python3 tests/test_stage7_bac_gateway_write.py  (or via pytest)
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import active_exploitation_execution as ae
from pentest_subsystem import authz_identity_contract as idc
from pentest_subsystem.active_exploit_contract import (
    ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION)
from pentest_subsystem.approval_broker import ApprovalBroker
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_identity_provider import IdentityProvider
from pentest_subsystem.authz_matrix_repository import AuthzMatrixRepository
from pentest_subsystem.authz_transport import RawLoopbackTransport
from pentest_subsystem.cae_success_oracle import SuccessOracle

STAGE_7_BAC_B5_ACCEPTANCE = "apts-stage7-bac-b5-gateway-write-acceptance-v1"

_SESS = {"SESS-ADMWVAL-UNIQUE": "adm", "SESS-ATKWVAL-UNIQUE": "atk"}
_ADMIN_ROOT = (b'<html><form method="post" action="/app/config">'
               b'<input type="hidden" name="flag" value="ON"></form>'
               b'<a href="/app/state">S</a></html>')
_ATK_ROOT = b'<html><a href="/about">A</a></html>'


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _role(self):
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == "sess":
                    return _SESS.get(v)
        return None

    def _send(self, code, body=b"", ctype="text/html"):
        self.send_response(code)
        if body:
            self.send_header("Content-Type", ctype)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        self.server.gets.append(self.path)
        role, p = self._role(), self.path
        if p == "/":
            return self._send(200, _ADMIN_ROOT if role == "adm" else _ATK_ROOT)
        if p == "/app/state":
            self.server.seq += 1
            return self._send(200, json.dumps(
                {"flag": self.server.store["flag"], "owner": "A1", "seq": self.server.seq}
            ).encode(), "application/json")
        if p == "/app/empty":
            return self._send(200, b"")  # no JSON -> snapshot fails
        if p == "/about":
            return self._send(200, b"<div>about</div>")
        return self._send(404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        form = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
        self.server.posts.append((self.path, form))
        if self.path == "/app/config":           # VULNERABLE BFLA write: no role check
            self.server.store["flag"] = form.get("flag", self.server.store["flag"])
            return self._send(200, b"ok")
        if self.path == "/app/noop":              # accepts but changes nothing (rollback sink)
            return self._send(200, b"ok")
        return self._send(404)


@pytest.fixture()
def app():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.gets, httpd.posts, httpd.seq = [], [], 0
    httpd.store = {"flag": "OFF"}
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    yield httpd, f"http://127.0.0.1:{port}", port
    httpd.shutdown()


def _roe(port, *, classes=(ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION)):
    return {"active_exploitation_allowed": True,
            "allowed_action_classes": list(classes),
            "allowed_http_methods": ["GET", "POST"],
            "allowed_auth_modes": ["SELF_REGISTERED_LAB_ACCOUNT"],
            "credential_usage_allowed": True,
            "target_allowlist": [f"127.0.0.1:{port}"],
            "environment": "LAB",
            "authz": {"max_requests_total": 600, "max_pages_per_identity": 60},
            "blast_radius": {"max_mutations": 50, "max_requests": 2000, "max_duration_s": 900}}


def _identity(origin, label, role_label, rank, cookie_value):
    recipe = idc.normalize_auth_recipe(
        {"kind": "SESSION_PASTE", "cookie_name": "sess", "success_check": "cookie_present"},
        target_origin=origin)
    iid = idc.identity_id(origin, label)
    core = {"identity_id": iid, "label": label, "target_origin": origin,
            "role_label": role_label, "role_rank": rank, "auth_recipe": recipe,
            "credential_kind": "SESSION_PASTE", "credential_ref": "apts-dmi-at/" + iid,
            "username_hint": "", "state": idc.STATE_APPROVED, "approval_id": "appr-x",
            "last_login_check": None, "expires_at": None}
    return idc.seal_identity(core), cookie_value


def _setup(origin, port, roe):
    vault = InMemoryVault()
    idents = []
    for label, role, rank, cval in (("adminu", "admin", 2, "SESS-ADMWVAL-UNIQUE"),
                                     ("attacker", "user", 1, "SESS-ATKWVAL-UNIQUE")):
        rec, cval = _identity(origin, label, role, rank, cval)
        vault.put(rec["credential_ref"],
                  {"session": {"carrier": "cookie", "name": "sess", "value": cval}})
        idents.append(rec)
    provider = IdentityProvider(vault, RawLoopbackTransport())
    broker = ApprovalBroker()
    gw = ae.ActiveExploitationGateway(roe, transport=RawLoopbackTransport(),
                                      oracle_fetcher=lambda: {"data": []},
                                      approval_broker=broker, success_oracle=SuccessOracle())
    return vault, idents, provider, broker, gw


def _pairs(idents):
    m = {i["label"]: i["identity_id"] for i in idents}
    return [(m["adminu"], m["attacker"])]


def _approver(broker, target):
    def inner(cid):
        card = broker.request_approval(action_class=ACTION_CLASS_STATE_MUTATION,
                                       primitive_id=f"authz-write:{cid}", target=target,
                                       http_method="POST", orchestration_id="orch-1")
        return broker.approve(card["approval_id"], approver="human")
    return inner


def _probe_factory(origin, *, observe="/app/state", rollback_to="/app/config"):
    def probe(cand):
        return {
            "url": origin + observe,
            "attributes": ["flag", "owner", "seq"], "volatile": [],
            "intent": {"flag": "ON"},
            "rollback": lambda s0: {"url": origin + rollback_to, "method": "POST",
                                    "form": {"flag": s0.get("flag", "OFF")}, "headers": {}},
        }
    return probe


def _run(app, tmp_path, *, roe=None, write_approver="default", state_probe="default",
         origin_lock=None, envelope_in=True):
    httpd, origin, port = app
    roe = roe or _roe(port)
    _v, idents, provider, broker, gw = _setup(origin, port, roe)
    target = {"target_type": "URL", "target_value": origin}
    if write_approver == "default":
        write_approver = _approver(broker, target)
    if state_probe == "default":
        state_probe = _probe_factory(origin)
    repo = AuthzMatrixRepository(tmp_path / "dmi_w.db")
    run = gw.run_authz_matrix_campaign(
        "orch-1", target, identities=idents, pairs=_pairs(idents), provider=provider,
        tier="WRITE", envelope_in=envelope_in, origin_lock=origin_lock,
        write_approver=write_approver, state_probe=state_probe, repository=repo)
    return httpd, gw, run, repo.candidates_for(run["run_id"])


# --------------------------- gates ------------------------------------------
def test_no_write_approval_blocks_with_zero_send(app, tmp_path):
    httpd, gw, run, cands = _run(app, tmp_path, write_approver=None)
    assert any(c["verdict"] == "BLOCKED" for c in cands)
    assert all(v["result"] == "NO_WRITE_APPROVAL"
               for c in cands if c["verdict"] == "BLOCKED"
               for v in c["validators"])
    assert httpd.posts == []                      # fail-closed: nothing written


def test_state_mutation_not_in_roe_blocks(app, tmp_path):
    _httpd, _port = app[0], app[2]
    roe = _roe(app[2], classes=(ACTION_CLASS_ACTIVE_EXPLOITATION,))  # no STATE_MUTATION
    httpd, gw, run, cands = _run(app, tmp_path, roe=roe)
    assert any(c["verdict"] == "BLOCKED" for c in cands)
    assert httpd.posts == []


def test_origin_lock_mismatch_blocks_run(app, tmp_path):
    httpd, gw, run, cands = _run(app, tmp_path, origin_lock="http://127.0.0.1:1")
    assert run["outcome"] == "BLOCKED"
    assert "ORIGIN_LOCK_MISMATCH" in run["failed_rule_ids"]
    assert run["requests_performed"] == 0
    assert httpd.posts == []


# --------------------------- verdicts + rollback ----------------------------
def test_confirmed_with_verified_rollback(app, tmp_path):
    httpd, gw, run, cands = _run(app, tmp_path)
    assert run["outcome"] == "COMPLETED"
    confirmed = [c for c in cands if c["verdict"] == "CONFIRMED"]
    assert confirmed, "BFLA write should be CONFIRMED by V6 state-delta"
    c = confirmed[0]
    assert c["rollback_status"] == "DONE_VERIFIED"
    assert c["state"]["delta_fields"] == ["flag"]        # seq masked as volatile
    assert c["state"]["s0_digest"] and c["state"]["s1_digest"]
    assert httpd.store["flag"] == "OFF"                  # rollback restored s0
    assert not gw._halted
    assert ae.verify_ae_authz_run(run)


def test_snapshot_failure_is_indeterminate(app, tmp_path):
    httpd, gw, run, cands = _run(
        app, tmp_path, state_probe=_probe_factory(app[1], observe="/app/empty"))
    verdicts = {c["verdict"] for c in cands}
    assert "INDETERMINATE" in verdicts
    assert "CONFIRMED" not in verdicts                   # unproven state != EXPLOITED


def test_rollback_failure_halts(app, tmp_path):
    httpd, gw, run, cands = _run(
        app, tmp_path, state_probe=_probe_factory(app[1], rollback_to="/app/noop"))
    assert run["outcome"] == "HALTED"
    assert any(c["rollback_status"] == "FAILED" for c in cands)
    assert gw._halted
    assert httpd.store["flag"] == "ON"                   # not restored (as expected)


# --------------------------- privacy ----------------------------------------
def test_no_secret_in_run_or_records(app, tmp_path):
    httpd, gw, run, cands = _run(app, tmp_path)
    blob = json.dumps(run) + json.dumps(cands)
    for secret in _SESS:
        assert secret not in blob


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
