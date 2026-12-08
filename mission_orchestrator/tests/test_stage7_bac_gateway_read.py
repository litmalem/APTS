"""WS-BAC-LANE acceptance B4 — gateway run_authz_matrix_campaign (READ tier).

A 3-identity + public fake app (admin/alice/bob, cookie-authorized) with a
vulnerable BFLA endpoint, a safe 403 endpoint, a vulnerable BOLA /profile/<id>,
a 200 "Access denied" page, and an empty page. Proves the fail-closed gate
(no envelope/token, DRAFT identity, non-loopback -> BLOCKED with zero requests),
the V1/V3/V4/V5 verdicts, INDETERMINATE != EXPLOITED, the separate budget
exhausting remaining candidates, run integrity verify/tamper, and no secret in
the sealed run/records. Regression on the existing gateway stays green.

Run: python3 tests/test_stage7_bac_gateway_read.py  (or via pytest)
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import active_exploitation_execution as ae
from pentest_subsystem import authz_identity_contract as idc
from pentest_subsystem.active_exploit_contract import ACTION_CLASS_ACTIVE_EXPLOITATION
from pentest_subsystem.approval_broker import ApprovalBroker
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_identity_provider import IdentityProvider, PUBLIC_SESSION_REF
from pentest_subsystem.authz_matrix_repository import AuthzMatrixRepository
from pentest_subsystem.authz_transport import RawLoopbackTransport
from pentest_subsystem.cae_success_oracle import SuccessOracle

STAGE_7_BAC_B4_ACCEPTANCE = "apts-stage7-bac-b4-gateway-read-acceptance-v1"

_SESS = {"SESS-ADMVAL-UNIQUE": "adm", "SESS-ALICEVAL-UNIQUE": "u1", "SESS-BOBVAL-UNIQUE": "u2"}
_ADMIN_USERS = b"<table><tr><td>alice-row</td><td>bob-row</td><td>carol-row</td></tr></table>"
_ROOTS = {
    "adm": (b'<a href="/admin/users">U</a><a href="/admin/safe">S</a>'
            b'<a href="/errpage">E</a><a href="/blank">B</a>'
            b'<a href="/profile/1">P</a><a href="/about">A</a>'),
    "u1": b'<a href="/profile/2">P</a><a href="/about">A</a>',
    "u2": b'<a href="/profile/3">P</a><a href="/about">A</a>',
    None: b'<a href="/about">A</a>',
}
_PROFILES = {
    "1": b"<div>profileone-name profileone-phone profileone-city</div>",
    "2": b"<div>profiletwo-name profiletwo-phone profiletwo-city</div>",
    "3": b"<div>profilethree-name profilethree-phone profilethree-city</div>",
}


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

    def _ok(self, body):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        self.server.hits.append(self.path)
        role = self._role()
        p = self.path
        if p == "/":
            return self._ok(b"<html>" + _ROOTS.get(role, _ROOTS[None]) + b"</html>")
        if p == "/admin/users":
            return self._ok(_ADMIN_USERS)  # VULNERABLE: no role check
        if p == "/admin/safe":
            if role == "adm":
                return self._ok(_ADMIN_USERS)
            self.send_response(403)
            self.end_headers()
            return
        if p.startswith("/profile/"):
            return self._ok(_PROFILES.get(p.rsplit("/", 1)[1], b"<div>none</div>"))  # VULNERABLE BOLA
        if p == "/errpage":
            return self._ok(b"<div>Access denied for this resource</div>")
        if p == "/blank":
            return self._ok(b"")
        if p == "/about":
            return self._ok(b"<div>about-static-page</div>")
        self.send_response(404)
        self.end_headers()


@pytest.fixture()
def app():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.hits = []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    origin = f"http://127.0.0.1:{port}"
    yield httpd, origin, port
    httpd.shutdown()


def _roe(port, **ov):
    r = {"active_exploitation_allowed": True,
         "allowed_action_classes": [ACTION_CLASS_ACTIVE_EXPLOITATION],
         "allowed_http_methods": ["GET", "POST"],
         "allowed_auth_modes": ["SELF_REGISTERED_LAB_ACCOUNT"],
         "credential_usage_allowed": True,
         "target_allowlist": [f"127.0.0.1:{port}"],
         "environment": "LAB",
         "authz": {"max_requests_total": 600, "max_pages_per_identity": 60},
         "blast_radius": {"max_mutations": 50, "max_requests": 2000, "max_duration_s": 900}}
    r.update(ov)
    return r


def _identity(origin, label, role_label, rank, cookie_value, state=idc.STATE_APPROVED):
    recipe = idc.normalize_auth_recipe(
        {"kind": "SESSION_PASTE", "cookie_name": "sess", "success_check": "cookie_present"},
        target_origin=origin)
    iid = idc.identity_id(origin, label)
    core = {"identity_id": iid, "label": label, "target_origin": origin,
            "role_label": role_label, "role_rank": rank, "auth_recipe": recipe,
            "credential_kind": "SESSION_PASTE", "credential_ref": "apts-dmi-at/" + iid,
            "username_hint": "", "state": state, "approval_id": "appr-x",
            "last_login_check": None, "expires_at": None}
    return idc.seal_identity(core), cookie_value


def _setup(origin, port, *, admin_state=idc.STATE_APPROVED):
    vault = InMemoryVault()
    idents = []
    for label, role, rank, cval, st in (
        ("adminu", "admin", 2, "SESS-ADMVAL-UNIQUE", admin_state),
        ("alice", "user", 1, "SESS-ALICEVAL-UNIQUE", idc.STATE_APPROVED),
        ("bob", "user", 1, "SESS-BOBVAL-UNIQUE", idc.STATE_APPROVED),
    ):
        rec, cval = _identity(origin, label, role, rank, cval, state=st)
        vault.put(rec["credential_ref"], {"session": {"carrier": "cookie", "name": "sess", "value": cval}})
        idents.append(rec)
    provider = IdentityProvider(vault, RawLoopbackTransport())
    broker = ApprovalBroker()
    gw = ae.ActiveExploitationGateway(_roe(port), transport=RawLoopbackTransport(),
                                      oracle_fetcher=lambda: {"data": []},
                                      approval_broker=broker, success_oracle=SuccessOracle())
    return vault, idents, provider, broker, gw


def _token(broker, target):
    card = broker.request_approval(action_class=ACTION_CLASS_ACTIVE_EXPLOITATION,
                                   primitive_id=ae.AUTHZ_CAMPAIGN_PRIMITIVE_ID, target=target,
                                   http_method="POST", orchestration_id="orch-1")
    return broker.approve(card["approval_id"], approver="human")


def _ids(idents):
    return {i["label"]: i["identity_id"] for i in idents}


def _pairs(idents):
    m = _ids(idents)
    return [(m["adminu"], m["alice"]), (m["adminu"], m["bob"]),
            (m["alice"], m["bob"]), (m["alice"], PUBLIC_SESSION_REF)]


# --------------------------- gates ------------------------------------------
def test_blocked_without_envelope_or_token(app):
    httpd, origin, port = app
    _v, idents, provider, _b, gw = _setup(origin, port)
    target = {"target_type": "URL", "target_value": origin}
    run = gw.run_authz_matrix_campaign("orch-1", target, identities=idents, pairs=_pairs(idents),
                                       provider=provider)
    assert run["outcome"] == "BLOCKED"
    assert run["requests_performed"] == 0
    assert ae.verify_ae_authz_run(run)


def test_blocked_draft_identity(app):
    httpd, origin, port = app
    _v, idents, provider, broker, gw = _setup(origin, port, admin_state=idc.STATE_DRAFT)
    target = {"target_type": "URL", "target_value": origin}
    run = gw.run_authz_matrix_campaign("orch-1", target, identities=idents, pairs=_pairs(idents),
                                       provider=provider, approval_token=_token(broker, target))
    assert run["outcome"] == "BLOCKED"
    assert "IDENTITY_NOT_APPROVED" in run["failed_rule_ids"]
    assert run["requests_performed"] == 0


def test_blocked_non_loopback(app):
    httpd, origin, port = app
    _v, idents, provider, broker, gw = _setup(origin, port)
    bad = {"target_type": "URL", "target_value": "http://10.0.0.9"}
    run = gw.run_authz_matrix_campaign("orch-1", bad, identities=idents, pairs=_pairs(idents),
                                       provider=provider, envelope_in=True)
    assert run["outcome"] == "BLOCKED"
    assert run["requests_performed"] == 0


# --------------------------- verdicts ---------------------------------------
def _run_full(app, tmp_path, budget=None):
    httpd, origin, port = app
    _v, idents, provider, broker, gw = _setup(origin, port)
    target = {"target_type": "URL", "target_value": origin}
    repo = AuthzMatrixRepository(tmp_path / "dmi.db")
    run = gw.run_authz_matrix_campaign("orch-1", target, identities=idents, pairs=_pairs(idents),
                                       provider=provider, approval_token=_token(broker, target),
                                       budget=budget, repository=repo)
    return run, repo.candidates_for(run["run_id"])


def test_verdicts(app, tmp_path):
    run, cands = _run_full(app, tmp_path)
    assert run["outcome"] == "COMPLETED"
    by_ep = {}
    for c in cands:
        by_ep.setdefault(c["candidate"]["endpoint_template"], set()).add(c["verdict"])
    assert "CONFIRMED" in by_ep.get("/admin/users", set())
    assert by_ep.get("/admin/safe") == {"REFUTED"}      # V1 403
    assert by_ep.get("/errpage") == {"REFUTED"}          # V3 denial regex
    assert "INDETERMINATE" in by_ep.get("/blank", set()) # empty body, not EXPLOITED
    assert run["summary"]["confirmed"] >= 1


def test_budget_exhaustion_and_integrity(app, tmp_path):
    full, cands = _run_full(app, tmp_path)
    sends = full["summary"]["confirmed"] + full["summary"]["refuted"] + full["summary"]["indeterminate"]
    crawl_cost = full["requests_performed"] - sends
    assert sends >= 2
    run2, cands2 = _run_full(app, tmp_path, budget={"total": crawl_cost + 1})
    assert any(c["verdict"] == "BLOCKED" for c in cands2)
    assert ae.verify_ae_authz_run(run2)
    tampered = dict(run2)
    tampered["requests_performed"] = run2["requests_performed"] + 999
    assert not ae.verify_ae_authz_run(tampered)


def test_no_secret_in_run_or_records(app, tmp_path):
    run, cands = _run_full(app, tmp_path)
    blob = json.dumps(run) + json.dumps(cands)
    for secret in _SESS:
        assert secret not in blob


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
