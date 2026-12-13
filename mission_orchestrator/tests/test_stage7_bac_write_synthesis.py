"""WS-BAC-LANE acceptance W1 — synthesized JSON-API write candidate + V6 state-probe.

A 2-identity (victim/attacker, cookie-authorized) JSON fake app modelling the Juice
"Manipulate Basket" shape: a horizontal write `POST /api/BasketItems` (JSON body carrying
`BasketId`) that, when VULNERABLE, appends to whatever basket the body names — no ownership
check — plus an owner-state read `GET /rest/basket/:id` and a `DELETE /api/BasketItems/:id`
rollback sink. No HTML <form> exists, so the crawler records no write; the candidate comes
only from `bac_write_synthesis.synthesize_write_probe` injected via `extra_write_requests`.

Proves:
  * synthesized owner write (body BasketId=victim) is M1-replayed as the attacker, sent as
    JSON, and the owner-visible state delta -> CONFIRMED + verified rollback restores s0;
  * a STRICT app that enforces ownership (writes only the caller's basket) -> REFUTED
    (no false positive: victim state never changes);
  * no per-action L3 token -> BLOCKED, ZERO writes sent (fail-closed);
  * synthesis is pure (identical request record for identical inputs);
  * no session-cookie value leaks into the sealed run / records.

Run: python3 tests/test_stage7_bac_write_synthesis.py  (or via pytest)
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
from pentest_subsystem.active_exploit_contract import (
    ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION)
from pentest_subsystem.approval_broker import ApprovalBroker
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_identity_provider import IdentityProvider
from pentest_subsystem.authz_matrix_repository import AuthzMatrixRepository
from pentest_subsystem.authz_transport import RawLoopbackTransport
from pentest_subsystem.cae_success_oracle import SuccessOracle
from pentest_subsystem.bac_write_synthesis import (
    synthesize_write_probe, ROLLBACK_DELETE_CREATED)

STAGE_7_BAC_W1_ACCEPTANCE = "apts-stage7-bac-w1-write-synthesis-acceptance-v1"

_SESS = {"SESS-VICTIMW1-UNIQUE": 1, "SESS-ATTACKW1-UNIQUE": 2}  # cookie -> own basket id
_ROOT = b'<html><a href="/rest/basket/1">b</a></html>'


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _own_basket(self):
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

    def _json(self, code, obj):
        self._send(code, json.dumps(obj).encode(), "application/json")

    def do_GET(self):
        self.server.gets.append(self.path)
        p = self.path
        if p == "/":
            return self._send(200, _ROOT)
        if p.startswith("/rest/basket/"):
            bid = int(p.rsplit("/", 1)[-1])
            return self._json(200, {"status": "success",
                                    "data": {"id": bid, "itemtotal": len(self.server.store.get(bid, {}))}})
        return self._send(404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            body = json.loads(raw.decode() or "{}")
        except ValueError:
            body = {}
        self.server.posts.append((self.path, body))
        if self.path == "/api/BasketItems":
            own = self._own_basket()
            # VULNERABLE: trust body BasketId. STRICT: ignore it, use caller's own basket.
            bid = int(body.get("BasketId", own)) if self.server.vulnerable else own
            if bid is None:
                return self._send(403)
            itemid = self.server.counter
            self.server.counter += 1
            self.server.store.setdefault(bid, {})[itemid] = dict(body)
            return self._json(200, {"status": "success", "data": {"id": itemid, "BasketId": bid}})
        return self._send(404)

    def do_DELETE(self):
        self.server.deletes.append(self.path)
        if self.path.startswith("/api/BasketItems/"):
            iid = int(self.path.rsplit("/", 1)[-1])
            for items in self.server.store.values():
                items.pop(iid, None)
            return self._send(200, b"ok")
        return self._send(404)


def _app(vulnerable=True):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.gets, httpd.posts, httpd.deletes = [], [], []
    httpd.store = {1: {}, 2: {}}
    httpd.counter = 1000
    httpd.vulnerable = vulnerable
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}", httpd.server_address[1]


def _roe(port, *, classes=(ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION)):
    return {"active_exploitation_allowed": True,
            "allowed_action_classes": list(classes),
            "allowed_http_methods": ["GET", "POST", "DELETE"],
            "allowed_auth_modes": ["SELF_REGISTERED_LAB_ACCOUNT"],
            "credential_usage_allowed": True,
            "target_allowlist": [f"127.0.0.1:{port}"],
            "environment": "LAB",
            "authz": {"max_requests_total": 600, "max_pages_per_identity": 60},
            "blast_radius": {"max_mutations": 50, "max_requests": 2000, "max_duration_s": 900}}


def _identity(origin, label, cookie_value):
    recipe = idc.normalize_auth_recipe(
        {"kind": "SESSION_PASTE", "cookie_name": "sess", "success_check": "cookie_present"},
        target_origin=origin)
    iid = idc.identity_id(origin, label)
    core = {"identity_id": iid, "label": label, "target_origin": origin,
            "role_label": "user", "role_rank": 1, "auth_recipe": recipe,
            "credential_kind": "SESSION_PASTE", "credential_ref": "apts-dmi-at/" + iid,
            "username_hint": "", "state": idc.STATE_APPROVED, "approval_id": "appr-x",
            "last_login_check": None, "expires_at": None}
    return idc.seal_identity(core), cookie_value


def _setup(origin, port, roe):
    vault = InMemoryVault()
    idents = []
    for label, cval in (("victim", "SESS-VICTIMW1-UNIQUE"), ("attacker", "SESS-ATTACKW1-UNIQUE")):
        rec, cval = _identity(origin, label, cval)
        vault.put(rec["credential_ref"],
                  {"session": {"carrier": "cookie", "name": "sess", "value": cval}})
        idents.append(rec)
    provider = IdentityProvider(vault, RawLoopbackTransport())
    broker = ApprovalBroker()
    gw = ae.ActiveExploitationGateway(roe, transport=RawLoopbackTransport(),
                                      oracle_fetcher=lambda: {"data": []},
                                      approval_broker=broker, success_oracle=SuccessOracle())
    return vault, idents, provider, broker, gw


def _spec():
    return {
        "family": "collection_post_owner_ref",
        "write": {"path": "/api/BasketItems", "method": "POST", "body_mode": "json",
                  "body_template": {"ProductId": "{product_id}", "BasketId": "{owner_ref}",
                                    "quantity": 1},
                  "owner_ref_field": "BasketId"},
        "observe": {"path": "/rest/basket/{owner_ref}", "attributes": ["itemtotal"],
                    "observation_root": "data", "volatile": []},
        "rollback": {"mode": ROLLBACK_DELETE_CREATED, "path": "/api/BasketItems/{created_id}",
                     "method": "DELETE", "created_id_path": "data.id"},
    }


def _approver(broker, target):
    def inner(cid):
        card = broker.request_approval(action_class=ACTION_CLASS_STATE_MUTATION,
                                       primitive_id=f"authz-write:{cid}", target=target,
                                       http_method="POST", orchestration_id="orch-w1")
        return broker.approve(card["approval_id"], approver="human")
    return inner


def _run(httpd, origin, port, tmp_path, *, write_approver="default"):
    roe = _roe(port)
    _v, idents, provider, broker, gw = _setup(origin, port, roe)
    target = {"target_type": "URL", "target_value": origin}
    victim, attacker = idents[0]["identity_id"], idents[1]["identity_id"]
    req, probe = synthesize_write_probe(_spec(), {"origin": origin, "owner_ref": 1, "product_id": 1})
    extra = {(victim, attacker): [req]}
    if write_approver == "default":
        write_approver = _approver(broker, target)
    repo = AuthzMatrixRepository(tmp_path / "w1.db")
    run = gw.run_authz_matrix_campaign(
        "orch-w1", target, identities=idents, pairs=[(victim, attacker)], provider=provider,
        tier="WRITE", envelope_in=True, write_approver=write_approver, state_probe=probe,
        repository=repo, extra_write_requests=extra)
    return gw, run, repo.candidates_for(run["run_id"])


def test_confirmed_with_verified_rollback(tmp_path):
    httpd, origin, port = _app(vulnerable=True)
    try:
        gw, run, cands = _run(httpd, origin, port, tmp_path)
        assert run["outcome"] == "COMPLETED"
        confirmed = [c for c in cands if c["verdict"] == "CONFIRMED"]
        assert confirmed, "horizontal basket write should be CONFIRMED by V6 state-delta"
        c = confirmed[0]
        assert c["rollback_status"] == "DONE_VERIFIED"
        assert c["state"]["delta_fields"] == ["itemtotal"]
        assert httpd.store[1] == {}            # rollback removed the planted item
        assert httpd.deletes, "rollback must delete the created object"
        assert not gw._halted
        assert ae.verify_ae_authz_run(run)
    finally:
        httpd.shutdown()


def test_strict_ownership_is_refuted_no_false_positive(tmp_path):
    httpd, origin, port = _app(vulnerable=False)
    try:
        gw, run, cands = _run(httpd, origin, port, tmp_path)
        verdicts = {c["verdict"] for c in cands}
        assert "CONFIRMED" not in verdicts     # victim basket never changes -> not EXPLOITED
        assert httpd.store[1] == {}
    finally:
        httpd.shutdown()


def test_no_write_approval_blocks_with_zero_send(tmp_path):
    httpd, origin, port = _app(vulnerable=True)
    try:
        gw, run, cands = _run(httpd, origin, port, tmp_path, write_approver=None)
        assert any(c["verdict"] == "BLOCKED" for c in cands)
        assert httpd.posts == []               # fail-closed: nothing written
    finally:
        httpd.shutdown()


def test_synthesis_is_pure():
    ctx = {"origin": "http://127.0.0.1:3000", "owner_ref": 1, "product_id": 1}
    r1, _ = synthesize_write_probe(_spec(), ctx)
    r2, _ = synthesize_write_probe(_spec(), ctx)
    assert r1 == r2
    assert r1["method"] == "POST" and r1["body_mode"] == "json"
    assert r1["hidden_fields"] == {"ProductId": 1, "BasketId": 1, "quantity": 1}
    assert r1["url_template"] == "/api/BasketItems"


def test_no_secret_in_run_or_records(tmp_path):
    httpd, origin, port = _app(vulnerable=True)
    try:
        gw, run, cands = _run(httpd, origin, port, tmp_path)
        blob = json.dumps(run) + json.dumps(cands)
        for secret in _SESS:
            assert secret not in blob
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
