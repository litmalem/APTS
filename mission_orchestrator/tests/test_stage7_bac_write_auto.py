"""WS-BAC-LANE acceptance W4-AUTO — one-shot WRITE tier (plan -> request L3 -> run).

Proves the additive ``bl.auto_write`` panel glue that collapses the three manual write
buttons (1·Rencanakan / 2·Minta izin L3 / 3·Jalankan tulis) into a single action whose
ONLY remaining human step is approving the per-candidate L3 cards — exactly as the panel's
new "Minta izin & jalankan (tulis)" button calls it. It composes the already-proven
plan_write/request_write/run_write and loosens no gate:

  * approved cards  -> the awaiting worker actuates + rolls back (CONFIRMED, zero residue);
  * unapproved card -> no token -> BLOCKED with zero send (fail-closed);
  * < MIN identities -> NEEDS_IDENTITIES, no cards minted;
  * origin busy      -> BLOCKED, no cards minted.

Run: python3 tests/test_stage7_bac_write_auto.py  (or via pytest)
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
from pentest_subsystem import authz_identity_contract as idc
from pentest_subsystem.active_exploit_contract import (
    ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION)
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_identity_provider import IdentityProvider
from pentest_subsystem.authz_transport import RawLoopbackTransport
from pentest_subsystem.l3_approval_repository import L3ApprovalRepository, l3_sidecar_path_for
from pentest_subsystem.l3_approval_service import PersistentApprovalBroker

STAGE_7_BAC_W4_AUTO_ACCEPTANCE = "apts-stage7-bac-w4-write-auto-acceptance-v1"

OID = "paorch-" + "a" * 48
_BID = {"victim@lab": 1, "attacker@lab": 2}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", ctype="application/json"):
        self.send_response(code)
        if body:
            self.send_header("Content-Type", ctype)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/rest/basket/"):
            bid = int(self.path.rsplit("/", 1)[-1])
            products = [it["ProductId"] for it in self.server.store.get(bid, {}).values()]
            return self._send(200, json.dumps(
                {"status": "success", "data": {"id": bid, "Products": products}}).encode())
        return self._send(404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = (self.rfile.read(length) if length else b"{}").decode() or "{}"
        body = json.loads(raw)
        if self.path == "/rest/user/login":
            bid = _BID.get(body.get("email"))
            if bid is None:
                return self._send(401, b'{"error":"bad"}')
            return self._send(200, json.dumps(
                {"authentication": {"token": "tok-" + str(bid), "bid": bid, "umail": body.get("email")}}
            ).encode())
        if self.path == "/api/BasketItems":
            if not str(self.headers.get("Authorization") or "").startswith("Bearer tok-"):
                return self._send(401, b'{"error":"unauth"}')
            bid = int(body.get("BasketId"))            # VULNERABLE: trust the body BasketId
            iid = self.server.counter
            self.server.counter += 1
            self.server.store.setdefault(bid, {})[iid] = dict(body)
            return self._send(200, json.dumps(
                {"status": "success", "data": {"id": iid, "BasketId": bid}}).encode())
        return self._send(404)

    def do_DELETE(self):
        if self.path.startswith("/api/BasketItems/"):
            iid = int(self.path.rsplit("/", 1)[-1])
            for items in self.server.store.values():
                items.pop(iid, None)
            return self._send(200, b"ok")
        return self._send(404)


def _app():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.store = {1: {}, 2: {}}
    httpd.counter = 5000
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}", httpd.server_address[1]


class _Service:
    class _R:
        def __init__(self, p):
            self.sqlite_path = str(p)

    def __init__(self, p):
        self.repository = self._R(p)


def _roe(port):
    return {"active_exploitation_allowed": True,
            "allowed_action_classes": [ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION],
            "allowed_http_methods": ["GET", "POST", "DELETE"],
            "allowed_auth_modes": ["SELF_REGISTERED_LAB_ACCOUNT"],
            "credential_usage_allowed": True,
            "target_allowlist": [f"127.0.0.1:{port}"],
            "environment": "LAB",
            "authz": {"max_requests_total": 600, "max_pages_per_identity": 60},
            "blast_radius": {"max_mutations": 50, "max_requests": 2000, "max_duration_s": 900}}


def _identity(origin, label, email):
    recipe = idc.normalize_auth_recipe(
        {"kind": "JSON_BEARER", "login_url": origin + "/rest/user/login", "method": "POST",
         "body_template": {"email": "{username}", "password": "{password}"},
         "token_json_path": "authentication.token",
         "header": "Authorization: Bearer {token}", "success_check": "status_in:200..299"},
        target_origin=origin)
    iid = idc.identity_id(origin, label)
    core = {"identity_id": iid, "label": label, "target_origin": origin,
            "role_label": "user", "role_rank": 1, "auth_recipe": recipe,
            "credential_kind": "JSON_BEARER", "credential_ref": "apts-dmi-at/" + iid,
            "username_hint": email, "state": idc.STATE_APPROVED, "approval_id": "appr-x",
            "last_login_check": None, "expires_at": None}
    return idc.seal_identity(core), email


def _idents_provider(origin):
    vault = InMemoryVault()
    idents = []
    for label, email in (("victim", "victim@lab"), ("attacker", "attacker@lab")):
        rec, email = _identity(origin, label, email)
        vault.put(rec["credential_ref"], {"username": email, "password": "pw"})
        idents.append(rec)
    return idents, vault, IdentityProvider(vault, RawLoopbackTransport())


def _patch_identities(monkeypatch, idents):
    monkeypatch.setattr(bl, "_authenticated_identities", lambda *a, **k: list(idents))


def _approve_all(mission_db, cards):
    broker = PersistentApprovalBroker(L3ApprovalRepository(l3_sidecar_path_for(mission_db)))
    for c in cards:
        broker.approve(c["approval_id"], approver="human")


# ---------------------------- happy path ------------------------------------
def test_auto_write_one_shot_confirmed_with_rollback(tmp_path, monkeypatch):
    """A single auto_write call plans, mints the per-candidate L3 cards and launches the
    awaiting worker. Here a capturing launcher holds the worker; we approve the minted cards
    (the ONLY human step) and run it inline — it actuates and rolls back cleanly."""
    httpd, origin, port = _app()
    try:
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
        monkeypatch.setattr(bl, "default_vault", lambda: vault)
        monkeypatch.setattr(bl, "_online_loop_active", lambda *a, **k: False)
        svc = _Service(tmp_path / "mission.db")
        idents, vault, _ = _idents_provider(origin)
        _patch_identities(monkeypatch, idents)
        target = {"target_type": "URL", "target_value": origin}

        held = {}

        def _capture(fn, *a):
            held["fn"] = fn
            held["args"] = a  # do NOT run yet — simulate the worker awaiting approval

        out = bl.auto_write(svc, OID, target, write_seed={"preset": "basket_item"},
                            launcher=_capture)
        assert out["bac_lane"] == "RUNNING_WRITE_TIER", out
        assert out["cards"], "auto_write must surface the minted L3 cards"
        assert out["candidates"] == len(out["cards"])
        assert httpd.store[1] == {} and httpd.store[2] == {}   # nothing written before approval

        # The only human step: approve the cards auto_write minted; then the held worker runs.
        _approve_all(svc.repository.sqlite_path, out["cards"])
        res = held["fn"](*held["args"])
        assert res.get("status") == "COMPLETED", res
        assert res["summary"]["confirmed"] >= 1, res["summary"]
        assert httpd.store[1] == {} and httpd.store[2] == {}   # rollback restored every basket
        assert OID not in bl._INFLIGHT                          # worker released the lock
    finally:
        httpd.shutdown()


def test_auto_write_unapproved_blocked_zero_send(tmp_path, monkeypatch):
    """Cards minted but never approved -> the worker's awaiter reports PENDING -> no token ->
    BLOCKED at the gateway with zero send (fail-closed)."""
    httpd, origin, port = _app()
    try:
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
        monkeypatch.setattr(bl, "default_vault", lambda: vault)
        monkeypatch.setattr(bl, "_online_loop_active", lambda *a, **k: False)
        monkeypatch.setattr(bl, "_derive_owner_ctx_live",
                            lambda origin, idents, params, **k:
                            {i["identity_id"]: {"origin": origin,
                                                "owner_ref": _BID["victim@lab"] if "victim" in i["identity_id"]
                                                else _BID["attacker@lab"], "product_id": 1} for i in idents})
        svc = _Service(tmp_path / "mission.db")
        idents, vault, _ = _idents_provider(origin)
        _patch_identities(monkeypatch, idents)
        target = {"target_type": "URL", "target_value": origin}
        out = bl.auto_write(svc, OID, target, write_seed={"preset": "basket_item"},
                            launcher=lambda fn, *a: fn(*a),
                            awaiter=lambda _b, _a: "PENDING")
        assert out["bac_lane"] == "RUNNING_WRITE_TIER", out
        assert httpd.store[1] == {} and httpd.store[2] == {}   # nothing written
    finally:
        httpd.shutdown()


# ---------------------------- fail-closed, no cards -------------------------
def test_auto_write_needs_identities_mints_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(bl, "_authenticated_identities", lambda *a, **k: [])  # < MIN
    svc = _Service(tmp_path / "mission.db")
    target = {"target_type": "URL", "target_value": "http://127.0.0.1:3000"}
    out = bl.auto_write(svc, OID, target, write_seed={"preset": "basket_item"})
    assert out["bac_lane"] == "NEEDS_IDENTITIES"
    assert out["cards"] == []


def test_auto_write_origin_busy_blocked_mints_nothing(tmp_path, monkeypatch):
    origin = "http://127.0.0.1:3000"
    idents, vault, _ = _idents_provider(origin)
    _patch_identities(monkeypatch, idents)
    monkeypatch.setattr(bl, "default_vault", lambda: vault)
    monkeypatch.setattr(bl, "_online_loop_active", lambda *a, **k: True)  # loop busy
    minted = {"n": 0}
    orig = bl.request_write

    def _count(service, oid, tgt, cids, **kw):
        minted["n"] += 1
        return orig(service, oid, tgt, cids, **kw)

    monkeypatch.setattr(bl, "request_write", _count)
    svc = _Service(tmp_path / "mission.db")
    target = {"target_type": "URL", "target_value": origin}
    out = bl.auto_write(svc, OID, target, write_seed={"preset": "basket_item"})
    assert out["bac_lane"] == "BLOCKED" and out["reason"] == "ONLINE_LOOP_ACTIVE"
    assert out["cards"] == []


def test_server_auto_write_drives_two_step_reassign_preset(tmp_path, monkeypatch):
    """The panel-independent server auto-write has no operator to pick a preset; it must drive
    the two-step create-then-reassign technique (the only one that solves the Juice POST-refused
    shape), NOT the single-request default that merely 401s cross-owner."""
    svc = _Service(tmp_path / "mission.db")
    origin = "http://127.0.0.1:3000"
    bl._SERVER_AUTO_WRITE_FIRED.discard(OID)   # durable one-shot cache is module-level
    monkeypatch.setattr(bl, "bac_lane_enabled", lambda *_a, **_k: True)
    monkeypatch.setattr(bl, "_resolve_campaign_target", lambda *a, **k: {"target_value": origin})
    monkeypatch.setattr(bl, "_authenticated_identities",
                        lambda *a, **k: [{"identity_id": "i1"}, {"identity_id": "i2"}])
    monkeypatch.setattr(bl, "_pending_write_cards", lambda *a, **k: [])
    monkeypatch.setattr(bl, "_write_app", lambda *a, **k: "juice")  # Juice target
    captured = {}

    def _capture_auto_write(service, oid, target, *, write_seed=None, launcher=None, **kw):
        captured["write_seed"] = write_seed
        return {"bac_lane": "RUNNING_WRITE_TIER", "candidates": 1, "cards": []}

    monkeypatch.setattr(bl, "auto_write", _capture_auto_write)
    out = bl.maybe_server_auto_write(svc, OID, source="unit")
    assert out["bac_lane"] == "RUNNING_WRITE_TIER", out
    assert captured["write_seed"] == {"preset": bl.AUTO_WRITE_PRESET}
    assert bl.AUTO_WRITE_PRESET == "basket_item_reassign"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
