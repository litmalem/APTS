"""WS-BAC-LANE acceptance W4 — PRODUCTION WRITE-tier wiring (Manipulate Basket).

The engine/synthesis/owner-ctx were proven by W2/W3. This proves the *production glue* that
drives them from an operator seed exactly as the panel/API does:

  catalog.resolve_params/build_spec  (pure, deterministic, operator DATA)
    -> bl.plan_write(write_seed=...)  (candidate_ids, no target I/O, seed persisted)
    -> bl.request_write(candidate_ids) (one CONTROLLED_STATE_MUTATION L3 card each)
    -> human approves
    -> bl.run_write / _run_write_after_approval (live owner-ctx from the LOGIN bid,
       then the gateway WRITE tier: per-action L3 + V6 state-delta + verified rollback).

Against a Juice-shaped JSON basket fake: an authenticated attacker POSTs /api/BasketItems
with the VICTIM's BasketId; the victim's basket changes (CONFIRMED) and the created item is
rolled back. An UNAPPROVED candidate yields no token -> BLOCKED, zero send (fail-closed).

Run: python3 tests/test_stage7_bac_write_production.py  (or via pytest)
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
from pentest_subsystem import bac_write_spec_catalog as wsc
from pentest_subsystem import bac_write_synthesis as bws
from pentest_subsystem import authz_identity_contract as idc
from pentest_subsystem.active_exploit_contract import (
    ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION)
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_identity_provider import IdentityProvider
from pentest_subsystem.authz_transport import RawLoopbackTransport
from pentest_subsystem.l3_approval_repository import L3ApprovalRepository, l3_sidecar_path_for
from pentest_subsystem.l3_approval_service import PersistentApprovalBroker
from pentest_subsystem.bac_lane_repository import BacLaneRepository, bac_lane_sidecar_path_for

STAGE_7_BAC_W4_ACCEPTANCE = "apts-stage7-bac-w4-write-production-acceptance-v1"

OID = "paorch-" + "e" * 48
# email -> own basket id, mirroring Juice's login body {authentication:{token, bid}}
_BID = {"victim@lab": 1, "attacker@lab": 2}


# --------------------------- catalog purity ---------------------------------
def test_catalog_resolve_and_build_deterministic():
    p1 = wsc.resolve_params({"preset": "basket_item"})
    p2 = wsc.resolve_params(None)  # default preset
    assert p1 == p2 and p1["preset"] == "basket_item"
    spec = wsc.build_spec(p1)
    assert spec["write"]["path"] == "/api/BasketItems"
    assert spec["write"]["owner_ref_field"] == "BasketId"
    assert spec["observe"]["path"] == "/rest/basket/{owner_ref}"
    assert spec["rollback"]["mode"] == bws.ROLLBACK_DELETE_CREATED
    assert wsc.owner_ref_source(p1) == "bid"
    assert wsc.extra_constants(p1) == {"product_id": 1}
    assert wsc.build_spec(p1) == wsc.build_spec(wsc.resolve_params({"preset": "basket_item"}))


def test_catalog_overrides_win_and_unknown_preset_fails():
    p = wsc.resolve_params({"preset": "basket_item", "write_path": "/api/Comments",
                            "extra": {"product_id": 9}})
    assert p["write_path"] == "/api/Comments"
    assert wsc.extra_constants(p) == {"product_id": 9}  # merged over preset
    with pytest.raises(KeyError):
        wsc.resolve_params({"preset": "does-not-exist"})


# --------------------------- Juice-shaped fake app --------------------------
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
        if self.path == "/":
            return self._send(200, b"<html><a href='/rest/basket/1'>b</a></html>", "text/html")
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
            # Realistic Juice: the write needs a valid bearer (any authenticated user) — the
            # VULN is only that it then trusts the body BasketId (no owner check on it).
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


class _Repo:
    def __init__(self, path):
        self.sqlite_path = str(path)


class _Service:
    def __init__(self, path):
        self.repository = _Repo(path)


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


# --------------------------- production run path ----------------------------
def test_production_write_confirmed_with_rollback(tmp_path, monkeypatch):
    httpd, origin, port = _app()
    try:
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
        monkeypatch.setattr(bl, "default_vault", lambda: vault)
        svc = _Service(tmp_path / "mission.db")
        idents, vault, _ = _idents_provider(origin)
        _patch_identities(monkeypatch, idents)
        target = {"target_type": "URL", "target_value": origin}

        # 1) plan from the operator seed (no target I/O); seed persisted
        plan = bl.plan_write(svc, OID, target, write_seed={"preset": "basket_item"})
        cids = [c["candidate_id"] for c in plan["candidates"]]
        assert cids, "planner must emit candidates"
        assert BacLaneRepository(bac_lane_sidecar_path_for(svc.repository.sqlite_path)
                                 ).load_write_seed(OID)["preset"] == "basket_item"

        # 2) one L3 card per candidate, then human approves
        cards = bl.request_write(svc, OID, target, cids)["cards"]
        _approve_all(svc.repository.sqlite_path, cards)
        card_map = {c["candidate_id"]: c["approval_id"] for c in cards}

        # 3) run the production body directly (synchronous) — reloads the seed, derives the
        #    live owner-ctx from each login's bid, runs the gateway WRITE tier.
        res = bl._run_write_after_approval(svc, OID, target, card_map, None)
        assert res.get("status") == "COMPLETED", res
        assert res["summary"]["confirmed"] >= 1, res["summary"]
        assert httpd.store[1] == {} and httpd.store[2] == {}   # rollback restored every basket
    finally:
        httpd.shutdown()


def test_production_unapproved_blocked_zero_send(tmp_path, monkeypatch):
    httpd, origin, port = _app()
    try:
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
        monkeypatch.setattr(bl, "default_vault", lambda: vault)
        svc = _Service(tmp_path / "mission.db")
        idents, vault, _ = _idents_provider(origin)
        _patch_identities(monkeypatch, idents)
        target = {"target_type": "URL", "target_value": origin}
        plan = bl.plan_write(svc, OID, target, write_seed={"preset": "basket_item"})
        cids = [c["candidate_id"] for c in plan["candidates"]]
        cards = bl.request_write(svc, OID, target, cids)["cards"]
        card_map = {c["candidate_id"]: c["approval_id"] for c in cards}
        # DO NOT approve -> awaiter reports PENDING -> no token -> BLOCKED, zero send.
        monkeypatch.setattr(bl, "_derive_owner_ctx_live",
                            lambda origin, idents, params, **k:
                            {i["identity_id"]: {"origin": origin, "owner_ref": _BID["victim@lab"]
                                                if "victim" in i["identity_id"] else _BID["attacker@lab"],
                                                "product_id": 1} for i in idents})
        res = bl._run_write_after_approval(svc, OID, target, card_map, None,
                                           awaiter=lambda _b, _a: "PENDING")
        assert res["summary"]["confirmed"] == 0, res["summary"]
        assert httpd.store[1] == {} and httpd.store[2] == {}
    finally:
        httpd.shutdown()


def test_second_account_login_fails_records_session_lost(tmp_path, monkeypatch):
    """The live blocker for Manipulate Basket: the attacker account cannot log in. The
    horizontal BOLA write pair then needs a principal we can't authenticate, so the gateway
    records a VISIBLE BLOCKED/SESSION_LOST candidate (not a silent skip) — and nothing is
    written. Here the attacker's email is not registered in the fake, so its login 401s."""
    httpd, origin, port = _app()
    try:
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
        monkeypatch.setattr(bl, "default_vault", lambda: vault)
        svc = _Service(tmp_path / "mission.db")
        # victim is registered (bid=1); attacker uses an unregistered email -> login fails.
        vault = InMemoryVault()
        idents = []
        for label, email in (("victim", "victim@lab"), ("attacker", "ghost@lab")):
            rec, email = _identity(origin, label, email)
            vault.put(rec["credential_ref"], {"username": email, "password": "pw"})
            idents.append(rec)
        provider = IdentityProvider(vault, RawLoopbackTransport())
        _patch_identities(monkeypatch, idents)
        target = {"target_type": "URL", "target_value": origin}
        plan = bl.plan_write(svc, OID, target, write_seed={"preset": "basket_item"})
        cids = [c["candidate_id"] for c in plan["candidates"]]
        cards = bl.request_write(svc, OID, target, cids)["cards"]
        _approve_all(svc.repository.sqlite_path, cards)
        card_map = {c["candidate_id"]: c["approval_id"] for c in cards}
        res = bl._run_write_after_approval(svc, OID, target, card_map, None, provider=provider)
        assert res.get("status") == "COMPLETED", res
        assert res["summary"]["confirmed"] == 0, res["summary"]        # no cross-principal proof
        assert res["summary"]["blocked"] >= 1, res["summary"]          # SESSION_LOST surfaced
        assert httpd.store[1] == {} and httpd.store[2] == {}           # nothing written
    finally:
        httpd.shutdown()


def test_run_write_launches_and_releases_lock(tmp_path, monkeypatch):
    httpd, origin, port = _app()
    try:
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
        monkeypatch.setattr(bl, "default_vault", lambda: vault)
        monkeypatch.setattr(bl, "_online_loop_active", lambda *a, **k: False)
        svc = _Service(tmp_path / "mission.db")
        idents, vault, _ = _idents_provider(origin)
        _patch_identities(monkeypatch, idents)
        target = {"target_type": "URL", "target_value": origin}
        plan = bl.plan_write(svc, OID, target, write_seed={"preset": "basket_item"})
        cids = [c["candidate_id"] for c in plan["candidates"]]
        cards = bl.request_write(svc, OID, target, cids)["cards"]
        _approve_all(svc.repository.sqlite_path, cards)
        card_map = {c["candidate_id"]: c["approval_id"] for c in cards}
        # synchronous launcher so the worker finishes before we assert
        out = bl.run_write(svc, OID, target, card_map=card_map,
                           launcher=lambda fn, *a: fn(*a))
        assert out["bac_lane"] == "RUNNING_WRITE_TIER"
        assert OID not in bl._INFLIGHT          # lock released by the worker's finally
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
