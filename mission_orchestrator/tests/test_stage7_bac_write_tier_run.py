"""WS-BAC-LANE acceptance W2 — production WRITE-tier run path.

End-to-end through the REAL PersistentApprovalBroker and gateway against a JSON basket
fake app (Manipulate-Basket shape): plan_write -> request_write (one L3 card per
candidate) -> human approves -> run_write_lane_worker runs tier WRITE and the owner-visible
state delta is CONFIRMED with verified rollback. Also: an UNAPPROVED candidate yields no
token -> BLOCKED, zero send (fail-closed); and the pure planner/dispatcher are deterministic.

Run: python3 tests/test_stage7_bac_write_tier_run.py  (or via pytest)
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
from pentest_subsystem import bac_write_synthesis as bws
from pentest_subsystem import authz_identity_contract as idc
from pentest_subsystem.active_exploit_contract import (
    ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION)
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_identity_provider import IdentityProvider
from pentest_subsystem.authz_transport import RawLoopbackTransport
from pentest_subsystem.l3_approval_repository import L3ApprovalRepository, l3_sidecar_path_for
from pentest_subsystem.l3_approval_service import PersistentApprovalBroker
from pentest_subsystem.bac_write_synthesis import ROLLBACK_DELETE_CREATED

STAGE_7_BAC_W2_ACCEPTANCE = "apts-stage7-bac-w2-write-run-acceptance-v1"

_SESS = {"SESS-VICTIMW2-UNIQUE": 1, "SESS-ATTACKW2-UNIQUE": 2}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", ctype="text/html"):
        self.send_response(code)
        if body:
            self.send_header("Content-Type", ctype)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if p == "/":
            return self._send(200, b'<html><a href="/rest/basket/1">b</a></html>')
        if p.startswith("/rest/basket/"):
            bid = int(p.rsplit("/", 1)[-1])
            return self._send(200, json.dumps(
                {"status": "success", "data": {"id": bid, "itemtotal": len(self.server.store.get(bid, {}))}}
            ).encode(), "application/json")
        return self._send(404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads((self.rfile.read(length) if length else b"{}").decode() or "{}")
        if self.path == "/api/BasketItems":
            bid = int(body.get("BasketId"))            # VULNERABLE: trust body BasketId
            iid = self.server.counter
            self.server.counter += 1
            self.server.store.setdefault(bid, {})[iid] = dict(body)
            return self._send(200, json.dumps(
                {"status": "success", "data": {"id": iid, "BasketId": bid}}).encode(),
                "application/json")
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
    httpd.counter = 2000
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


def _idents_provider(origin):
    vault = InMemoryVault()
    idents = []
    for label, cval in (("victim", "SESS-VICTIMW2-UNIQUE"), ("attacker", "SESS-ATTACKW2-UNIQUE")):
        rec, cval = _identity(origin, label, cval)
        vault.put(rec["credential_ref"],
                  {"session": {"carrier": "cookie", "name": "sess", "value": cval}})
        idents.append(rec)
    return idents, IdentityProvider(vault, RawLoopbackTransport())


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


OID = "paorch-" + "d" * 48


def _ctx(origin, idents):
    v, a = idents[0]["identity_id"], idents[1]["identity_id"]
    return {v: {"origin": origin, "owner_ref": 1, "product_id": 1},
            a: {"origin": origin, "owner_ref": 2, "product_id": 1}}


# --------------------------- pure planner -----------------------------------
def test_plan_is_deterministic_and_cids_stable():
    origin = "http://127.0.0.1:3000"
    idents, _ = _idents_provider(origin)
    pairs = bl._default_pairs(idents)
    ranks = {i["identity_id"]: 1 for i in idents}
    p1 = bws.build_write_plan([_spec()], _ctx(origin, idents), pairs, ranks)
    p2 = bws.build_write_plan([_spec()], _ctx(origin, idents), pairs, ranks)
    cids1 = [e["candidate_id"] for e in p1["entries"]]
    assert cids1 == [e["candidate_id"] for e in p2["entries"]]
    assert all(c.startswith("cand-") for c in cids1)
    assert len(set(cids1)) == len(cids1)


def test_state_probe_dispatches_by_body_owner_ref():
    origin = "http://127.0.0.1:3000"
    idents, _ = _idents_provider(origin)
    pairs = [(idents[0]["identity_id"], idents[1]["identity_id"])]
    plan = bws.build_write_plan([_spec()], _ctx(origin, idents), pairs, {i["identity_id"]: 1 for i in idents})
    probe = bws.build_state_probe(plan["entries"])
    cand = {"method": "POST", "endpoint_template": "/api/BasketItems",
            "body": {"ProductId": 1, "BasketId": 1, "quantity": 1}}
    got = probe(cand)
    assert got and got["url"] == origin + "/rest/basket/1"
    assert probe({"method": "POST", "endpoint_template": "/api/BasketItems", "body": {}}) is None


# --------------------------- production run path ----------------------------
def _approve_all(mission_db, cards):
    broker = PersistentApprovalBroker(L3ApprovalRepository(l3_sidecar_path_for(mission_db)))
    for c in cards:
        broker.approve(c["approval_id"], approver="human")


def test_write_run_confirmed_with_verified_rollback(tmp_path, monkeypatch):
    httpd, origin, port = _app()
    try:
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
        svc = _Service(tmp_path / "mission.db")
        idents, provider = _idents_provider(origin)
        target = {"target_type": "URL", "target_value": origin}
        specs, ctx = [_spec()], _ctx(origin, idents)

        plan = bl.plan_write(svc, OID, target, write_specs=specs,
                             owner_ctx_by_identity=ctx, identities=idents)
        cids = [c["candidate_id"] for c in plan["candidates"]]
        assert cids, "planner must emit candidates"

        cards = bl.request_write(svc, OID, target, cids)["cards"]
        _approve_all(svc.repository.sqlite_path, cards)
        card_map = {c["candidate_id"]: c["approval_id"] for c in cards}

        res = bl.run_write_lane_worker(svc, OID, target, write_specs=specs,
                                       owner_ctx_by_identity=ctx, identities=idents,
                                       card_map=card_map, provider=provider)
        assert res["status"] == "COMPLETED", res
        assert res["summary"]["confirmed"] >= 1, res["summary"]
        assert httpd.store[1] == {} and httpd.store[2] == {}   # rollback restored every basket
    finally:
        httpd.shutdown()


def test_unapproved_candidate_blocked_zero_send(tmp_path, monkeypatch):
    httpd, origin, port = _app()
    try:
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
        svc = _Service(tmp_path / "mission.db")
        idents, provider = _idents_provider(origin)
        target = {"target_type": "URL", "target_value": origin}
        specs, ctx = [_spec()], _ctx(origin, idents)
        plan = bl.plan_write(svc, OID, target, write_specs=specs,
                             owner_ctx_by_identity=ctx, identities=idents)
        cids = [c["candidate_id"] for c in plan["candidates"]]
        cards = bl.request_write(svc, OID, target, cids)["cards"]
        # DO NOT approve any card -> no token -> every write candidate BLOCKED.
        card_map = {c["candidate_id"]: c["approval_id"] for c in cards}
        res = bl.run_write_lane_worker(svc, OID, target, write_specs=specs,
                                       owner_ctx_by_identity=ctx, identities=idents,
                                       card_map=card_map, provider=provider,
                                       awaiter=lambda _b, _a: "PENDING")
        assert res["summary"]["confirmed"] == 0, res["summary"]
        assert httpd.store[1] == {} and httpd.store[2] == {}   # nothing written
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
