"""WS-BAC-LANE acceptance W6 — two-step create-then-reassign WRITE primitive.

Juice Shop's *Manipulate Basket* cannot be solved by a single cross-owner
``POST /api/BasketItems`` — the server 401s a body ``BasketId`` that is not the caller's own
("Invalid BasketId"); the challenge only solves on ``PUT /api/BasketItems/:id`` whose handler
trusts a client-supplied ``BasketId``. The ``basket_item_reassign`` preset drives the actual
exploit as a gateway-run sequence:

  (A) POST to the ATTACKER's OWN basket (BasketId == own -> 200, created id captured), then
  (B) PUT that id with the VICTIM's BasketId -> item reassigned into the victim's basket.

This proves the production glue (catalog -> plan_write -> request_write -> approve ->
_run_write_after_approval -> gateway WRITE tier) solves it, against a Juice-ACCURATE fake that
401s the direct cross-owner POST:

  * ``basket_item_reassign`` -> CONFIRMED (V6 sees the item in the VICTIM's basket) + verified
    rollback (DELETE the created id) -> every basket restored;
  * the single-step ``basket_item`` on the SAME accurate fake -> REFUTED (401), nothing
    written — i.e. why the two-step is needed;
  * catalog purity + synthesis shape + UNAUTH pair skipped + mutate emits M1 only;
  * an UNAPPROVED sequence candidate -> no token -> zero send (fail-closed), unchanged.

Run: python3 tests/test_stage7_bac_write_create_then_reassign.py  (or via pytest)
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
from pentest_subsystem import authz_matrix_service as ams
from pentest_subsystem import authz_matrix_contract as amc
from pentest_subsystem import authz_identity_contract as idc
from pentest_subsystem.active_exploit_contract import (
    ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_STATE_MUTATION)
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_identity_provider import IdentityProvider, PUBLIC_SESSION_REF
from pentest_subsystem.authz_transport import RawLoopbackTransport
from pentest_subsystem.l3_approval_repository import L3ApprovalRepository, l3_sidecar_path_for
from pentest_subsystem.l3_approval_service import PersistentApprovalBroker
from pentest_subsystem.bac_lane_repository import BacLaneRepository, bac_lane_sidecar_path_for

STAGE_7_BAC_W6_ACCEPTANCE = "apts-stage7-bac-w6-create-then-reassign-acceptance-v1"

OID = "paorch-" + "f" * 48
_BID = {"victim@lab": 1, "attacker@lab": 2}


# --------------------------- catalog + synthesis ----------------------------
def test_catalog_reassign_preset_builds_sequence_spec():
    p = wsc.resolve_params({"preset": "basket_item_reassign"})
    assert wsc.technique(p) == wsc.TECHNIQUE_CREATE_THEN_REASSIGN
    spec = wsc.build_spec(p)
    assert spec["sequence"]["create"]["path"] == "/api/BasketItems"
    assert spec["sequence"]["create"]["method"] == "POST"
    assert spec["sequence"]["create"]["body_template"]["BasketId"] == "{attacker_ref}"
    assert spec["sequence"]["reassign"]["path"] == "/api/BasketItems/{created_id}"
    assert spec["sequence"]["reassign"]["method"] == "PUT"
    assert spec["sequence"]["reassign"]["body_template"]["BasketId"] == "{owner_ref}"
    assert spec["observe"]["path"] == "/rest/basket/{owner_ref}"
    assert spec["rollback"]["mode"] == bws.ROLLBACK_DELETE_CREATED
    # the single-step preset stays a direct-write spec (non-regression)
    assert "sequence" not in wsc.build_spec(wsc.resolve_params({"preset": "basket_item"}))
    assert wsc.technique(wsc.resolve_params({"preset": "basket_item"})) == wsc.TECHNIQUE_DIRECT
    assert wsc.build_spec(p) == wsc.build_spec(wsc.resolve_params({"preset": "basket_item_reassign"}))


def test_synthesize_sequence_carries_both_refs_and_runtime_id():
    spec = wsc.build_spec(wsc.resolve_params({"preset": "basket_item_reassign"}))
    victim = {"origin": "http://127.0.0.1:3000", "owner_ref": 1, "product_id": 1}
    attacker = {"origin": "http://127.0.0.1:3000", "owner_ref": 2, "product_id": 1}
    req, probe = bws.synthesize_write_sequence(spec, victim, attacker)
    seq = req["write_sequence"]
    # create targets the ATTACKER's own basket; reassign targets the VICTIM.
    assert seq["create"]["body"]["BasketId"] == 2
    assert seq["create"]["url"].endswith("/api/BasketItems")
    assert seq["reassign"]["body"]["BasketId"] == 1
    assert seq["reassign"]["url_template"].endswith("/api/BasketItems/{created_id}")  # runtime id
    assert seq["created_id_path"] == "data.id"
    # the record's M1 identity is the CREATE step, so candidate_id matches the gateway.
    assert req["method"] == "POST" and req["url_template"] == "/api/BasketItems"
    assert req["hidden_fields"] == seq["create"]["body"]
    p = probe({})
    assert p["url"].endswith("/rest/basket/1") and callable(p["rollback"])


def test_build_plan_skips_unauth_pair_and_mutate_emits_m1_only():
    spec = wsc.build_spec(wsc.resolve_params({"preset": "basket_item_reassign"}))
    ctx = {"u1": {"origin": "http://127.0.0.1:3000", "owner_ref": 1, "product_id": 1},
           "u2": {"origin": "http://127.0.0.1:3000", "owner_ref": 2, "product_id": 1}}
    ranks = {"u1": 1, "u2": 1}
    # authenticated BOLA pair -> a sequence candidate; UNAUTH attacker (public) -> skipped.
    plan = bws.build_write_plan([spec], ctx, [("u1", "u2"), ("u1", PUBLIC_SESSION_REF)], ranks)
    assert ("u1", "u2") in plan["extra_write_requests"]
    assert ("u1", PUBLIC_SESSION_REF) not in plan["extra_write_requests"]
    seq_req = plan["extra_write_requests"][("u1", "u2")][0]
    assert seq_req.get("write_sequence")
    # a sequence request mutates to M1 ONLY (no id-swap duplicates).
    cands = ams.mutate(seq_req, {"u1": [("num", "1")], "u2": [("num", "2")]}, "u1", "u2")
    assert len(cands) == 1 and cands[0]["mutation"] == amc.MUTATION_M1
    assert cands[0].get("write_sequence") == seq_req["write_sequence"]


# --------------------------- Juice-ACCURATE fake app ------------------------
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

    def _caller_bid(self):
        auth = str(self.headers.get("Authorization") or "")
        if auth.startswith("Bearer tok-"):
            try:
                return int(auth.rsplit("-", 1)[-1])
            except ValueError:
                return None
        return None

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = (self.rfile.read(length) if length else b"{}").decode() or "{}"
        return json.loads(raw)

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
        body = self._body()
        if self.path == "/rest/user/login":
            bid = _BID.get(body.get("email"))
            if bid is None:
                return self._send(401, b'{"error":"bad"}')
            return self._send(200, json.dumps(
                {"authentication": {"token": "tok-" + str(bid), "bid": bid,
                                    "umail": body.get("email")}}).encode())
        if self.path == "/api/BasketItems":
            caller = self._caller_bid()
            if caller is None:
                return self._send(401, b'{"error":"unauth"}')
            bid = int(body.get("BasketId"))
            if bid != caller:               # Juice: addBasketItem 401s a cross-owner POST
                return self._send(401, b'{"error":"Invalid BasketId"}')
            iid = self.server.counter
            self.server.counter += 1
            self.server.store.setdefault(bid, {})[iid] = dict(body)
            return self._send(200, json.dumps(
                {"status": "success", "data": {"id": iid, "BasketId": bid}}).encode())
        return self._send(404)

    def do_PUT(self):
        # Juice: quantityCheckBeforeBasketItemUpdate + finale update trust the body BasketId
        # (the VULN) for ANY authenticated caller -> the item moves to that basket.
        if self.path.startswith("/api/BasketItems/"):
            if self._caller_bid() is None:
                return self._send(401, b'{"error":"unauth"}')
            iid = int(self.path.rsplit("/", 1)[-1])
            body = self._body()
            new_bid = int(body.get("BasketId"))
            moved = None
            for items in self.server.store.values():
                if iid in items:
                    moved = items.pop(iid)
                    break
            if moved is None:
                return self._send(404, b'{"error":"no item"}')
            moved["BasketId"] = new_bid
            self.server.store.setdefault(new_bid, {})[iid] = moved
            return self._send(200, json.dumps(
                {"status": "success", "data": {"id": iid, "BasketId": new_bid}}).encode())
        return self._send(404)

    def do_DELETE(self):
        if self.path.startswith("/api/BasketItems/"):
            if self._caller_bid() is None:
                return self._send(401, b'{"error":"unauth"}')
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
            "allowed_http_methods": ["GET", "POST", "PUT", "DELETE"],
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


def _plan_approve_run(svc, target, preset, monkeypatch, *, approve=True):
    plan = bl.plan_write(svc, OID, target, write_seed={"preset": preset})
    cids = [c["candidate_id"] for c in plan["candidates"]]
    cards = bl.request_write(svc, OID, target, cids)["cards"]
    if approve:
        _approve_all(svc.repository.sqlite_path, cards)
    card_map = {c["candidate_id"]: c["approval_id"] for c in cards}
    awaiter = None if approve else (lambda _b, _a: "PENDING")
    return plan, bl._run_write_after_approval(svc, OID, target, card_map, None, awaiter=awaiter)


# --------------------------- production run path ----------------------------
def test_reassign_solves_manipulate_basket_confirmed_and_rolled_back(tmp_path, monkeypatch):
    httpd, origin, port = _app()
    try:
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
        monkeypatch.setattr(bl, "default_vault", lambda: vault)
        svc = _Service(tmp_path / "mission.db")
        idents, vault, _ = _idents_provider(origin)
        _patch_identities(monkeypatch, idents)
        target = {"target_type": "URL", "target_value": origin}

        plan, res = _plan_approve_run(svc, target, "basket_item_reassign", monkeypatch)
        assert plan["candidates"], "planner must emit sequence candidates"
        assert BacLaneRepository(bac_lane_sidecar_path_for(svc.repository.sqlite_path)
                                 ).load_write_seed(OID)["preset"] == "basket_item_reassign"
        assert res.get("status") == "COMPLETED", res
        assert res["summary"]["confirmed"] >= 1, res["summary"]   # item reached victim basket
        assert httpd.store[1] == {} and httpd.store[2] == {}      # every created item rolled back
    finally:
        httpd.shutdown()


def test_single_step_post_is_refuted_on_accurate_fake(tmp_path, monkeypatch):
    """The SAME accurate fake 401s a direct cross-owner POST -> the single-step preset proves
    nothing (REFUTED), which is exactly why the two-step primitive exists."""
    httpd, origin, port = _app()
    try:
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
        monkeypatch.setattr(bl, "default_vault", lambda: vault)
        svc = _Service(tmp_path / "mission.db")
        idents, vault, _ = _idents_provider(origin)
        _patch_identities(monkeypatch, idents)
        target = {"target_type": "URL", "target_value": origin}

        _plan, res = _plan_approve_run(svc, target, "basket_item", monkeypatch)
        assert res.get("status") == "COMPLETED", res
        assert res["summary"]["confirmed"] == 0, res["summary"]   # 401 -> no owner-state proof
        assert httpd.store[1] == {} and httpd.store[2] == {}      # nothing persisted
    finally:
        httpd.shutdown()


def test_reassign_unapproved_candidate_sends_nothing(tmp_path, monkeypatch):
    httpd, origin, port = _app()
    try:
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
        monkeypatch.setattr(bl, "default_vault", lambda: vault)
        svc = _Service(tmp_path / "mission.db")
        idents, vault, _ = _idents_provider(origin)
        _patch_identities(monkeypatch, idents)
        target = {"target_type": "URL", "target_value": origin}

        _plan, res = _plan_approve_run(svc, target, "basket_item_reassign", monkeypatch,
                                       approve=False)
        assert res["summary"]["confirmed"] == 0, res["summary"]
        assert httpd.store[1] == {} and httpd.store[2] == {}      # fail-closed: zero send
    finally:
        httpd.shutdown()


# --------------------------- reversible-first cleanup -----------------------
class _SecurePutHandler(_Handler):
    """Same accurate Juice fake, but the per-item UPDATE is PATCHED: PUT /api/BasketItems/:id
    refuses a cross-owner BasketId (403). So the two-step primitive's create (step A, to the
    attacker's OWN basket) SUCCEEDS and persists an item, but the reassign (step B) FAILS -> the
    exploit is REFUTED. The gateway must still UNDO the object step A created (reversible-first)."""
    def do_PUT(self):
        if self.path.startswith("/api/BasketItems/"):
            if self._caller_bid() is None:
                return self._send(401, b'{"error":"unauth"}')
            caller = self._caller_bid()
            body = self._body()
            if int(body.get("BasketId")) != caller:   # patched: no cross-owner reassign
                return self._send(403, b'{"error":"forbidden"}')
        return super().do_PUT()


def _app_secure_put():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _SecurePutHandler)
    httpd.store = {1: {}, 2: {}}
    httpd.counter = 5000
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}", httpd.server_address[1]


def test_reassign_refuted_still_rolls_back_the_created_item(tmp_path, monkeypatch):
    """Reversible-first: when the reassign (step B) is refused, the exploit is REFUTED but the
    item step A created in the ATTACKER's own basket must NOT leak — the gateway deletes it."""
    httpd, origin, port = _app_secure_put()
    try:
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
        monkeypatch.setattr(bl, "default_vault", lambda: vault)
        svc = _Service(tmp_path / "mission.db")
        idents, vault, _ = _idents_provider(origin)
        _patch_identities(monkeypatch, idents)
        target = {"target_type": "URL", "target_value": origin}

        _plan, res = _plan_approve_run(svc, target, "basket_item_reassign", monkeypatch)
        assert res.get("status") == "COMPLETED", res
        assert res["summary"]["confirmed"] == 0, res["summary"]        # step B refused -> no proof
        # the create in step A DID persist mid-run, but reversible-first cleanup deleted it:
        assert httpd.store[1] == {} and httpd.store[2] == {}, httpd.store
    finally:
        httpd.shutdown()


# ----------------- target-side immutability (noUpdate) -> INDETERMINATE -----
class _NoUpdatePutHandler(_Handler):
    """Accurate Juice fake for a HARDENED build: ``BasketItem.BasketId`` carries a Sequelize
    ``noUpdate`` constraint, so the reassign PUT is rejected 400 (verified live 2026-12-19).
    Step A (create in the attacker's OWN basket) still 200s and persists; step B's cross-owner
    reassign is REJECTED by the target's own immutability rule -> the cross-owner write never
    lands (no state delta). The gateway must report INDETERMINATE (unproven, NOT exploited — the
    challenge-style detector may flag the attempt, but we never claim CONFIRMED) AND still undo
    the item step A created (reversible-first)."""
    def do_PUT(self):
        if self.path.startswith("/api/BasketItems/"):
            if self._caller_bid() is None:
                return self._send(401, b'{"error":"unauth"}')
            body = self._body()
            if int(body.get("BasketId")) != self._caller_bid():   # noUpdate: cannot change owner
                return self._send(400, json.dumps({
                    "message": "null: `BasketId` cannot be updated due `noUpdate` constraint",
                    "errors": [{"field": "BasketId",
                                "message": "`BasketId` cannot be updated due `noUpdate` constraint"}],
                }).encode())
        return super().do_PUT()


def _app_noupdate_put():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _NoUpdatePutHandler)
    httpd.store = {1: {}, 2: {}}
    httpd.counter = 5000
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}", httpd.server_address[1]


def test_reassign_blocked_by_immutability_is_indeterminate(tmp_path, monkeypatch):
    """A reassign the TARGET rejects with a noUpdate/immutability 400 is reported INDETERMINATE
    (not a bare REFUTED): no cross-owner write lands, but the verdict surfaces why. Never
    CONFIRMED (fail-closed), and the item created in step A is still rolled back."""
    httpd, origin, port = _app_noupdate_put()
    try:
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
        monkeypatch.setattr(bl, "default_vault", lambda: vault)
        svc = _Service(tmp_path / "mission.db")
        idents, vault, _ = _idents_provider(origin)
        _patch_identities(monkeypatch, idents)
        target = {"target_type": "URL", "target_value": origin}

        _plan, res = _plan_approve_run(svc, target, "basket_item_reassign", monkeypatch)
        assert res.get("status") == "COMPLETED", res
        assert res["summary"]["confirmed"] == 0, res["summary"]          # nothing truly exploited
        assert res["summary"]["indeterminate"] >= 1, res["summary"]      # noUpdate -> INDETERMINATE
        assert res["summary"]["refuted"] == 0, res["summary"]            # not a bare REFUTED
        assert httpd.store[1] == {} and httpd.store[2] == {}, httpd.store  # step-A create undone
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
