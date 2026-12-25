"""Stage 7 BAC Lane — WRITE tier OWASP Juice Shop "Forged Review" (edit variant) preset.

The ``juice_review_edit`` preset drives a single-request write against Juice Shop's
``PATCH /rest/products/reviews`` handler, which updates ``{_id: body.id}`` for ANY authenticated
caller without checking authorship. V6 observes the victim's review row through
``GET /rest/products/{product_id}/reviews`` (root ``data``, row selected by ``_id``) and requires
the per-run canary in ``message``; a COMPENSATE rollback PATCHes the original message back.

The victim review ``_id`` comes from the operator seed (``extra.owner_ref``) and its author
from ``extra.owner_identity``: only the author's identity gets an owner ctx, so every write comes
from a DIFFERENT principal (the author editing their own review is legitimate, never a BAC proof)
and the COMPENSATE rollback runs as the author. Missing either -> nothing planned (fail-closed). All writes still pass the
gateway's LAB ∧ loopback ∧ RoE ∧ per-action L3 gates (invariants 4 & 5).

Run: python tests/test_stage7_bac_write_juice_review.py  (or via pytest)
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
from pentest_subsystem.l3_approval_repository import L3ApprovalRepository, l3_sidecar_path_for
from pentest_subsystem.l3_approval_service import PersistentApprovalBroker

STAGE_7_BAC_JUICE_FORGED_REVIEW_ACCEPTANCE = "apts-stage7-bac-juice-forged-review-write-acceptance-v1"

OID = "paorch-" + "e" * 48
_BID = {"victim@lab": 1, "attacker@lab": 2}
_EMAIL_BY_TOKEN = {"tok-1": "victim@lab", "tok-2": "attacker@lab"}
VICTIM_REVIEW = "rvVictim0001"       # MarsDB-style alnum _id of the victim's review
OTHER_REVIEW = "rvAttacker002"
ORIGINAL_MESSAGE = "Great juice"


# --------------------------------------------------------------------------- #
# Juice-accurate fake: JSON-bearer login + reviews list + unchecked PATCH edit.
# --------------------------------------------------------------------------- #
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

    def _caller(self):
        auth = str(self.headers.get("Authorization") or "")
        return _EMAIL_BY_TOKEN.get(auth[len("Bearer "):]) if auth.startswith("Bearer ") else None

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = (self.rfile.read(length) if length else b"{}").decode() or "{}"
        return json.loads(raw)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            return self._send(200, b"<html>juice</html>", "text/html")
        if path == "/rest/products/1/reviews":   # public in Juice
            rows = [dict(r, _id=rid) for rid, r in sorted(self.server.reviews.items())]
            return self._send(200, json.dumps({"status": "success", "data": rows}).encode())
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
        return self._send(404)

    def do_PATCH(self):
        if self.path == "/rest/products/reviews":
            caller = self._caller()
            if caller is None:
                return self._send(401, b'{"error":"unauth"}')
            body = self._body()
            rid = str(body.get("id"))
            row = self.server.reviews.get(rid)
            if row is None:
                return self._send(200, json.dumps({"modified": 0, "original": [], "updated": []}).encode())
            original = dict(row)
            if self.server.check_author and row["author"] != caller:
                return self._send(403, b'{"error":"not your review"}')
            row["message"] = str(body.get("message"))
            self.server.writes.append((caller, rid, original["author"], row["message"]))
            return self._send(200, json.dumps(
                {"modified": 1, "original": [original], "updated": [dict(row)]}).encode())
        return self._send(404)


def _app(check_author=False):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.reviews = {VICTIM_REVIEW: {"message": ORIGINAL_MESSAGE, "author": "victim@lab",
                                     "product": 1, "likesCount": 0, "likedBy": []},
                     OTHER_REVIEW: {"message": "Meh", "author": "attacker@lab",
                                    "product": 1, "likesCount": 0, "likedBy": []}}
    httpd.writes = []
    httpd.check_author = check_author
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
            "allowed_http_methods": ["GET", "POST", "PATCH"],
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
    return idc.seal_identity(core)


def _idents_vault(origin):
    vault = InMemoryVault()
    idents = []
    for label, email in (("victim", "victim@lab"), ("attacker", "attacker@lab")):
        rec = _identity(origin, label, email)
        vault.put(rec["credential_ref"], {"username": email, "password": "pw"})
        idents.append(rec)
    return idents, vault


def _seed(owner_ref=VICTIM_REVIEW, owner_identity="victim"):
    seed = {"preset": "juice_review_edit", "extra": {"product_id": 1}}
    if owner_ref is not None:
        seed["extra"]["owner_ref"] = owner_ref
    if owner_identity is not None:
        seed["extra"]["owner_identity"] = owner_identity
    return seed


def _labels(idents):
    return {i["identity_id"]: i["label"] for i in idents}


def _plan_approve_run(svc, target, seed, *, approve=True):
    plan = bl.plan_write(svc, OID, target, write_seed=seed)
    cids = [c["candidate_id"] for c in plan.get("candidates") or []]
    if not cids:
        return plan, None
    cards = bl.request_write(svc, OID, target, cids)["cards"]
    if approve:
        broker = PersistentApprovalBroker(L3ApprovalRepository(
            l3_sidecar_path_for(svc.repository.sqlite_path)))
        for c in cards:
            broker.approve(c["approval_id"], approver="human")
    card_map = {c["candidate_id"]: c["approval_id"] for c in cards}
    awaiter = None if approve else (lambda _b, _a: "PENDING")
    return plan, bl._run_write_after_approval(svc, OID, target, card_map, None, awaiter=awaiter)


def _setup(tmp_path, monkeypatch, port, origin, *, with_idents=False):
    idents, vault = _idents_vault(origin)
    monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: _roe(port))
    monkeypatch.setattr(bl, "default_vault", lambda: vault)
    monkeypatch.setattr(bl, "_authenticated_identities", lambda *a, **k: list(idents))
    svc, target = _Service(tmp_path / "mission.db"), {"target_type": "URL", "target_value": origin}
    return (svc, target, idents) if with_idents else (svc, target)


# --------------------------------------------------------------------------- #
# Pure wiring
# --------------------------------------------------------------------------- #
def test_review_preset_shape_and_gating():
    p = wsc.resolve_params(_seed())
    spec = wsc.build_spec(p)
    assert wsc.technique(p) == wsc.TECHNIQUE_DIRECT
    assert wsc.cookie_overlay(p) == {}
    assert spec["write"] == {"path": "/rest/products/reviews", "method": "PATCH",
                             "body_mode": "json",
                             "body_template": {"id": "{owner_ref}", "message": "{marker_message}"},
                             "owner_ref_field": "id"}
    assert spec["observe"]["observation_root"] == "data"
    assert spec["observe"]["key_field"] == "_id"
    assert spec["observe"]["canary_fields"] == ["message"]
    assert spec["rollback"]["mode"] == bws.ROLLBACK_COMPENSATE
    assert spec["rollback"]["method"] == "PATCH"
    assert wsc.preset_applicable("juice_review_edit", "juice") is True
    assert wsc.preset_applicable("juice_review_edit", "dvwa") is False
    assert wsc.preset_applicable("juice_review_edit", None) is False
    # not an auto-write preset (victim review id needs an operator choice)
    assert bl._auto_write_preset_for_app("juice") == "basket_item_reassign"


def test_review_preset_is_deterministic():
    assert wsc.build_spec(wsc.resolve_params(_seed())) == wsc.build_spec(wsc.resolve_params(_seed()))


def test_owner_ref_is_the_seeded_review_not_the_login_bid():
    p = wsc.resolve_params(_seed())
    ctx = bws.derive_owner_ctx("http://127.0.0.1:3000",
                               {"u1": {"bid": 1, "umail": "victim@lab"}, "u2": {"bid": 2}},
                               owner_ref_source=wsc.owner_ref_source(p),
                               extra=wsc.extra_constants(p))
    assert ctx["u1"]["owner_ref"] == VICTIM_REVIEW and ctx["u2"]["owner_ref"] == VICTIM_REVIEW
    assert ctx["u1"]["product_id"] == 1
    # no seeded victim review -> no owner ctx at all (fail-closed)
    p0 = wsc.resolve_params(_seed(owner_ref=None))
    assert bws.derive_owner_ctx("http://127.0.0.1:3000", {"u1": {"bid": 1}},
                                owner_ref_source=wsc.owner_ref_source(p0),
                                extra=wsc.extra_constants(p0)) == {}


def test_owner_identity_restricts_ctx_and_is_byte_identical_when_absent():
    idents = [{"identity_id": "id-v", "label": "victim"}, {"identity_id": "id-a", "label": "attacker"}]
    ctx = {"id-v": {"origin": "o", "owner_ref": "r", "owner_identity": "victim"},
           "id-a": {"origin": "o", "owner_ref": "r", "owner_identity": "victim"}}
    p = wsc.resolve_params(_seed())
    assert bl._restrict_to_owner_identity(ctx, idents, p) == {"id-v": {"origin": "o", "owner_ref": "r"}}
    # by identity_id too
    p_id = wsc.resolve_params(_seed(owner_identity="id-a"))
    assert list(bl._restrict_to_owner_identity(ctx, idents, p_id)) == ["id-a"]
    # unknown owner -> nothing (fail-closed)
    p_x = wsc.resolve_params(_seed(owner_identity="nobody"))
    assert bl._restrict_to_owner_identity(ctx, idents, p_x) == {}
    # key absent (every other preset) -> unchanged
    for name in ("basket_item", "basket_item_reassign", "dvwa_authbypass_details"):
        pn = wsc.resolve_params({"preset": name})
        assert bl._restrict_to_owner_identity(ctx, idents, pn) == ctx
        ph = bl._placeholder_owner_ctx("http://127.0.0.1:1", idents, pn)
        assert set(ph) == {"id-v", "id-a"}


def test_probe_selects_review_row_and_rollback_restores_message():
    p = wsc.resolve_params(_seed())
    ctx = bws.derive_owner_ctx("http://127.0.0.1:3000", {"u1": {"bid": 1}},
                               owner_ref_source=wsc.owner_ref_source(p),
                               extra=wsc.extra_constants(p))["u1"]
    req, probe_fn = bws.synthesize_write_probe(wsc.build_spec(p), ctx)
    assert req["method"] == "PATCH" and req["url"].endswith("/rest/products/reviews")
    probe = probe_fn({})
    assert probe["url"].endswith("/rest/products/1/reviews")
    assert probe["key_field"] == "_id" and probe["key_value"] == VICTIM_REVIEW
    desc = probe["rollback"]({"message": ORIGINAL_MESSAGE})
    assert desc["method"] == "PATCH"
    assert desc["json"] == {"id": VICTIM_REVIEW, "message": ORIGINAL_MESSAGE}


# --------------------------------------------------------------------------- #
# End-to-end against the Juice-accurate fake
# --------------------------------------------------------------------------- #
def test_forged_review_confirmed_and_rolled_back(tmp_path, monkeypatch):
    httpd, origin, port = _app()
    try:
        svc, target, idents = _setup(tmp_path, monkeypatch, port, origin, with_idents=True)
        plan, res = _plan_approve_run(svc, target, _seed())
        assert plan["candidates"], plan
        # only the author (victim) is the owner side; the writer is always someone else
        labels = _labels(idents)
        assert {labels.get(c["u1"], c["u1"]) for c in plan["candidates"]} == {"victim"}
        assert res.get("status") == "COMPLETED", res
        assert res["summary"]["confirmed"] >= 1, res["summary"]
        # no write by the author on its own review was ever counted (no self-edit pair)
        assert not any(c == a and m != ORIGINAL_MESSAGE for c, _r, a, m in httpd.writes), httpd.writes
        # the attacker edited the VICTIM's review (cross-author write landed)
        assert any(c == "attacker@lab" and rid == VICTIM_REVIEW and a == "victim@lab"
                   for c, rid, a, _m in httpd.writes), httpd.writes
        # COMPENSATE rollback restored the original message; the other review untouched
        assert httpd.reviews[VICTIM_REVIEW]["message"] == ORIGINAL_MESSAGE
        assert httpd.reviews[OTHER_REVIEW]["message"] == "Meh"
    finally:
        httpd.shutdown()


def test_author_checked_patch_is_not_confirmed(tmp_path, monkeypatch):
    httpd, origin, port = _app(check_author=True)
    try:
        svc, target = _setup(tmp_path, monkeypatch, port, origin)
        _plan, res = _plan_approve_run(svc, target, _seed())
        assert res is not None and res.get("status") == "COMPLETED", res
        # the author-checked app refuses every cross-author edit -> nothing to confirm
        assert res["summary"]["confirmed"] == 0, res["summary"]
        assert httpd.writes == [], httpd.writes
        assert httpd.reviews[VICTIM_REVIEW]["message"] == ORIGINAL_MESSAGE
    finally:
        httpd.shutdown()


def test_unapproved_review_write_sends_nothing(tmp_path, monkeypatch):
    httpd, origin, port = _app()
    try:
        svc, target = _setup(tmp_path, monkeypatch, port, origin)
        _plan, res = _plan_approve_run(svc, target, _seed(), approve=False)
        assert res["summary"]["confirmed"] == 0, res["summary"]
        assert httpd.writes == []
        assert httpd.reviews[VICTIM_REVIEW]["message"] == ORIGINAL_MESSAGE
    finally:
        httpd.shutdown()


@pytest.mark.parametrize("seed", [_seed(owner_ref=None), _seed(owner_identity="nobody")],
                         ids=["no-owner-ref", "unknown-owner-identity"])
def test_incomplete_seed_plans_nothing(tmp_path, monkeypatch, seed):
    httpd, origin, port = _app()
    try:
        svc, target = _setup(tmp_path, monkeypatch, port, origin)
        plan, res = _plan_approve_run(svc, target, seed)
        assert not plan.get("candidates"), plan
        assert res is None and httpd.writes == []
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
