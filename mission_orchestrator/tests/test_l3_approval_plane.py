"""Stage 7-OL (L3-UI) acceptance gate — persistent, web-approvable L3 approvals.

Mirrors the CAE/fuzzing containment style: external harness, recording fakes, no
real network I/O. Asserts the persistent approval plane is a faithful, fail-closed
twin of the in-memory ApprovalBroker and a drop-in for the gateway, that the human
decision is the only mint event, and that authorization is never minted here.
"""
from __future__ import annotations

import pytest

from pentest_subsystem import l3_approval_contract as lac
from pentest_subsystem import l3_approval_api as api
from pentest_subsystem.l3_approval_repository import L3ApprovalRepository, l3_sidecar_path_for
from pentest_subsystem.l3_approval_service import PersistentApprovalBroker
from pentest_subsystem.approval_broker import ApprovalError
from pentest_subsystem import active_exploitation_execution as ae
from pentest_subsystem.active_exploit_contract import ACTION_CLASS_FUZZING, ACTION_CLASS_ACTIVE_EXPLOITATION
from pentest_subsystem.fuzzing_payload_engine import build_campaign_plan
from pentest_subsystem.cae_success_oracle import SuccessOracle

STAGE_7OL_L3_APPROVAL_ACCEPTANCE = "apts-stage7ol-l3-approval-plane-acceptance-v2"
_MISSION_ID = "mission-gmo-1d0e3419-0263-48c9-988e-22c4d4959c59"

_TARGET = {"target_type": "URL", "target_value": "http://127.0.0.1:3000"}
_OTHER = {"target_type": "URL", "target_value": "http://127.0.0.1:4000"}
_FUZZ_POINT = {"route_template": "/rest/products/search", "param": "q"}
_FUZZ_FAMILY = "reflected-injection"


class _Clock:
    def __init__(self, t=1000.0):
        self.t = float(t)

    def __call__(self):
        return self.t

    def tick(self, d):
        self.t += d


def _broker(tmp_path, clock=None, ttl=300):
    repo = L3ApprovalRepository(tmp_path / "pentest_subsystem.db")
    return PersistentApprovalBroker(repo, clock=clock, ttl_seconds=ttl), repo


def _request(broker, target=_TARGET, nonce="n1", mission_id=_MISSION_ID):
    return broker.request_approval(
        action_class=ACTION_CLASS_FUZZING, primitive_id=ae.FUZZ_CAMPAIGN_PRIMITIVE_ID,
        target=target, http_method="GET", orchestration_id="paorch-x",
        mission_id=mission_id, nonce=nonce)


# --------------------------------------------------------------------------
# Contract
# --------------------------------------------------------------------------
def test_contract_seal_verify_and_tamper_detection():
    b = lac.binding_of(action_class=ACTION_CLASS_FUZZING, primitive_id="fuzz-campaign", target=_TARGET)
    rec = lac.approval_card_record(approval_id="l3appr-abc", state=lac.S_PENDING, binding=b,
                                   http_method="GET", orchestration_id="o", reversible=True,
                                   requested_at=1.0)
    assert lac.verify(rec)
    tampered = dict(rec)
    tampered["binding"] = {**rec["binding"], "target_value": "http://evil"}
    assert not lac.verify(tampered)


def test_contract_id_is_deterministic():
    b = lac.binding_of(action_class=ACTION_CLASS_FUZZING, primitive_id="fuzz-campaign", target=_TARGET)
    a1 = lac.deterministic_approval_id(binding=b, orchestration_id="o", requested_at=5.0, nonce="k")
    a2 = lac.deterministic_approval_id(binding=b, orchestration_id="o", requested_at=5.0, nonce="k")
    a3 = lac.deterministic_approval_id(binding=b, orchestration_id="o", requested_at=5.0, nonce="other")
    assert a1 == a2 and a1 != a3 and a1.startswith("l3appr-")


def test_card_view_never_exposes_a_token():
    b = lac.binding_of(action_class=ACTION_CLASS_FUZZING, primitive_id="fuzz-campaign", target=_TARGET)
    rec = lac.approval_card_record(approval_id="l3appr-abc", state=lac.S_APPROVED, binding=b,
                                   http_method="GET", orchestration_id="o", reversible=True,
                                   requested_at=1.0, approver="alice", token_sha256="deadbeef",
                                   expires_at=301.0, decided_at=1.0)
    view = lac.card_view(rec, now=1.0)
    assert "token" not in view and "token_sha256" not in view
    assert view["approver"] == "alice" and view["seconds_left"] == 300


def test_contract_v2_mission_id_is_sealed_and_surfaced():
    # v2 (additive): the owning human mission_id is part of the sealed core and is
    # projected to the panel, while remaining optional for older/CLI callers.
    b = lac.binding_of(action_class=ACTION_CLASS_FUZZING, primitive_id="fuzz-campaign", target=_TARGET)
    rec = lac.approval_card_record(approval_id="l3appr-abc", state=lac.S_PENDING, binding=b,
                                   http_method="GET", orchestration_id="paorch-x",
                                   mission_id=_MISSION_ID, reversible=True, requested_at=1.0)
    assert lac.verify(rec)
    assert rec["schema_version"] == lac.L3_APPROVAL_RECORD_SCHEMA_VERSION
    assert lac.card_view(rec, now=1.0)["mission_id"] == _MISSION_ID
    tampered = {**rec, "mission_id": "mission-gmo-evil"}      # sealed -> tamper breaks verify
    assert not lac.verify(tampered)
    # Optional: omitting mission_id still builds a valid card (view reads None).
    rec0 = lac.approval_card_record(approval_id="l3appr-x", state=lac.S_PENDING, binding=b,
                                    http_method="GET", orchestration_id="paorch-x",
                                    reversible=True, requested_at=1.0)
    assert lac.verify(rec0) and lac.card_view(rec0, now=1.0)["mission_id"] is None


# --------------------------------------------------------------------------
# Repository
# --------------------------------------------------------------------------
def test_repository_round_trip_and_append_only_events(tmp_path):
    repo = L3ApprovalRepository(tmp_path / "m.db")
    b = lac.binding_of(action_class=ACTION_CLASS_FUZZING, primitive_id="fuzz-campaign", target=_TARGET)
    pend = lac.approval_card_record(approval_id="l3appr-1", state=lac.S_PENDING, binding=b,
                                    http_method="GET", orchestration_id="o", reversible=True, requested_at=1.0)
    repo.write(pend, event="REQUESTED", at=1.0)
    appr = lac.approval_card_record(approval_id="l3appr-1", state=lac.S_APPROVED, binding=b,
                                    http_method="GET", orchestration_id="o", reversible=True,
                                    requested_at=1.0, approver="a", expires_at=301.0, decided_at=2.0)
    repo.write(appr, event="APPROVED", actor="a", at=2.0)
    assert repo.get("l3appr-1")["state"] == lac.S_APPROVED
    assert [c["approval_id"] for c in repo.list(state=lac.S_APPROVED)] == ["l3appr-1"]
    assert repo.list(state=lac.S_PENDING) == []
    evs = repo.events("l3appr-1")
    assert [e["event"] for e in evs] == ["REQUESTED", "APPROVED"]
    assert evs[0]["seq"] == 1 and evs[1]["seq"] == 2


def test_repository_refuses_unsealed_record(tmp_path):
    repo = L3ApprovalRepository(tmp_path / "m.db")
    with pytest.raises(ValueError):
        repo.write({"approval_id": "x", "state": "PENDING"}, event="REQUESTED")


# --------------------------------------------------------------------------
# PersistentApprovalBroker — the drop-in, fail-closed twin
# --------------------------------------------------------------------------
def test_happy_path_request_approve_consume_single_use(tmp_path):
    clock = _Clock()
    broker, _ = _broker(tmp_path, clock=clock)
    card = _request(broker)
    assert card["state"] == lac.S_PENDING and "token" not in card
    assert card["mission_id"] == _MISSION_ID       # v2: owning mission surfaced
    ref = broker.approve(card["approval_id"], approver="alice")
    assert ref == card["approval_id"]              # the gateway's consume reference
    assert broker.status(ref) == lac.S_APPROVED
    assert broker.record(ref)["mission_id"] == _MISSION_ID  # mission_id survives transitions
    out = broker.validate_and_consume(ref, action_class=ACTION_CLASS_FUZZING,
                                      primitive_id=ae.FUZZ_CAMPAIGN_PRIMITIVE_ID, target=_TARGET)
    assert out["approver"] == "alice"
    assert broker.status(ref) == lac.S_CONSUMED
    with pytest.raises(ApprovalError):            # single-use
        broker.validate_and_consume(ref, action_class=ACTION_CLASS_FUZZING,
                                    primitive_id=ae.FUZZ_CAMPAIGN_PRIMITIVE_ID, target=_TARGET)


def test_pending_card_cannot_be_consumed(tmp_path):
    broker, _ = _broker(tmp_path)
    card = _request(broker)
    with pytest.raises(ApprovalError):
        broker.validate_and_consume(card["approval_id"], action_class=ACTION_CLASS_FUZZING,
                                    primitive_id=ae.FUZZ_CAMPAIGN_PRIMITIVE_ID, target=_TARGET)


def test_expired_token_is_revoked_and_rejected(tmp_path):
    clock = _Clock()
    broker, _ = _broker(tmp_path, clock=clock, ttl=10)
    card = _request(broker)
    ref = broker.approve(card["approval_id"], approver="alice")
    clock.tick(11)
    with pytest.raises(ApprovalError):
        broker.validate_and_consume(ref, action_class=ACTION_CLASS_FUZZING,
                                    primitive_id=ae.FUZZ_CAMPAIGN_PRIMITIVE_ID, target=_TARGET)
    assert broker.status(ref) == lac.S_REVOKED


def test_binding_mismatch_rejected(tmp_path):
    broker, _ = _broker(tmp_path)
    card = _request(broker)
    ref = broker.approve(card["approval_id"], approver="alice")
    with pytest.raises(ApprovalError):            # different target
        broker.validate_and_consume(ref, action_class=ACTION_CLASS_FUZZING,
                                    primitive_id=ae.FUZZ_CAMPAIGN_PRIMITIVE_ID, target=_OTHER)


def test_denied_card_cannot_be_approved_or_consumed(tmp_path):
    broker, _ = _broker(tmp_path)
    card = _request(broker)
    broker.deny(card["approval_id"], approver="alice", reason="no")
    assert broker.status(card["approval_id"]) == lac.S_DENIED
    with pytest.raises(ApprovalError):
        broker.approve(card["approval_id"], approver="alice")
    with pytest.raises(ApprovalError):
        broker.validate_and_consume(card["approval_id"], action_class=ACTION_CLASS_FUZZING,
                                    primitive_id=ae.FUZZ_CAMPAIGN_PRIMITIVE_ID, target=_TARGET)


def test_emergency_stop_revokes_and_halts_plane(tmp_path):
    broker, repo = _broker(tmp_path)
    c1 = _request(broker, nonce="a")
    c2 = _request(broker, nonce="b")
    broker.approve(c2["approval_id"], approver="alice")
    revoked = broker.emergency_stop(actor="operator")
    assert revoked == 2 and broker.halted is True
    assert broker.status(c1["approval_id"]) == lac.S_REVOKED
    assert broker.status(c2["approval_id"]) == lac.S_REVOKED
    with pytest.raises(ApprovalError):            # no new requests while halted
        _request(broker, nonce="c")
    with pytest.raises(ApprovalError):            # no consume while halted
        broker.validate_and_consume(c2["approval_id"], action_class=ACTION_CLASS_FUZZING,
                                    primitive_id=ae.FUZZ_CAMPAIGN_PRIMITIVE_ID, target=_TARGET)


def test_await_decision_returns_on_web_approve_and_times_out(tmp_path):
    clock = _Clock()
    broker, repo = _broker(tmp_path, clock=clock)
    # A separate broker over the SAME store stands in for the web process.
    web = PersistentApprovalBroker(repo, clock=clock)
    card = _request(broker)

    def sleep(_s):
        clock.tick(1)
        web.approve(card["approval_id"], approver="web-alice")  # human clicks Approve

    state = broker.await_decision(card["approval_id"], timeout_s=30, poll_s=1, sleep=sleep)
    assert state == lac.S_APPROVED

    card2 = _request(broker, nonce="t2")
    state2 = broker.await_decision(card2["approval_id"], timeout_s=2, poll_s=1,
                                   sleep=lambda _s: clock.tick(1))
    assert state2 == lac.S_PENDING  # timed out -> caller fail-closes


# --------------------------------------------------------------------------
# Gateway integration — drop-in, and authorization never minted here
# --------------------------------------------------------------------------
class _Fake:
    def __init__(self):
        self.calls = []

    def tr(self, d):
        self.calls.append((d["method"], d["url"]))
        return {"status_code": 200}

    def ch(self):
        return {"data": []}


def _fuzz_roe():
    return {
        "active_exploitation_allowed": True,
        "allowed_action_classes": [ACTION_CLASS_FUZZING, ACTION_CLASS_ACTIVE_EXPLOITATION],
        "allowed_http_methods": ["GET", "POST"],
        "allowed_auth_modes": ["SELF_REGISTERED_LAB_ACCOUNT"],
        "credential_usage_allowed": True,
        "payload_catalog_allowlist": [_FUZZ_FAMILY],
        "human_approval_required_for": [ACTION_CLASS_FUZZING],
        "target_allowlist": ["127.0.0.1:3000"],
        "environment": "LAB",
        "blast_radius": {"max_mutations": 5, "max_requests": 50, "max_duration_s": 900, "max_payloads": 3},
    }


def _plan():
    return build_campaign_plan(_FUZZ_POINT, _FUZZ_FAMILY, {"max_payloads": 3, "max_requests": 50})


def _gateway(tmp_path, broker):
    js = _Fake()
    gw = ae.ActiveExploitationGateway(_fuzz_roe(), transport=js.tr, oracle_fetcher=js.ch,
                                      approval_broker=broker, success_oracle=SuccessOracle(),
                                      enable_classes=[ACTION_CLASS_ACTIVE_EXPLOITATION, ACTION_CLASS_FUZZING])
    return gw, js


def test_gateway_fuzzing_fail_closed_without_web_approval(tmp_path):
    broker, _ = _broker(tmp_path)
    gw, js = _gateway(tmp_path, broker)
    run = gw.run_fuzzing_campaign("paorch-x", _TARGET, _plan())  # no token at all
    assert run["outcome"] == "BLOCKED_NO_APPROVAL"
    assert len(js.calls) == 0
    assert run["semantics"]["authorization_minted"] is False


def test_gateway_fuzzing_actuates_with_web_approval_then_single_use(tmp_path):
    broker, _ = _broker(tmp_path)
    gw, js = _gateway(tmp_path, broker)
    card = _request(broker)
    ref = broker.approve(card["approval_id"], approver="web-alice")  # the human mint event
    run = gw.run_fuzzing_campaign("paorch-x", _TARGET, _plan(), approval_token=ref)
    assert run["outcome"] == "COMPLETED"
    assert len(js.calls) >= 1
    assert run["semantics"]["authorization_minted"] is False  # inv.4 — never minted here
    # Reusing the same reference is single-use -> fail-closed.
    run2 = gw.run_fuzzing_campaign("paorch-x", _TARGET, _plan(), approval_token=ref)
    assert run2["outcome"] == "BLOCKED_APPROVAL_INVALID"


def test_gateway_fuzzing_blocked_after_web_deny(tmp_path):
    broker, _ = _broker(tmp_path)
    gw, js = _gateway(tmp_path, broker)
    card = _request(broker)
    broker.deny(card["approval_id"], approver="web-alice", reason="out of scope")
    run = gw.run_fuzzing_campaign("paorch-x", _TARGET, _plan(), approval_token=card["approval_id"])
    assert run["outcome"] == "BLOCKED_APPROVAL_INVALID"
    assert len(js.calls) == 0


# --------------------------------------------------------------------------
# Web API — the only write surface is the human decision
# --------------------------------------------------------------------------
class _FakeRepoService:
    class _R:
        def __init__(self, p):
            self.sqlite_path = p
    def __init__(self, p):
        self.repository = self._R(p)


class _FakeHandler:
    def __init__(self, service, path, *, body=None, origin=None, host="127.0.0.1:8790"):
        self.service = service
        self.path = path
        self._body = body
        self.headers = {"Origin": origin, "Host": host} if origin else {"Host": host}
        self.headers = _Headers(self.headers)
        self.sent = None

    def _send_json(self, status, payload):
        self.sent = (status, payload)

    def _read_json(self):
        return self._body


class _Headers(dict):
    def get(self, k, default=None):
        return super().get(k, default)


def test_api_decision_flow_and_emergency_stop(tmp_path):
    mission_db = tmp_path / "pentest_subsystem.db"
    service = _FakeRepoService(mission_db)
    # Seed a PENDING card via the API's own broker (same sidecar the API resolves).
    broker = api.broker(service)
    card = _request(broker)

    # GET pending
    h = _FakeHandler(service, api.PREFIX + "/pending")
    assert api.handle_get(h) is True
    status, body = h.sent
    assert status == 200 and len(body["pending"]) == 1
    assert body["api_semantics"]["authorization_minted"] is False

    # POST decision APPROVE (the human mint event); no token returned to caller
    h = _FakeHandler(service, api.PREFIX + "/decision",
                     body={"approval_id": card["approval_id"], "decision": "APPROVE", "approver": "web-alice"})
    assert api.handle_post(h) is True
    status, body = h.sent
    assert status == 200 and body["token_returned"] is False
    assert body["card"]["state"] == lac.S_APPROVED and "token_sha256" not in body["card"]

    # A fresh broker over the same store sees APPROVED (cross-process semantics).
    broker2 = api.broker(service)
    assert broker2.status(card["approval_id"]) == lac.S_APPROVED

    # Emergency stop halts the plane.
    h = _FakeHandler(service, api.PREFIX + "/emergency-stop", body={"actor": "operator"})
    assert api.handle_post(h) is True
    status, body = h.sent
    assert status == 200 and body["halted"] is True
    assert broker2.halted is True


def test_api_rejects_cross_origin_decision(tmp_path):
    service = _FakeRepoService(tmp_path / "pentest_subsystem.db")
    h = _FakeHandler(service, api.PREFIX + "/decision", origin="http://evil.example",
                     body={"approval_id": "x", "decision": "APPROVE", "approver": "a"})
    assert api.handle_post(h) is True
    status, body = h.sent
    assert status == 403


def test_api_decision_requires_approver_and_valid_decision(tmp_path):
    service = _FakeRepoService(tmp_path / "pentest_subsystem.db")
    broker, _ = _broker(tmp_path)
    card = _request(broker)
    h = _FakeHandler(service, api.PREFIX + "/decision",
                     body={"approval_id": card["approval_id"], "decision": "MAYBE", "approver": "a"})
    assert api.handle_post(h) is True
    assert h.sent[0] == 400
