"""Stage F4 acceptance — reversible-first state-mutating fuzzing (bounded, fail-closed).

A mutative campaign is POST-only under CONTROLLED_FUZZING and MUST declare how each created
resource is undone (reversible-first): the planner refuses a mutative campaign without a rollback,
and the gateway undoes every mutative payload it sends (hash-only status). All F1-F2 fail-closed
controls still hold; a mutative payload lacking a rollback is never sent. run_chain + the
non-mutative plan are untouched.
"""
from __future__ import annotations

import pytest

from pentest_subsystem import active_exploitation_execution as ae
from pentest_subsystem.fuzzing_payload_engine import build_campaign_plan, verify_campaign_plan, FuzzPlanError
from pentest_subsystem.approval_broker import ApprovalBroker
from pentest_subsystem.cae_success_oracle import SuccessOracle

_TARGET = {"target_type": "URL", "target_value": "http://127.0.0.1:3000"}
_FAMILY = "reflected-injection"
_ROLLBACK = {"method": "DELETE", "route_template": "/api/Comments/{id}", "id_from": "body.id"}
_MPOINT = {"route_template": "/api/Comments", "param": "message", "rollback": _ROLLBACK}


class _Backend:
    def __init__(self, with_id=True):
        self.calls = []
        self._with_id = with_id
    def transport(self, d):
        self.calls.append((d["method"], d["url"]))
        if d["method"] == "POST":
            echo = d.get("json", {}).get("message", "")
            body = {"echo": echo}
            if self._with_id:
                body["id"] = 42
            return {"status_code": 200, "body": body}
        return {"status_code": 200}  # DELETE rollback
    def deletes(self):
        return [u for m, u in self.calls if m == "DELETE"]


def _roe():
    return {
        "active_exploitation_allowed": True,
        "allowed_action_classes": [ae.ACTION_CLASS_FUZZING],
        "allowed_http_methods": ["POST"],
        "payload_catalog_allowlist": [_FAMILY],
        "human_approval_required_for": [ae.ACTION_CLASS_FUZZING],
        "target_allowlist": ["127.0.0.1:3000"],
        "environment": "LAB",
        "blast_radius": {"max_mutations": 10, "max_requests": 50, "max_duration_s": 900, "max_payloads": 2},
    }


def _gw(backend):
    broker = ApprovalBroker()
    gw = ae.ActiveExploitationGateway(_roe(), transport=backend.transport, oracle_fetcher=lambda: {"data": []},
                                      approval_broker=broker, success_oracle=SuccessOracle())
    card = broker.request_approval(action_class=ae.ACTION_CLASS_FUZZING, primitive_id=ae.FUZZ_CAMPAIGN_PRIMITIVE_ID,
                                   target=_TARGET, http_method="POST", orchestration_id="o")
    return gw, broker.approve(card["approval_id"], approver="sec")


# ---- planner: reversible-first is mandatory ----------------------------------------------------

def test_STAGE_F4_ACCEPTANCE_planner_requires_rollback_for_mutative():
    plan = build_campaign_plan(_MPOINT, _FAMILY, {"max_payloads": 2, "max_requests": 50}, mutative=True)
    assert verify_campaign_plan(plan)
    assert plan["semantics"]["state_mutating"] is True and plan["semantics"]["reversible_first"] is True
    assert plan["semantics"]["non_destructive"] is False
    for c in plan["candidates"]:
        assert c["rollback"] == _ROLLBACK and c["non_destructive"] is False
        assert c["request_descriptor"]["method"] == "POST"
    # No rollback declared -> refused (no state change without a declared undo).
    with pytest.raises(FuzzPlanError):
        build_campaign_plan({"route_template": "/api/Comments", "param": "message"}, _FAMILY,
                            {"max_payloads": 2, "max_requests": 50}, mutative=True)
    # Mutative is bounded to POST.
    with pytest.raises(FuzzPlanError):
        build_campaign_plan({**_MPOINT, "method": "PUT"}, _FAMILY,
                            {"max_payloads": 2, "max_requests": 50}, mutative=True)


def test_STAGE_F4_ACCEPTANCE_non_mutative_plan_has_no_f4_keys():
    plan = build_campaign_plan({"route_template": "/s", "param": "q"}, _FAMILY,
                               {"max_payloads": 2, "max_requests": 50})
    assert "state_mutating" not in plan["semantics"] and "reversible_first" not in plan["semantics"]
    assert plan["semantics"]["non_destructive"] is True
    assert all("rollback" not in c for c in plan["candidates"])


# ---- gateway: reversible-first undo -------------------------------------------------------------

def test_STAGE_F4_ACCEPTANCE_gateway_rolls_back_every_mutative_payload():
    backend = _Backend(with_id=True)
    gw, token = _gw(backend)
    plan = build_campaign_plan(_MPOINT, _FAMILY, {"max_payloads": 2, "max_requests": 50}, mutative=True)
    run = gw.run_fuzzing_campaign("o", _TARGET, plan, approval_token=token)
    assert run["outcome"] == "COMPLETED" and run["payloads_sent"] == 2
    # Every sent payload was undone (reversible-first) and the DELETE actually fired.
    assert all(p["rollback"]["status"] == "ROLLED_BACK" for p in run["payloads"])
    assert len(backend.deletes()) == 2
    assert run["confirmed_injection_points"]           # marker reflected in the POST echo
    assert ae.verify_ae_fuzz_run(run)


def test_STAGE_F4_ACCEPTANCE_rollback_flags_missing_id_for_review():
    backend = _Backend(with_id=False)  # response carries no created id
    gw, token = _gw(backend)
    plan = build_campaign_plan(_MPOINT, _FAMILY, {"max_payloads": 2, "max_requests": 50}, mutative=True)
    run = gw.run_fuzzing_campaign("o", _TARGET, plan, approval_token=token)
    assert all(p["rollback"]["status"] == "NO_ID_TO_ROLLBACK" for p in run["payloads"])
    assert backend.deletes() == []  # nothing to delete without an id


# ---- hardening: all F1-F2 fail-closed controls still hold for the mutative path ----------------

def test_STAGE_F4_ACCEPTANCE_mutative_still_fail_closed_without_approval():
    backend = _Backend()
    gw = ae.ActiveExploitationGateway(_roe(), transport=backend.transport, oracle_fetcher=lambda: {"data": []},
                                      approval_broker=ApprovalBroker(), success_oracle=SuccessOracle())
    plan = build_campaign_plan(_MPOINT, _FAMILY, {"max_payloads": 2, "max_requests": 50}, mutative=True)
    run = gw.run_fuzzing_campaign("o", _TARGET, plan)  # no approval token
    assert run["outcome"] == "BLOCKED_NO_APPROVAL" and backend.calls == []
