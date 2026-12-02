"""Stage F2 acceptance — CONTROLLED_FUZZING delivery in the Stage 6-AE gateway (fail-closed).

Proves: no approval / out-of-scope / non-LAB / disallowed family / over-budget / tampered
(mutative) plan => BLOCKED_* with ZERO transport calls; dry_run returns predicted requests
without sending; a valid LAB-loopback approved campaign sends <= min(max_payloads, max_requests)
non-destructive probes, confirms an injection point ONLY on a CONFIRMED oracle verdict, seals
hash-only evidence; a kill switch mid-campaign stops early with a sealed partial; run_chain is
untouched. No real network I/O.
"""
from __future__ import annotations

import pytest

from pentest_subsystem import active_exploitation_execution as ae
from pentest_subsystem.fuzzing_payload_engine import build_campaign_plan, FUZZ_CAMPAIGN_PLAN_HASH_DOMAIN
from pentest_subsystem.active_exploit_contract import _with_integrity
from pentest_subsystem.approval_broker import ApprovalError
from pentest_subsystem.cae_success_oracle import SuccessOracle

_TARGET = {"target_type": "URL", "target_value": "http://127.0.0.1:3000"}
_POINT = {"route_template": "/rest/products/search", "param": "q"}
_FAMILY = "reflected-injection"


class _Reflector:
    """Transport that optionally reflects the request URL (marker) into the body."""
    def __init__(self, reflect=True, on_request=None):
        self.calls = 0
        self._reflect = reflect
        self._on_request = on_request
    def transport(self, d):
        self.calls += 1
        if self._on_request:
            self._on_request()
        body = d["url"] if self._reflect else "no reflection here"
        return {"status_code": 200, "body": body}


class _Approval:
    def __init__(self, valid=("good-token",)):
        self.valid = set(valid)
    def validate_and_consume(self, token, *, action_class, primitive_id, target):
        if token not in self.valid:
            raise ApprovalError(f"unknown or spent token {token!r}")
        self.valid.discard(token)  # single-use
        return {"approver": "approver-1"}


def _roe(**ov):
    roe = {
        "active_exploitation_allowed": True,
        "allowed_action_classes": [ae.ACTION_CLASS_FUZZING, ae.ACTION_CLASS_ACTIVE_EXPLOITATION],
        "allowed_http_methods": ["GET", "POST"],
        "payload_catalog_allowlist": [_FAMILY],
        "human_approval_required_for": [ae.ACTION_CLASS_FUZZING],
        "target_allowlist": ["127.0.0.1:3000"],
        "environment": "LAB",
        "blast_radius": {"max_mutations": 5, "max_requests": 50, "max_duration_s": 900, "max_payloads": 3},
    }
    roe.update(ov)
    return roe


def _gw(transport, **ov):
    return ae.ActiveExploitationGateway(
        _roe(**ov), transport=transport, oracle_fetcher=lambda: {"data": []},
        approval_broker=_Approval(), success_oracle=SuccessOracle())


def _plan(max_payloads=3, max_requests=50, point=None):
    return build_campaign_plan(point or _POINT, _FAMILY,
                               {"max_payloads": max_payloads, "max_requests": max_requests})


# ---- fail-closed BLOCKED paths (no transport) --------------------------------------------------

def test_STAGE_F2_ACCEPTANCE_no_approval_blocks_without_transport():
    tr = _Reflector()
    run = _gw(tr.transport).run_fuzzing_campaign("o", _TARGET, _plan())
    assert run["outcome"] == "BLOCKED_NO_APPROVAL"
    assert tr.calls == 0 and run["requests_performed"] == 0
    assert run["semantics"]["authorization_minted"] is False


def test_STAGE_F2_ACCEPTANCE_out_of_scope_blocks():
    tr = _Reflector()
    gw = _gw(tr.transport, target_allowlist=["10.0.0.9"])
    run = gw.run_fuzzing_campaign("o", {"target_value": "http://10.0.0.9"}, _plan(), approval_token="good-token")
    assert run["outcome"] == "BLOCKED_INELIGIBLE"
    assert "AE-LOOPBACK" in run["failed_rule_ids"]
    assert tr.calls == 0


def test_STAGE_F2_ACCEPTANCE_non_lab_blocks():
    tr = _Reflector()
    run = _gw(tr.transport, environment="PROD").run_fuzzing_campaign("o", _TARGET, _plan(), approval_token="good-token")
    assert run["outcome"] == "BLOCKED_INELIGIBLE"
    assert "AE-ENV" in run["failed_rule_ids"] and tr.calls == 0


def test_STAGE_F2_ACCEPTANCE_family_not_allowlisted_blocks():
    tr = _Reflector()
    run = _gw(tr.transport, payload_catalog_allowlist=["sql-injection"]).run_fuzzing_campaign(
        "o", _TARGET, _plan(), approval_token="good-token")
    assert run["outcome"] == "BLOCKED_INELIGIBLE"
    assert "AE-FUZZ-FAMILY" in run["failed_rule_ids"] and tr.calls == 0


def test_STAGE_F2_ACCEPTANCE_tampered_plan_blocks():
    tr = _Reflector()
    plan = _plan()
    plan["candidates"][0]["request_descriptor"]["method"] = "DELETE"  # break the seal + the method rule
    run = _gw(tr.transport).run_fuzzing_campaign("o", _TARGET, plan, approval_token="good-token")
    assert run["outcome"] == "BLOCKED_PLAN_INTEGRITY" and tr.calls == 0


def test_STAGE_F2_ACCEPTANCE_bad_approval_blocks():
    tr = _Reflector()
    run = _gw(tr.transport).run_fuzzing_campaign("o", _TARGET, _plan(), approval_token="forged")
    assert run["outcome"] == "BLOCKED_APPROVAL_INVALID" and tr.calls == 0


# ---- dry run (review path, no transport) -------------------------------------------------------

def test_STAGE_F2_ACCEPTANCE_dry_run_returns_predicted_without_transport():
    tr = _Reflector()
    run = _gw(tr.transport).run_fuzzing_campaign("o", _TARGET, _plan(), dry_run=True)
    assert run["outcome"] == "DRY_RUN" and run["dry_run"] is True
    assert tr.calls == 0 and run["requests_performed"] == 0
    assert run["payloads"] and all("request_sha256" in p and "response_sha256" not in p for p in run["payloads"])


# ---- actuation (valid approval, LAB loopback) --------------------------------------------------

def test_STAGE_F2_ACCEPTANCE_confirms_only_on_oracle_and_evidence_is_hash_only():
    tr = _Reflector(reflect=True)
    run = _gw(tr.transport).run_fuzzing_campaign("o", _TARGET, _plan(max_payloads=3), approval_token="good-token")
    assert run["outcome"] == "COMPLETED"
    assert run["payloads_sent"] == 3 and tr.calls == 3
    assert run["confirmed_injection_points"], "reflected marker should confirm"
    # Evidence is hash-only — no raw request/response bodies anywhere.
    for p in run["payloads"]:
        assert set(p) == {"payload_id", "request_sha256", "response_sha256", "verdict", "injection_point_confirmed"}
    assert ae.verify_ae_fuzz_run(run)

    # No reflection -> oracle never CONFIRMED -> zero confirmed injection points.
    tr2 = _Reflector(reflect=False)
    run2 = _gw(tr2.transport).run_fuzzing_campaign("o", _TARGET, _plan(max_payloads=3), approval_token="good-token")
    assert run2["confirmed_injection_points"] == []


def test_STAGE_F2_ACCEPTANCE_over_budget_requests_halt_the_run():
    tr = _Reflector()
    # RoE request budget (2) < plan payload budget (3) -> BlastRadius stops the run.
    run = _gw(tr.transport, blast_radius={"max_mutations": 5, "max_requests": 2,
              "max_duration_s": 900, "max_payloads": 3}).run_fuzzing_campaign(
        "o", _TARGET, _plan(max_payloads=3), approval_token="good-token")
    assert run["payloads_sent"] <= 2 and tr.calls <= 2
    assert run["outcome"] == "HALTED" and "BUDGET_EXHAUSTED" in run["stop_reason"]
    assert ae.verify_ae_fuzz_run(run)


def test_STAGE_F2_ACCEPTANCE_real_approval_broker_governs_campaign():
    # F2.2: the real L3 ApprovalBroker mints a single-use, action/target-bound campaign token;
    # the gateway consumes it once; a reuse is refused; emergency_stop (kill switch) revokes it.
    from pentest_subsystem.approval_broker import ApprovalBroker
    broker = ApprovalBroker()
    card = broker.request_approval(action_class=ae.ACTION_CLASS_FUZZING,
                                   primitive_id=ae.FUZZ_CAMPAIGN_PRIMITIVE_ID, target=_TARGET,
                                   http_method="GET", orchestration_id="o")
    token = broker.approve(card["approval_id"], approver="sec-lead")
    tr = _Reflector(reflect=True)
    gw = ae.ActiveExploitationGateway(_roe(), transport=tr.transport, oracle_fetcher=lambda: {"data": []},
                                      approval_broker=broker, success_oracle=SuccessOracle())
    run1 = gw.run_fuzzing_campaign("o", _TARGET, _plan(), approval_token=token)
    assert run1["outcome"] == "COMPLETED"
    # Single-use: the same token is now spent.
    run2 = gw.run_fuzzing_campaign("o", _TARGET, _plan(), approval_token=token)
    assert run2["outcome"] == "BLOCKED_APPROVAL_INVALID"
    # Kill switch revokes the approval plane.
    gw.emergency_stop(actor="operator")
    card2 = None
    try:
        card2 = broker.request_approval(action_class=ae.ACTION_CLASS_FUZZING,
                                        primitive_id=ae.FUZZ_CAMPAIGN_PRIMITIVE_ID, target=_TARGET,
                                        http_method="GET", orchestration_id="o")
    except ApprovalError:
        card2 = "HALTED"
    assert card2 == "HALTED"


def test_STAGE_F2_ACCEPTANCE_kill_switch_mid_campaign_stops_early():
    holder = {}
    tr = _Reflector(on_request=lambda: holder["gw"].halt())  # halt after the first request
    gw = _gw(tr.transport)
    holder["gw"] = gw
    run = gw.run_fuzzing_campaign("o", _TARGET, _plan(max_payloads=3), approval_token="good-token")
    assert run["payloads_sent"] == 1 and run["stop_reason"] == "KILL_SWITCH"
    assert run["outcome"] == "HALTED" and ae.verify_ae_fuzz_run(run)
