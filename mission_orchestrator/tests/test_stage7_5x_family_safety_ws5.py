"""Stage 7.5x WS5 acceptance — per-weakness-family validation safety map (fail-closed).

Design: docs/RANCANGAN_VH_CTI_INDEPENDENT_GENERAL.md §3 WS5. The gateway classifies
each weakness family: read-only/differential/OOB/timing families may be validated
autonomously (subject to the existing RoE/eligibility guard), while command
execution and destructive/write families require a per-action human approval (L3)
or stay held. Destructive/command families are never auto-exploited; safe families
pass only when every fail-closed condition holds. Authorization stays with the
ApprovalBroker / aptsGS — this map only ever ADDS a necessary condition.
"""
from __future__ import annotations

from pentest_subsystem import active_exploitation_execution as ae
from pentest_subsystem import weakness_templates as wt
from pentest_subsystem import cae_success_oracle as so
from pentest_subsystem.approval_broker import ApprovalBroker

_TARGET = {"target_type": "URL", "target_value": "http://127.0.0.1:3000"}
_ROE = {
    "active_exploitation_allowed": True,
    "allowed_action_classes": [ae.ACTION_CLASS_ACTIVE_EXPLOITATION],
    "allowed_http_methods": ["GET", "POST"],
    "allowed_auth_modes": ["SELF_REGISTERED_LAB_ACCOUNT"],
    "credential_usage_allowed": True, "human_approval_required_for": [],
    "target_allowlist": ["127.0.0.1:3000"], "environment": "LAB",
    "blast_radius": {"max_mutations": 20, "max_requests": 200, "max_duration_s": 900},
}


def _cmd_primitive():
    # A command-injection primitive with no session precondition, to exercise the
    # L3 gate in isolation.
    return {
        "primitive_id": "gen-cmd-inj", "title": "cmd", "template": "cmd-injection",
        "family": "command_injection", "cwe": "CWE-78", "capec": "CAPEC-248", "attack": "T1059",
        "action_class": ae.ACTION_CLASS_ACTIVE_EXPLOITATION, "http_method": "POST",
        "endpoint_template": "/run", "non_destructive": False, "delivery": "HTTP",
        "requires": [], "challenge_key": None, "estimated_impact": "HIGH",
        "planning_model": {"preconditions": [], "effects": ["executed:os_command"], "cost": 2.5},
        "success_predicate": {"path": "response.body", "op": "contains", "value": "never-matches"},
    }


def _gateway(primitive, *, approval_broker=None):
    return ae.ActiveExploitationGateway(
        _ROE, transport=lambda d: {"status_code": 200, "body": ""},
        oracle_fetcher=lambda: {"data": []}, approval_broker=approval_broker,
        success_oracle=so.SuccessOracle(),
        primitive_registry={primitive["primitive_id"]: primitive})


# ----------------------------- classification ------------------------------
def test_family_safety_classification_matches_design():
    def cls_of(tid, **ov):
        p = wt.instantiate(tid, primitive_id="x", endpoint_template="/e")
        p.update(ov)
        return ae.weakness_family_safety_class(p)
    # Read-only / differential / timing families are safe.
    for tid in ("idor-read", "forced-browse", "missing-function-level-ac", "xss-reflected",
                "sqli-error", "sqli-blind", "security-misconfig", "info-exposure",
                "path-traversal", "auth-bypass"):
        assert ae.weakness_family_safety_class(
            wt.instantiate(tid, primitive_id="x", endpoint_template="/e")) == ae.SAFETY_SAFE_AUTONOMOUS, tid
    # Command execution, destructive, and state-mutating writes require L3.
    # WS5 v2 (tighten-only): SSRF needs L3 — the payload picks the next request's destination.
    for tid in ("cmd-injection", "ssrf-oob", "ssrf", "privileged-delete", "idor-write", "param-tamper",
                "session-fixation"):
        assert ae.weakness_family_safety_class(
            wt.instantiate(tid, primitive_id="x", endpoint_template="/e")) == ae.SAFETY_REQUIRES_L3, tid


def test_ssrf_family_needs_l3_even_if_declared_non_destructive_get():
    # A primitive cannot talk its way out of L3 by claiming read-only GET semantics.
    p = wt.instantiate("ssrf-oob", primitive_id="x", endpoint_template="/e")
    p.update({"http_method": "GET", "non_destructive": True})
    assert ae.weakness_family_safety_class(p) == ae.SAFETY_REQUIRES_L3
    assert ae.weakness_family_safety_class(dict(p, family=None, template=None, non_destructive=True)) \
        == ae.SAFETY_SAFE_AUTONOMOUS  # sanity: the hold comes from the family, not the flag


# ------------------------- command family needs L3 -------------------------
def test_command_family_is_held_without_l3_approval():
    gw = _gateway(_cmd_primitive())  # no approval broker
    run = gw.run_chain("orch", _TARGET, ["gen-cmd-inj"])
    step = run["steps"][0]
    assert step["outcome"] == "REVIEW_REQUIRED"
    assert step["safety_class"] == ae.SAFETY_REQUIRES_L3
    assert step["weakness_family"] == "command_injection"


def test_command_family_passes_l3_gate_with_valid_human_approval():
    broker = ApprovalBroker()
    card = broker.request_approval(action_class=ae.ACTION_CLASS_ACTIVE_EXPLOITATION,
                                   primitive_id="gen-cmd-inj", target=_TARGET,
                                   http_method="POST", orchestration_id="orch")
    token = broker.approve(card["approval_id"], approver="alice")
    gw = _gateway(_cmd_primitive(), approval_broker=broker)
    run = gw.run_chain("orch", _TARGET, ["gen-cmd-inj"],
                       approval_tokens={ae.ACTION_CLASS_ACTIVE_EXPLOITATION: token})
    step = run["steps"][0]
    # The L3 gate passed: the step is no longer the family hold (it actuated and
    # was judged by the oracle instead).
    assert step["outcome"] != "REVIEW_REQUIRED"
    assert step.get("safety_class") is None


def test_stale_or_absent_token_still_holds_command_family():
    broker = ApprovalBroker()
    gw = _gateway(_cmd_primitive(), approval_broker=broker)
    run = gw.run_chain("orch", _TARGET, ["gen-cmd-inj"],
                       approval_tokens={ae.ACTION_CLASS_ACTIVE_EXPLOITATION: "appr-not-a-real-token"})
    step = run["steps"][0]
    # An unvalidatable token does not satisfy L3; the step is BLOCKED, never exploited.
    assert step["outcome"] in ("BLOCKED", "REVIEW_REQUIRED")
    assert step["outcome"] != "EXPLOITED"


# --------------------- destructive never auto-exploits ---------------------
def test_destructive_family_is_deferred_not_exploited():
    p = wt.instantiate("privileged-delete", primitive_id="gen-del", endpoint_template="/admin/del/{id}")
    gw = _gateway(p)
    run = gw.run_chain("orch", _TARGET, ["gen-del"])
    step = run["steps"][0]
    assert step["outcome"] == "DEFERRED" and step["outcome"] != "EXPLOITED"


# ------------------------- safe family is not L3-gated ----------------------
def test_safe_family_is_not_forced_to_l3():
    p = wt.instantiate("forced-browse", primitive_id="gen-fb", endpoint_template="/admin")
    gw = _gateway(p)
    run = gw.run_chain("orch", _TARGET, ["gen-fb"])
    step = run["steps"][0]
    # A safe, read-only family is never held for family L3 approval.
    assert step.get("safety_class") is None
    assert step["outcome"] != "REVIEW_REQUIRED"
