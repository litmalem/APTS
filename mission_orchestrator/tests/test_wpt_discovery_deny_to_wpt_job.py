"""STAGE_6_WPT_DISCOVERY_DENY_VISIBILITY_ACCEPTANCE.

Live 2026-12-30 (mission-gmo-a8aaa444): GSS DENIED the round-1 discovery
execution (TECHNIQUE, binding lacked ``web_surface_discovery``) yet the WPT job
stayed at AWAITING_STAGE6 forever because the discovery outbox never mirrored
the runtime outcome. Asserts:
  * a runtime BLOCKED/DENIED outcome is published to the WPT job as BLOCKED with
    its reason code (status only, no target I/O, no authorization minted);
  * authorized lifecycle states are never published without authorization_id;
  * chaining mints no new discovery intake when the binding lacks the
    capability, but still drives an already-recorded intake to its outcome.
Governance is not loosened: the DENY itself is unchanged.
"""
from __future__ import annotations

import pytest

import mission_orchestrator.mission_surface_discovery_wpt_delivery as disc

REQ = {"intake_id": "wptreq-disc1-abc12345", "profile": "discovery", "discovery_round": 1,
       "mission_id": "mission-gmo-x", "task_id": "ptask-x",
       "target": {"target_type": "URL", "target_value": "http://127.0.0.1:3000"}}


@pytest.fixture
def published(monkeypatch):
    calls = []
    import execution_subsystem.wpt_job_callback as cb
    monkeypatch.setattr(cb, "publish_job_status",
                        lambda intake, admission, status: calls.append((intake["intake_id"], status,
                            admission.get("reason_code"))) or {"status": "DELIVERED"})
    return calls


@pytest.mark.parametrize("runtime_status", ["BLOCKED", "DENIED"])
def test_runtime_deny_is_published_as_blocked(published, runtime_status):
    out = disc._publish_runtime_job_status(REQ, {"status": runtime_status, "execution_id": "exec-1",
                                                 "reason_code": "AUTHORITATIVE_DENY"})
    assert out["status"] == "DELIVERED"
    assert published == [(REQ["intake_id"], "BLOCKED", "AUTHORITATIVE_DENY")]


def test_authorized_states_require_authorization_provenance(published):
    out = disc._publish_runtime_job_status(REQ, {"status": "RUNNING", "execution_id": "exec-1"})
    assert out["status"] == "NOT_APPLICABLE" and published == []
    disc._publish_runtime_job_status(REQ, {"status": "RUNNING", "execution_id": "exec-1",
                                           "authorization_id": "eauth-1"})
    assert published == [(REQ["intake_id"], "RUNNING", None)]


def test_pending_or_unbound_runtime_is_not_published(published):
    assert disc._publish_runtime_job_status(REQ, {"status": "PENDING", "execution_id": "exec-1"})["status"] == "NOT_APPLICABLE"
    assert disc._publish_runtime_job_status(REQ, {"status": "BLOCKED"})["status"] == "NOT_APPLICABLE"
    assert published == []


def test_callback_failure_is_deferred_not_raised(monkeypatch):
    import execution_subsystem.wpt_job_callback as cb
    def boom(*_a):
        raise RuntimeError("WPT callback failed")
    monkeypatch.setattr(cb, "publish_job_status", boom)
    assert disc._publish_runtime_job_status(REQ, {"status": "BLOCKED", "execution_id": "e"})["status"] == "PENDING"


class _Binding:
    def __init__(self, caps):
        self.caps = caps

    def get_current_governance_binding(self, mission_id):
        return None if self.caps is None else {"binding": {"capabilities": [{"capability_id": c} for c in self.caps]}}


class _Svc:
    def __init__(self, caps):
        self.repository = _Binding(caps)


def test_binding_capability_detection():
    assert disc._binding_has_discovery(_Svc(["web_surface_discovery"]), "m") is True
    assert disc._binding_has_discovery(_Svc(["web_surface_enumeration"]), "m") is False
    assert disc._binding_has_discovery(_Svc(None), "m") is None
    assert disc._binding_has_discovery(object(), "m") is None


class _WptRepo:
    def __init__(self, existing):
        self.existing = existing

    def get(self, intake_id):
        return {"record": {}} if self.existing else None

    def get_result(self, intake_id):
        return None


class _Wpt:
    def __init__(self, existing):
        self.repository = _WptRepo(existing)


@pytest.fixture
def chain(monkeypatch):
    driven = []
    monkeypatch.setattr(disc, "build_discovery_round1_intake", lambda e, r: dict(REQ))
    monkeypatch.setattr(disc, "_drive", lambda wpt, req: driven.append(req["intake_id"]) or {"intake_id": req["intake_id"]})
    return driven


def test_unbound_binding_mints_no_new_discovery_intake(chain):
    out = disc._chain_from_enumeration(_Wpt(existing=False), {}, {}, capability_bound=False)
    assert chain == []
    assert out[0]["reason_code"] == "WPT_DISCOVERY_CAPABILITY_NOT_BOUND"
    assert out[0]["target_io_performed"] is False and out[0]["execution_authorized"] is False


def test_unbound_binding_still_drives_recorded_intake_to_outcome(chain):
    disc._chain_from_enumeration(_Wpt(existing=True), {}, {}, capability_bound=False)
    assert chain == [REQ["intake_id"]]


def test_bound_binding_chains_as_before(chain):
    disc._chain_from_enumeration(_Wpt(existing=False), {}, {}, capability_bound=True)
    assert chain == [REQ["intake_id"]]


STAGE_6_WPT_DISCOVERY_DENY_VISIBILITY_ACCEPTANCE = True
