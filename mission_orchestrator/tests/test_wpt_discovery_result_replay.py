"""STAGE_6_WPT_DISCOVERY_RESULT_REPLAY_ACCEPTANCE.

Live 2026-12-31 (mission-gmo-0d61cc40): the round-1/2 discovery results were
sealed, but the single WPT result callback was rejected, and every later sweep
got admission RESULT_STORED and returned without retrying, so the WPT jobs
stayed RUNNING. Asserts:
  * a RESULT_STORED admission replays the stored result callback only (no new
    runtime start, no target I/O);
  * a rejected callback is retried after replaying authorization provenance;
  * an accepted replay is not re-posted on the next sweep;
  * a missing stored result stays pending.
"""
from __future__ import annotations

import pytest

import mission_orchestrator.mission_surface_discovery_wpt_delivery as disc
import mission_orchestrator.mission_wpt_preparation as prep

STAGE_6_WPT_DISCOVERY_RESULT_REPLAY_ACCEPTANCE = True

REQ = {"intake_id": "wptreq-disc1-replay01", "profile": "discovery", "discovery_round": 1,
       "mission_id": "mission-gmo-x", "task_id": "ptask-x",
       "target": {"target_type": "URL", "target_value": "http://127.0.0.1:3000"}}
STORED = {"stored_at": "t", "record": {"execution_id": "exec-1", "integrity": {"canonical_sha256": "d" * 64},
                                       "evidence": {"manifest_sha256": "e" * 64, "evidence_id": "xevidence-1"},
                                       "result": {"observation": {"schema_version": "web-surface-discovery-v1"}}}}


class _Repo:
    def __init__(self, stored):
        self.stored = stored

    def get_result(self, intake_id):
        return self.stored


class _WPT:
    def __init__(self, stored=STORED):
        self.repository = _Repo(stored)

    def submit(self, request):
        return {"created": False, "record": {"authority_snapshot": {"execution_status": "EXECUTABLE"}},
                "stage6_admission": {"status": "RESULT_STORED", "reason_code": "WPT_RESULT_ALREADY_STORED"}}

    def _publish_stage6_job(self, *a):  # must never be reached on replay
        raise AssertionError("job re-published on replay")


@pytest.fixture
def calls(monkeypatch):
    disc._RESULT_REPLAYED.clear()
    log = {"result": [], "job": [], "runtime": 0}
    import execution_subsystem.wpt_job_callback as cb
    import mission_orchestrator.mission_wpt_inbox_delivery as inbox
    monkeypatch.setattr(inbox, "deliver", lambda request: {"status": "DELIVERED"})
    monkeypatch.setattr(cb, "publish_job_status",
                        lambda intake, prov, status: log["job"].append(status) or {"status": "DELIVERED"})
    monkeypatch.setattr(prep, "_start_stage6_runtime",
                        lambda *a: log.__setitem__("runtime", log["runtime"] + 1) or {})
    monkeypatch.setattr(prep, "_runtime_authorization_provenance",
                        lambda execution_id: {"execution_id": execution_id, "authorization_id": "eauth-1"})
    log["cb"] = cb
    yield log
    disc._RESULT_REPLAYED.clear()


def _accept(log, monkeypatch, outcomes):
    def publish(intake, record):
        log["result"].append(intake["intake_id"])
        out = outcomes.pop(0) if outcomes else "ok"
        if out == "reject":
            raise RuntimeError("HTTP 400")
        return {"status": "DELIVERED", "job_id": "wpt-1"}
    monkeypatch.setattr(log["cb"], "publish_stage6_result", publish)


def test_result_stored_replays_callback_without_new_run(calls, monkeypatch):
    _accept(calls, monkeypatch, [])
    state = disc._drive(_WPT(), REQ)
    assert state["execution_status"] == "RESULT_RECEIVED"
    assert state["target_io_performed"] is False and state["execution_authorized"] is False
    assert calls["result"] == [REQ["intake_id"]] and calls["runtime"] == 0 and calls["job"] == []


def test_rejected_callback_retries_after_provenance_replay(calls, monkeypatch):
    _accept(calls, monkeypatch, ["reject", "ok"])
    state = disc._drive(_WPT(), REQ)
    assert state["execution_status"] == "RESULT_RECEIVED"
    assert calls["job"] == ["RUNNING"] and len(calls["result"]) == 2


def test_still_rejected_stays_awaiting_and_retries_next_sweep(calls, monkeypatch):
    _accept(calls, monkeypatch, ["reject", "reject", "ok"])
    first = disc._drive(_WPT(), REQ)
    assert first["execution_status"] == "AWAITING_RESULT"
    second = disc._drive(_WPT(), REQ)
    assert second["execution_status"] == "RESULT_RECEIVED"


def test_accepted_replay_is_not_reposted(calls, monkeypatch):
    _accept(calls, monkeypatch, [])
    disc._drive(_WPT(), REQ)
    disc._drive(_WPT(), REQ)
    assert calls["result"] == [REQ["intake_id"]]


def test_missing_stored_result_stays_pending(calls, monkeypatch):
    _accept(calls, monkeypatch, [])
    state = disc._drive(_WPT(stored=None), REQ)
    assert state["execution_status"] == "AWAITING_RESULT"
    assert state["reason_code"] == "WPT_RESULT_NOT_STORED" and calls["result"] == []
