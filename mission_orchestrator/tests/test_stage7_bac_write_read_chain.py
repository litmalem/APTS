"""WS-BAC-LANE acceptance W4-CHAIN — the WRITE tier auto-runs when the READ tier finishes.

Structural fix for the "READ-before-WRITE" seam gap: at exploitation-finalize the server-side
WRITE auto-trigger almost always bails and records nothing — either too few APPROVED identities
yet (NEEDS_IDENTITIES) or IN_FLIGHT behind the READ worker it just launched — and with the
autonomy ticker off nothing re-drives it, so an orchestration that is already in the Lane never
reaches RUNNING_WRITE_TIER on its own.

``run_lane_worker`` (the READ-tier worker) now chains ``maybe_server_auto_write`` for the SAME
orchestration once it finishes — at that point ``_INFLIGHT`` is free and the identities have just
authenticated live, so the WRITE auto-trigger gets a clean shot. This proves:

  * clean READ completion            -> WRITE chained once, with _INFLIGHT already released and
                                        source == SRC_READ_COMPLETE (the permanent auto-run);
  * HALTED READ run (kill-switch)    -> WRITE NOT chained (fail-closed);
  * READ worker exception            -> WRITE NOT chained (the READ error stands alone).

The chain loosens no gate: maybe_server_auto_write keeps every arming / identities / dedupe /
durable one-shot check and still mints the per-action L3 write card a human must APPROVE.

Run: python3 tests/test_stage7_bac_write_read_chain.py  (or via pytest)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import bac_lane_service as bl

STAGE_7_BAC_W4_CHAIN_ACCEPTANCE = "apts-stage7-bac-w4-read-to-write-chain-acceptance-v1"

OID = "paorch-" + "c" * 48
ORIGIN = "http://127.0.0.1:3000"


class _FakeGw:
    def __init__(self, halted):
        self._halted = halted


class _Service:
    class _R:
        def __init__(self, p):
            self.sqlite_path = str(p)

    def __init__(self, p):
        self.repository = self._R(p)


def _neuter_worker_deps(monkeypatch, *, halted):
    """Replace run_lane_worker's heavy collaborators so it reaches its completion path
    deterministically, without any gateway construction or network I/O."""
    monkeypatch.setattr(bl._roe, "resolve_exploitation_roe",
                        lambda *a, **k: {"allowed_action_classes": []})
    monkeypatch.setattr(bl, "default_vault", lambda: object())
    monkeypatch.setattr(bl, "RawLoopbackTransport", lambda *a, **k: object())
    monkeypatch.setattr(bl, "IdentityProvider", lambda *a, **k: object())
    monkeypatch.setattr(bl, "PersistentApprovalBroker", lambda *a, **k: object())
    monkeypatch.setattr(bl, "SuccessOracle", lambda *a, **k: object())
    monkeypatch.setattr(bl, "AuthzMatrixRepository", lambda *a, **k: object())
    monkeypatch.setattr(bl, "ActiveExploitationGateway", lambda *a, **k: _FakeGw(halted))


def _capture_auto_write(monkeypatch):
    """Capture maybe_server_auto_write; record whether _INFLIGHT was already free when called."""
    calls = []

    def _cap(service, oid, *, source="", launcher=None):
        with bl._INFLIGHT_LOCK:
            inflight = oid in bl._INFLIGHT
        calls.append({"oid": oid, "source": source, "inflight_at_call": inflight})
        return {"bac_lane": "RUNNING_WRITE_TIER", "candidates": 1, "cards": []}

    monkeypatch.setattr(bl, "maybe_server_auto_write", _cap)
    return calls


def _inputs():
    return {"target": {"target_type": "URL", "target_value": ORIGIN},
            "mission_id": "mission-x", "enum_output": {}}


def _run(tmp_path, monkeypatch, *, halted=False, boom=False):
    svc = _Service(tmp_path / "mission.db")
    bl._INFLIGHT.add(OID)  # the launch path holds the lock; the worker must release it
    if boom:
        run_campaign = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("worker boom"))
    else:
        run_campaign = lambda *a, **k: {"outcome": "COMPLETED", "run_id": "run-1"}
    return bl.run_lane_worker(svc, OID, _inputs(), [{"identity_id": "i1"}, {"identity_id": "i2"}],
                              run_campaign=run_campaign)


# ------------------------------- happy chain --------------------------------
def test_read_completion_chains_write_tier(tmp_path, monkeypatch):
    _neuter_worker_deps(monkeypatch, halted=False)
    calls = _capture_auto_write(monkeypatch)
    _run(tmp_path, monkeypatch)
    assert len(calls) == 1, "READ completion must chain the WRITE auto-trigger exactly once"
    assert calls[0]["oid"] == OID
    assert calls[0]["source"] == bl.SRC_READ_COMPLETE
    assert calls[0]["inflight_at_call"] is False, "WRITE must be chained AFTER _INFLIGHT is released"
    assert OID not in bl._INFLIGHT


# ------------------------------- fail-closed --------------------------------
def test_halted_read_does_not_chain_write(tmp_path, monkeypatch):
    _neuter_worker_deps(monkeypatch, halted=True)
    calls = _capture_auto_write(monkeypatch)
    _run(tmp_path, monkeypatch, halted=True)
    assert calls == [], "a HALTED (kill-switch) READ run must NOT chain the WRITE tier"
    assert OID not in bl._INFLIGHT


def test_read_worker_exception_does_not_chain_write(tmp_path, monkeypatch):
    _neuter_worker_deps(monkeypatch, halted=False)
    calls = _capture_auto_write(monkeypatch)
    res = _run(tmp_path, monkeypatch, boom=True)
    assert res.get("error"), "the worker exception must be recorded on the result"
    assert calls == [], "a worker exception must NOT chain the WRITE tier"
    assert OID not in bl._INFLIGHT


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
