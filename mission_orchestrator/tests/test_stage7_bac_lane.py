"""WS-BAC-LANE acceptance B6 — BAC Lane service, hook, status, origin lock.

Pure applicability (§7.1) + fail-closed status machine (§7.2) + the daemon-launch
gate (envelope / idempotent) + the per-origin WRITE lock (§7.4). The launcher is a
recorder so no worker ever touches a target: every no-launch status record MUST
carry target_io_performed=False, and a Lane error MUST NOT break the caller.

Run: python3 tests/test_stage7_bac_lane.py  (or via pytest)
"""
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import bac_lane_contract as blc
from pentest_subsystem.bac_lane_repository import BacLaneRepository, bac_lane_sidecar_path_for
from pentest_subsystem.orchestration.autonomy_envelope import build_autonomy_envelope

STAGE_7_BAC_B6_ACCEPTANCE = "apts-stage7-bac-b6-lane-acceptance-v1"

OID = "paorch-" + "b" * 48
NOW = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
ORIGIN = "http://127.0.0.1:3000"

_AC_VH = {"vulnerability_hypotheses": [{"hypothesis_id": "h1", "knowledge": {"cwe": "CWE-639"}}]}
_ENUM_OREF = {"object_reference_params": [{"name": "id", "principal_differential": True}]}


class _Repo:
    def __init__(self, path):
        self.sqlite_path = str(path)


class _Service:
    def __init__(self, path):
        self.repository = _Repo(path)


class _Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, fn, *args):
        self.calls.append((fn, args))      # record the launch; DO NOT run the worker


def _envelope(level=3):
    return build_autonomy_envelope(
        envelope_id="env-b6", mission_id="mission-b6", orchestration_id=OID,
        scope_contract_id="scope-1", authorized_level=level, approver="litmalem",
        authorization_reference="AL-025-ref", valid_from=NOW - timedelta(hours=1),
        valid_until=NOW + timedelta(hours=1))


def _inputs(enum=None):
    return {"mission_id": "mission-b6", "target": {"target_type": "URL", "target_value": ORIGIN},
            "enum_output": enum or {}, "orchestration_id": OID}


def _idents(n):
    return [{"identity_id": f"ident-{i}", "label": f"u{i}", "role_rank": i} for i in range(n)]


@pytest.fixture(autouse=True)
def _clear():
    for s in (bl._INFLIGHT, bl._ORIGIN_LOCKS):
        s.clear()
    bl._GATEWAYS.clear()
    yield
    for s in (bl._INFLIGHT, bl._ORIGIN_LOCKS):
        s.clear()
    bl._GATEWAYS.clear()


def _svc(tmp_path):
    return _Service(tmp_path / "pentest_subsystem.db")


def _latest(tmp_path):
    return BacLaneRepository(bac_lane_sidecar_path_for(str(tmp_path / "pentest_subsystem.db"))).latest(OID)


# --------------------------- applicability (pure) ---------------------------
def test_applicability_signals():
    assert bl.evaluate_applicability({}, {})["applicable"] is False
    out = bl.evaluate_applicability(_AC_VH, _ENUM_OREF)
    kinds = {s["kind"] for s in out["signals"]}
    assert out["applicable"] and {"ac_hypothesis", "object_reference_params",
                                  "principal_differential"} <= kinds


# --------------------------- status machine ---------------------------------
def _inputs_origin(origin, enum=None):
    return {"mission_id": "mission-b6", "target": {"target_type": "URL", "target_value": origin},
            "enum_output": enum or {}, "orchestration_id": OID}


def test_non_loopback_no_signal_not_applicable(tmp_path):
    # No §7.1 signal, no identities, and a NON-loopback target -> truly nothing to test.
    rec = _Recorder()
    out = bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=True, launcher=rec,
                                load_inputs=lambda s, o: _inputs_origin("http://example.test"),
                                vh_getter=lambda o: {"output": {}},
                                identities_getter=lambda origin: _idents(0), envelope=_envelope())
    assert out["bac_lane"] == "NOT_APPLICABLE"
    assert rec.calls == []
    assert _latest(tmp_path)["target_io_performed"] is False


def test_loopback_web_target_activates_needs_identities(tmp_path):
    # A loopback LAB web target is itself a DMI-AT candidate once the main exploit path has
    # run against it: the Lane activates and, with no identities yet, rests at NEEDS_IDENTITIES
    # (active, awaiting identities) — never NOT_APPLICABLE, and still zero target I/O.
    rec = _Recorder()
    out = bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=True, launcher=rec,
                                load_inputs=lambda s, o: _inputs(), vh_getter=lambda o: {"output": {}},
                                identities_getter=lambda origin: _idents(0), envelope=_envelope())
    assert out["bac_lane"] == "NEEDS_IDENTITIES"
    assert rec.calls == []
    rec_latest = _latest(tmp_path)
    assert rec_latest["target_io_performed"] is False
    assert any(s["kind"] == "loopback_web_target" for s in rec_latest["signals"])


def test_operator_identities_activate_without_surface_signal(tmp_path):
    # No recon/VH access-control signal, but the operator provisioned >=2 identities ->
    # the Lane activates (operator-intent) and (no envelope) rests at DRY_RUN_MATRIX.
    rec = _Recorder()
    out = bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=True, launcher=rec,
                                load_inputs=lambda s, o: _inputs(), vh_getter=lambda o: {"output": {}},
                                identities_getter=lambda origin: _idents(2), envelope=None, now=NOW)
    assert out["bac_lane"] == "DRY_RUN_MATRIX"
    rec_latest = _latest(tmp_path)
    assert {"kind": "operator_identities", "ref": "2"} in rec_latest["signals"]
    assert rec.calls == []


def test_signal_without_identities_needs_identities(tmp_path):
    rec = _Recorder()
    out = bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=True, launcher=rec,
                                load_inputs=lambda s, o: _inputs(_ENUM_OREF),
                                vh_getter=lambda o: {"output": _AC_VH},
                                identities_getter=lambda origin: _idents(1), envelope=_envelope())
    assert out["bac_lane"] == "NEEDS_IDENTITIES"
    assert rec.calls == []
    assert _latest(tmp_path)["target_io_performed"] is False


def test_identities_without_permission_dry_run_no_io(tmp_path):
    rec = _Recorder()
    out = bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=True, launcher=rec,
                                load_inputs=lambda s, o: _inputs(_ENUM_OREF),
                                vh_getter=lambda o: {"output": _AC_VH},
                                identities_getter=lambda origin: _idents(2),
                                envelope=None, now=NOW)       # no envelope -> no actuation
    assert out["bac_lane"] == "DRY_RUN_MATRIX"
    assert rec.calls == []                                    # launcher NOT called
    assert _latest(tmp_path)["target_io_performed"] is False


# --------------------------- launch + idempotency ---------------------------
def test_envelope_in_launches_once_then_idempotent(tmp_path):
    rec = _Recorder()
    kw = dict(enabled=True, launcher=rec, load_inputs=lambda s, o: _inputs(_ENUM_OREF),
              vh_getter=lambda o: {"output": _AC_VH}, identities_getter=lambda origin: _idents(2),
              envelope=_envelope(), now=NOW)
    out1 = bl.maybe_run_bac_lane(_svc(tmp_path), OID, **kw)
    assert out1["bac_lane"] == "LAUNCHED" and len(rec.calls) == 1
    out2 = bl.maybe_run_bac_lane(_svc(tmp_path), OID, **kw)
    assert out2["bac_lane"] == "IN_FLIGHT" and len(rec.calls) == 1   # not launched twice


def test_low_envelope_below_l3_dry_run(tmp_path):
    rec = _Recorder()
    out = bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=True, launcher=rec,
                                load_inputs=lambda s, o: _inputs(_ENUM_OREF),
                                vh_getter=lambda o: {"output": _AC_VH},
                                identities_getter=lambda origin: _idents(2),
                                envelope=_envelope(level=2), now=NOW)
    assert out["bac_lane"] == "DRY_RUN_MATRIX"
    assert rec.calls == []


# --------------------------- flag + robustness ------------------------------
def test_flag_off_is_noop(tmp_path):
    rec = _Recorder()
    out = bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=False, launcher=rec,
                                load_inputs=lambda s, o: _inputs(_ENUM_OREF),
                                vh_getter=lambda o: {"output": _AC_VH},
                                identities_getter=lambda origin: _idents(2), envelope=_envelope())
    assert out["bac_lane"] == "DISABLED_FLAG"
    assert rec.calls == []


def test_lane_exception_does_not_break_caller(tmp_path):
    # load_inputs raising must be swallowed into an INPUTS_UNAVAILABLE status, never propagate.
    out = bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=True, launcher=_Recorder(),
                                load_inputs=lambda s, o: (_ for _ in ()).throw(RuntimeError("boom")))
    assert out["bac_lane"] == "INPUTS_UNAVAILABLE"


# --------------------------- origin lock (§7.4) -----------------------------
def test_write_tier_blocked_when_online_loop_active(tmp_path):
    svc = _svc(tmp_path)
    target = {"target_type": "URL", "target_value": ORIGIN}
    out = bl.request_write(svc, OID, target, ["cand-xyz"], online_active=lambda: True)
    assert out["bac_lane"] == "BLOCKED" and out["reason"] == "ONLINE_LOOP_ACTIVE"
    assert out["cards"] == []
    assert _latest(tmp_path)["failed_rule_ids"] == ["ONLINE_LOOP_ACTIVE"]


def test_write_tier_allowed_when_origin_free(tmp_path):
    svc = _svc(tmp_path)
    target = {"target_type": "URL", "target_value": ORIGIN}
    out = bl.request_write(svc, OID, target, ["cand-xyz", "cand-abc"], online_active=lambda: False)
    assert out["bac_lane"] == "AWAITING_L3_WRITE"
    assert [c["candidate_id"] for c in out["cards"]] == ["cand-xyz", "cand-abc"]


# --------------------------- UI request-run wiring --------------------------
def test_request_run_creates_card_and_launches_worker(tmp_path):
    rec = _Recorder()
    target = {"target_type": "URL", "target_value": ORIGIN}
    out = bl.request_run(_svc(tmp_path), OID, target, launcher=rec)
    assert out["bac_lane"] == "AWAITING_L3" and out["worker"] == "AWAITING"
    assert out["approval_id"]
    assert len(rec.calls) == 1
    fn, args = rec.calls[0]
    assert fn is bl._run_campaign_after_approval and out["approval_id"] in args


def test_after_approval_worker_denied_does_not_run(tmp_path):
    target = {"target_type": "URL", "target_value": ORIGIN}
    res = bl._run_campaign_after_approval(_svc(tmp_path), OID, target, "appr-x",
                                          lambda broker, aid: "DENIED")
    assert res["status"] == "NOT_APPROVED:DENIED"
    assert _latest(tmp_path)["status"] == "DRY_RUN_MATRIX"
    assert _latest(tmp_path)["target_io_performed"] is False


# --------------------------- recent() (panel auto-bind) ---------------------
def test_recent_returns_latest_per_orchestration_newest_first(tmp_path):
    # Two orchestrations each written twice; recent() returns one row each, the LAST status,
    # most-recently-written first (so the panel binds to the mission whose Lane just fired).
    svc = _svc(tmp_path)
    db = svc.repository.sqlite_path
    bl._save_status(db, "orch-A", "m", ORIGIN, blc.STATUS_NEEDS_IDENTITIES,
                    {"applicable": True, "signals": []}, approved_count=0, envelope_in=False, target_io=False)
    bl._save_status(db, "orch-A", "m", ORIGIN, blc.STATUS_DRY_RUN_MATRIX,
                    {"applicable": True, "signals": []}, approved_count=2, envelope_in=False, target_io=False)
    bl._save_status(db, "orch-B", "m", ORIGIN, blc.STATUS_NEEDS_IDENTITIES,
                    {"applicable": True, "signals": []}, approved_count=0, envelope_in=False, target_io=False)
    repo = BacLaneRepository(bac_lane_sidecar_path_for(db))
    rows = repo.recent(limit=10)
    assert [r["orchestration_id"] for r in rows] == ["orch-B", "orch-A"]
    by_oid = {r["orchestration_id"]: r for r in rows}
    assert by_oid["orch-A"]["status"] == blc.STATUS_DRY_RUN_MATRIX   # latest, not the first
    assert by_oid["orch-A"]["identities_approved"] == 2


# --------------------------- contract integrity -----------------------------
def test_lane_status_record_seals_and_verifies(tmp_path):
    bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=True, launcher=_Recorder(),
                          load_inputs=lambda s, o: _inputs(_ENUM_OREF),
                          vh_getter=lambda o: {"output": _AC_VH},
                          identities_getter=lambda origin: _idents(2), envelope=None, now=NOW)
    rec = _latest(tmp_path)
    assert blc.verify_lane_status(rec)
    tampered = dict(rec)
    tampered["target_io_performed"] = True
    assert not blc.verify_lane_status(tampered)


# --------------------------- B5: operator LAB seed endpoints ----------------
def test_clean_seed_path_sanitizes():
    assert bl._clean_seed_path("/rest/user/1", ORIGIN) == "/rest/user/1"
    assert bl._clean_seed_path("rest/user/1", ORIGIN) == "/rest/user/1"          # leading slash added
    assert bl._clean_seed_path(ORIGIN + "/api/Feedbacks/1", ORIGIN) == "/api/Feedbacks/1"
    assert bl._clean_seed_path("http://evil.example/x", ORIGIN) is None          # cross-origin
    assert bl._clean_seed_path("  ", ORIGIN) is None
    assert bl._clean_seed_path("# a comment", ORIGIN) is None
    assert bl._clean_seed_path("/has space", ORIGIN) is None


def test_merge_seed_endpoints_unions_additively():
    enum = {"object_reference_params": [{"name": "id"}],
            "endpoint_discoveries": [{"path": "/rest/products", "method": "GET"}]}
    merged = bl._merge_seed_endpoints(enum, ["/rest/user/1", "/rest/products", "http://evil/x"], ORIGIN)
    paths = [d["path"] for d in merged["endpoint_discoveries"]]
    assert paths == ["/rest/products", "/rest/user/1"]          # existing kept, new added, dup/cross-origin dropped
    assert merged["object_reference_params"] == [{"name": "id"}]  # other surface fields preserved


def test_request_run_forwards_seed_endpoints_to_worker(tmp_path):
    rec = _Recorder()
    target = {"target_type": "URL", "target_value": ORIGIN}
    out = bl.request_run(_svc(tmp_path), OID, target, launcher=rec,
                         seed_endpoints=["/rest/user/1", "/api/Feedbacks/1"])
    assert out["bac_lane"] == "AWAITING_L3"
    fn, args = rec.calls[0]
    assert fn is bl._run_campaign_after_approval
    assert ["/rest/user/1", "/api/Feedbacks/1"] in args          # threaded to the after-approval worker


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
