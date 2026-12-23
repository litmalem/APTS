"""WS-BAC-LANE — server-side SSRF-tier auto-trigger (panel-independent).

Counterpart of the READ / WRITE / CSRF auto-triggers: maybe_server_auto_ssrf picks the pack from
the recognised lab preset (+ the OOB callback channel: Docker vs native) and the identity
deterministically, then fires request_ssrf (ONE L3 card + awaiting worker) WITHOUT the page open.
Ordering READ -> WRITE -> CSRF -> SSRF. Fail-closed glue: a human must still approve each card,
the WRITE tier must be ARMED. Collaborators are injected — no worker ever touches a target.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import l3_approval_contract as lac
from pentest_subsystem.bac_lane_repository import BacLaneRepository, bac_lane_sidecar_path_for

STAGE_7_BAC_SSRF_AUTO_ACCEPTANCE = "apts-stage7-bac-ssrf-auto-acceptance-v1"

OID = "paorch-" + "e" * 48
ORIGIN = "http://127.0.0.1:3000"
DOCKER_PACK = "juice-profile-image-url-docker"


class _Repo:
    def __init__(self, path):
        self.sqlite_path = str(path)


class _Service:
    def __init__(self, path, orchestrations=()):
        self.repository = _Repo(path)
        self._orch = list(orchestrations)

    def list_agentic_orchestrations(self, orchestration_status=None, limit=100):
        return list(self._orch)


def _svc(tmp_path, **kw):
    return _Service(tmp_path / "pentest_subsystem.db", **kw)


def _repo(tmp_path):
    return BacLaneRepository(bac_lane_sidecar_path_for(str(tmp_path / "pentest_subsystem.db")))


def _idents():
    return [{"identity_id": "ident-admin", "label": "admin", "role_rank": 3, "target_origin": ORIGIN,
             "state": "APPROVED"},
            {"identity_id": "ident-u1", "label": "user1", "role_rank": 1, "target_origin": ORIGIN,
             "state": "APPROVED"}]


@pytest.fixture(autouse=True)
def _clear():
    bl._INFLIGHT.clear()
    yield
    bl._INFLIGHT.clear()


def _patch(monkeypatch, *, idents=None, ssrf_pending=(), csrf_pending=(), out=None):
    calls = []
    monkeypatch.setattr(bl, "_resolve_campaign_target",
                        lambda s, o, f: {"target_type": "URL", "target_value": ORIGIN})
    monkeypatch.setattr(bl, "_authenticated_identities",
                        lambda db, origin, *a, **k: list(_idents() if idents is None else idents))
    monkeypatch.setattr(bl, "_pending_ssrf_cards", lambda db, oid: list(ssrf_pending))
    monkeypatch.setattr(bl, "_pending_csrf_cards", lambda db, oid: list(csrf_pending))

    class _IdSvc:
        def reconcile_pending(self, *, l3_repo):
            return []
    monkeypatch.setattr(bl, "_identity_service", lambda db: _IdSvc())

    def _fake_request(service, oid, **kw):
        calls.append(dict(kw, oid=oid))
        return dict(out or {"bac_lane": "AWAITING_L3_SSRF", "approval_id": f"l3appr-{len(calls)}",
                            "pack_id": kw["pack_id"], "target_origin": ORIGIN})
    monkeypatch.setattr(bl, "request_ssrf", _fake_request)
    return calls


def _csrf_done(tmp_path):
    """Mark the Juice CSRF auto pack as launched (CSRF tier already had its turn)."""
    _repo(tmp_path).mark_autocsrf_trigger(orchestration_id=OID, pack_id="juice-profile-username",
                                          mission_id=None, target_origin=ORIGIN,
                                          outcome="AWAITING_L3_CSRF", source="t")


def _run(svc, preset="juice", armed=True, mode="docker", **kw):
    return bl.maybe_server_auto_ssrf(svc, OID, source="t", preset_getter=lambda s, o: preset,
                                     mode_getter=lambda origin: (mode, "test"),
                                     armed_check=lambda db, o, origin: armed, **kw)


def test_auto_ssrf_fires_docker_pack_after_csrf(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    _csrf_done(tmp_path)
    out = _run(_svc(tmp_path))
    assert out["bac_lane"] == "AWAITING_L3_SSRF" and out["pack_id"] == DOCKER_PACK
    assert out["callback_mode"] == "docker"
    assert calls[0]["identity_id"] == "ident-u1" and calls[0]["auto_source"] == "t"
    assert _repo(tmp_path).autossrf_launched_packs(OID) == {DOCKER_PACK}


def test_auto_ssrf_native_channel_picks_native_pack(tmp_path, monkeypatch):
    _patch(monkeypatch)
    _csrf_done(tmp_path)
    assert _run(_svc(tmp_path), mode="native")["pack_id"] == "juice-profile-image-url"


def test_auto_ssrf_one_shot(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    _csrf_done(tmp_path)
    svc = _svc(tmp_path)
    assert _run(svc)["bac_lane"] == "AWAITING_L3_SSRF"
    assert _run(svc)["bac_lane"] == "ALL_PACKS_DONE"
    assert len(calls) == 1


def test_auto_ssrf_waits_for_csrf_turn(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    svc = _svc(tmp_path)
    out = _run(svc)                         # CSRF Juice pack not launched yet
    assert out["bac_lane"] == "CSRF_FIRST" and calls == []
    assert _repo(tmp_path).autossrf_launched_packs(OID) == set()
    _csrf_done(tmp_path)
    assert _run(svc)["bac_lane"] == "AWAITING_L3_SSRF"


def test_auto_ssrf_waits_while_csrf_card_pending(tmp_path, monkeypatch):
    calls = _patch(monkeypatch, csrf_pending=[{"approval_id": "x"}])
    _csrf_done(tmp_path)
    assert _run(_svc(tmp_path))["bac_lane"] == "CSRF_PENDING" and calls == []


def test_auto_ssrf_proceeds_when_csrf_sequence_stopped_by_human(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    _repo(tmp_path).mark_autocsrf_trigger(orchestration_id=OID, pack_id=bl.AUTOCSRF_STOP_ROW,
                                          mission_id=None, target_origin="",
                                          outcome="AUTO_STOPPED:DENIED", source="t")
    assert _run(_svc(tmp_path))["bac_lane"] == "AWAITING_L3_SSRF" and len(calls) == 1


@pytest.mark.parametrize("key", [OID, "csrf:" + OID])
def test_auto_ssrf_defers_while_other_tier_in_flight(tmp_path, monkeypatch, key):
    calls = _patch(monkeypatch)
    _csrf_done(tmp_path)
    bl._INFLIGHT.add(key)
    assert _run(_svc(tmp_path))["bac_lane"] == "IN_FLIGHT_OTHER_TIER" and calls == []


def test_auto_ssrf_not_armed_needs_identity_and_dedupe(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    _csrf_done(tmp_path)
    svc = _svc(tmp_path)
    assert _run(svc, armed=False)["bac_lane"] == "WRITE_NOT_ARMED" and calls == []
    assert _repo(tmp_path).autossrf_launched_packs(OID) == set()
    calls2 = _patch(monkeypatch, idents=[])
    assert _run(svc)["bac_lane"] == "NEEDS_IDENTITY" and calls2 == []
    calls3 = _patch(monkeypatch, ssrf_pending=[{"approval_id": "p"}])
    assert _run(svc)["bac_lane"] == "ALREADY_PENDING" and calls3 == []


def test_auto_ssrf_unknown_target_no_pack(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    assert _run(_svc(tmp_path), preset="dvwa")["bac_lane"] == "NO_PACK"   # no DVWA SSRF pack
    assert _run(_svc(tmp_path), preset=None)["bac_lane"] == "NO_PACK"
    assert calls == []


def test_auto_ssrf_stop_row_after_declined_card(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    _csrf_done(tmp_path)
    svc = _svc(tmp_path)
    bl._chain_after_auto_ssrf(svc, OID, {"bac_lane": "SSRF_COMPLETED", "l3_state": lac.S_DENIED})
    assert _run(svc)["bac_lane"] == "AUTO_STOPPED" and calls == []
    assert bl.ssrf_auto_status(svc, OID)["stopped"]["outcome"].startswith("AUTO_STOPPED")


def test_csrf_completion_chains_ssrf(tmp_path, monkeypatch):
    _patch(monkeypatch)
    seen = []
    monkeypatch.setattr(bl, "maybe_server_auto_csrf", lambda s, o, **k: {"bac_lane": "ALL_PACKS_DONE"})
    monkeypatch.setattr(bl, "maybe_server_auto_ssrf", lambda s, o, **k: seen.append(k.get("source")))
    bl._chain_after_auto_csrf(_svc(tmp_path), OID,
                              {"bac_lane": "CSRF_COMPLETED", "l3_state": lac.S_APPROVED})
    assert seen == [bl.SRC_CSRF_COMPLETE]


def test_ssrf_cards_do_not_block_write_dedupe(tmp_path, monkeypatch):
    class _B:
        def pending(self, orchestration_id=None):
            return [{"action_class": bl.ACTION_CLASS_STATE_MUTATION, "primitive_id": "ssrf-probe:x"},
                    {"action_class": bl.ACTION_CLASS_STATE_MUTATION, "primitive_id": "csrf-probe:y"}]
    monkeypatch.setattr(bl, "PersistentApprovalBroker", lambda repo: _B())
    assert bl._pending_write_cards(str(tmp_path / "m.db"), OID) == []


def test_sweep_fires_ssrf_for_active_orchestrations(tmp_path, monkeypatch):
    _patch(monkeypatch)
    _csrf_done(tmp_path)
    svc = _svc(tmp_path, orchestrations=[{"orchestration_id": OID}])
    monkeypatch.setattr(BacLaneRepository, "latest", lambda self, oid: {"status": "x"})
    monkeypatch.setattr(bl, "maybe_server_auto_ssrf",
                        lambda s, o, **k: {"bac_lane": "AWAITING_L3_SSRF"})
    out = bl.sweep_bac_ssrf_tier(svc)
    assert out["swept"] == 1 and out["launched"] == 1


def test_callback_mode_env_override(monkeypatch):
    monkeypatch.setenv("APTS_SSRF_CALLBACK", "native")
    assert bl._ssrf_callback_mode("http://127.0.0.1:3000") == ("native", "env:APTS_SSRF_CALLBACK")


def test_auto_ssrf_skips_pack_already_run_manually(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    _csrf_done(tmp_path)
    monkeypatch.setattr(bl, "ssrf_runs", lambda s, o, limit=20: [
        {"pack_id": DOCKER_PACK, "classification": "CONFIRMED_SSRF"}])
    assert _run(_svc(tmp_path))["bac_lane"] == "ALL_PACKS_DONE" and calls == []
    monkeypatch.setattr(bl, "ssrf_runs", lambda s, o, limit=20: [
        {"pack_id": DOCKER_PACK, "classification": "BLOCKED"}])   # BLOCKED run does not count
    assert _run(_svc(tmp_path))["bac_lane"] == "AWAITING_L3_SSRF"


# --------------------------------------------------------------------------- #
# Execution-time serialization (live finding 2026-12-23: 4 cards approved within ~4 s ran
# concurrently on the same account and contaminated each other's state observations).
# --------------------------------------------------------------------------- #
def _fake_gateway_factory(log, delay=0.25):
    import threading
    import time

    class _GW:
        def __init__(self, *a, **k):
            pass

        def _campaign(self, tier, oid, *a, **k):
            log.append(("enter", tier, oid, time.monotonic()))
            time.sleep(delay)
            log.append(("exit", tier, oid, time.monotonic()))
            return {"run_id": f"{tier}-{oid}", "classification": "CONFIRMED", "impact": None}

        def run_ssrf_campaign(self, oid, *a, **k):
            return self._campaign("ssrf", oid)

        def run_csrf_campaign(self, oid, *a, **k):
            return self._campaign("csrf", oid)
    return _GW


def _no_overlap(log):
    spans = {}
    for ev, tier, oid, t in log:
        spans.setdefault((tier, oid), {})[ev] = t
    iv = sorted((v["enter"], v["exit"]) for v in spans.values())
    return all(iv[i][1] <= iv[i + 1][0] for i in range(len(iv) - 1)), len(iv)


@pytest.mark.parametrize("tiers", [("ssrf", "ssrf"), ("ssrf", "csrf")])
def test_approved_probe_workers_on_same_origin_run_serially(tmp_path, monkeypatch, tiers):
    import threading
    log = []
    monkeypatch.setattr(bl, "ActiveExploitationGateway", _fake_gateway_factory(log))
    monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: {})
    svc = _svc(tmp_path)
    target = {"target_type": "URL", "target_value": ORIGIN}
    results = []

    def go(tier, oid):
        fn = bl.run_ssrf_worker if tier == "ssrf" else bl.run_csrf_worker
        results.append(fn(svc, oid, target, pack={"pack_id": "p"}, identity={}, approval_id="a",
                          provider=object(), vault=object(), transport=lambda d: {},
                          awaiter=lambda broker, aid: lac.S_APPROVED))
    ts = [threading.Thread(target=go, args=(t, f"o{i}")) for i, t in enumerate(tiers)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(10)
    ok, n = _no_overlap(log)
    assert n == 2 and ok, log
    assert all(r["bac_lane"].endswith("_COMPLETED") for r in results), results
    assert not bl._probe_exec_lock(ORIGIN).locked()


def test_unapproved_worker_does_not_take_the_origin_lock(tmp_path, monkeypatch):
    log = []
    monkeypatch.setattr(bl, "ActiveExploitationGateway", _fake_gateway_factory(log, delay=0))
    monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: {})
    lock = bl._probe_exec_lock(ORIGIN)
    assert lock.acquire(timeout=1)
    try:  # origin busy, but a DENIED card must not wait: gateway BLOCKs it with zero I/O anyway
        out = bl.run_ssrf_worker(_svc(tmp_path), "o9", {"target_type": "URL", "target_value": ORIGIN},
                                 pack={"pack_id": "p"}, identity={}, approval_id="a",
                                 provider=object(), vault=object(), transport=lambda d: {},
                                 awaiter=lambda broker, aid: lac.S_DENIED)
        assert out["bac_lane"] == "SSRF_COMPLETED" and len(log) == 2
    finally:
        lock.release()


def test_busy_origin_times_out_without_running(tmp_path, monkeypatch):
    log = []
    monkeypatch.setattr(bl, "ActiveExploitationGateway", _fake_gateway_factory(log, delay=0))
    monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: {})
    monkeypatch.setattr(bl, "PROBE_EXEC_WAIT_S", 0.2)
    lock = bl._probe_exec_lock(ORIGIN)
    assert lock.acquire(timeout=1)
    try:
        out = bl.run_ssrf_worker(_svc(tmp_path), "o8", {"target_type": "URL", "target_value": ORIGIN},
                                 pack={"pack_id": "p"}, identity={}, approval_id="a",
                                 provider=object(), vault=object(), transport=lambda d: {},
                                 awaiter=lambda broker, aid: lac.S_APPROVED)
        assert out["bac_lane"] == "SSRF_ORIGIN_BUSY" and log == []
    finally:
        lock.release()
