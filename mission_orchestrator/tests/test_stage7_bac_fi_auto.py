"""WS-BAC-LANE — server-side File Inclusion-tier auto-trigger (panel-independent).

The LAST tier in the READ -> WRITE -> CSRF -> SSRF -> FI auto chain. Unlike the other tiers the FI
button mints ONE L3 card PER LEVEL and a single worker sweeps the axis, so this auto-trigger is a
ONE-SHOT per orchestration: it fires request_fi(sweep=True) once, when the target is a recognised
FI-bearing app (DVWA) and no FI run / pending FI card exists. Fail-closed glue: a human must still
approve each level's card and the WRITE tier must be ARMED. Collaborators are injected — no worker
ever touches a target. Ordering/arming gates (_csrf_tier_settled/_ssrf_tier_settled) are tested in
their own suites; here they are stubbed so these tests pin the FI tier's own contract.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import l3_approval_contract as lac

STAGE_7_BAC_FI_AUTO_ACCEPTANCE = "apts-stage7-bac-fi-auto-acceptance-v1"

OID = "paorch-" + "f" * 48
ORIGIN = "http://127.0.0.1:80"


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


def _idents():
    return [{"identity_id": "ident-admin", "label": "admin", "role_rank": 3,
             "target_origin": ORIGIN, "state": "APPROVED"},
            {"identity_id": "ident-u1", "label": "user1", "role_rank": 1,
             "target_origin": ORIGIN, "state": "APPROVED"}]


@pytest.fixture(autouse=True)
def _clear():
    bl._INFLIGHT.clear()
    bl._SERVER_AUTO_FI_FIRED.discard(OID)
    yield
    bl._INFLIGHT.clear()
    bl._SERVER_AUTO_FI_FIRED.discard(OID)


def _patch(monkeypatch, *, idents=None, fi_pending=(), runs=(),
           csrf_wait=None, ssrf_wait=None, out=None):
    calls = []
    monkeypatch.setattr(bl, "_resolve_campaign_target",
                        lambda s, o, f: {"target_type": "URL", "target_value": ORIGIN})
    monkeypatch.setattr(bl, "_authenticated_identities",
                        lambda db, origin, *a, **k: list(_idents() if idents is None else idents))
    monkeypatch.setattr(bl, "_pending_fi_cards", lambda db, oid: list(fi_pending))
    monkeypatch.setattr(bl, "fi_runs", lambda s, o, limit=20: list(runs))
    monkeypatch.setattr(bl, "_csrf_tier_settled", lambda *a, **k: csrf_wait)
    monkeypatch.setattr(bl, "_ssrf_tier_settled", lambda *a, **k: ssrf_wait)

    class _IdSvc:
        def reconcile_pending(self, *, l3_repo):
            return []
    monkeypatch.setattr(bl, "_identity_service", lambda db: _IdSvc())

    from pentest_subsystem import fi_target_packs as _ftp
    pack_ids = [p["pack_id"] for p in _ftp.packs()]

    def _fake_request(service, oid, **kw):
        calls.append(dict(kw, oid=oid))
        return dict(out or {"bac_lane": "AWAITING_L3_FI",
                            "approval_ids": [f"l3appr-{i}" for i in range(len(pack_ids))],
                            "pack_ids": pack_ids, "target_origin": ORIGIN})
    monkeypatch.setattr(bl, "request_fi", _fake_request)
    return calls


def _run(svc, preset="dvwa", armed=True, **kw):
    return bl.maybe_server_auto_fi(svc, OID, source="t", preset_getter=lambda s, o: preset,
                                   mode_getter=lambda origin: ("native", "test"),
                                   armed_check=lambda db, o, origin: armed, **kw)


# --- applicability (DVWA-only, pure) ---------------------------------------- #
def test_fi_auto_plan_dvwa_applicable_juice_not(tmp_path):
    svc = _svc(tmp_path)
    dvwa = bl.fi_auto_plan(svc, OID, preset_getter=lambda s, o: "dvwa")
    assert dvwa["applicable"] and len(dvwa["packs"]) == 4
    assert bl.fi_auto_plan(svc, OID, preset_getter=lambda s, o: "juice")["applicable"] is False
    assert bl.fi_auto_plan(svc, OID, preset_getter=lambda s, o: None)["packs"] == []


# --- happy path: sweep fired once ------------------------------------------- #
def test_auto_fi_fires_sweep_after_csrf_ssrf_settled(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    out = _run(_svc(tmp_path))
    assert out["bac_lane"] == "AWAITING_L3_FI" and len(out["pack_ids"]) == 4
    assert len(calls) == 1
    assert calls[0]["sweep"] is True
    assert calls[0]["identity_id"] == "ident-u1"  # lowest role_rank, deterministic


def test_auto_fi_one_shot_in_proc_and_durable(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    svc = _svc(tmp_path)
    assert _run(svc)["bac_lane"] == "AWAITING_L3_FI"
    assert _run(svc)["bac_lane"] == "ALREADY_FIRED"       # in-proc fast-path
    assert len(calls) == 1
    # restart-safe durable guard: in-proc flag gone, but an existing FI run blocks a re-fire.
    bl._SERVER_AUTO_FI_FIRED.discard(OID)
    calls2 = _patch(monkeypatch, runs=[{"pack_id": "dvwa-fi-page-low", "classification": "BLOCKED"}])
    assert _run(svc)["bac_lane"] == "ALL_PACKS_DONE" and calls2 == []


# --- ordering: FI is last --------------------------------------------------- #
def test_auto_fi_waits_for_csrf_then_ssrf(tmp_path, monkeypatch):
    calls = _patch(monkeypatch, csrf_wait="CSRF_FIRST")
    svc = _svc(tmp_path)
    assert _run(svc)["bac_lane"] == "CSRF_FIRST" and calls == []
    _patch(monkeypatch, ssrf_wait="SSRF_FIRST")
    assert _run(svc)["bac_lane"] == "SSRF_FIRST"
    assert OID not in bl._SERVER_AUTO_FI_FIRED   # deferral never marks the one-shot


@pytest.mark.parametrize("key", [OID, "csrf:" + OID, "ssrf:" + OID])
def test_auto_fi_defers_while_other_tier_in_flight(tmp_path, monkeypatch, key):
    calls = _patch(monkeypatch)
    bl._INFLIGHT.add(key)
    assert _run(_svc(tmp_path))["bac_lane"] == "IN_FLIGHT_OTHER_TIER" and calls == []


def test_auto_fi_defers_while_own_worker_in_flight(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    bl._INFLIGHT.add("fi:" + OID)
    assert _run(_svc(tmp_path))["bac_lane"] == "IN_FLIGHT" and calls == []


# --- fail-closed gates ------------------------------------------------------ #
def test_auto_fi_not_armed_does_not_mint_and_stays_retryable(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    svc = _svc(tmp_path)
    assert _run(svc, armed=False)["bac_lane"] == "WRITE_NOT_ARMED" and calls == []
    assert OID not in bl._SERVER_AUTO_FI_FIRED        # un-armed must stay retryable
    assert _run(svc, armed=True)["bac_lane"] == "AWAITING_L3_FI" and len(calls) == 1


def test_auto_fi_needs_identity_pending_and_already_run(tmp_path, monkeypatch):
    calls = _patch(monkeypatch, idents=[])
    assert _run(_svc(tmp_path))["bac_lane"] == "NEEDS_IDENTITY" and calls == []
    calls2 = _patch(monkeypatch, fi_pending=[{"approval_id": "p"}])
    assert _run(_svc(tmp_path))["bac_lane"] == "ALREADY_PENDING" and calls2 == []
    calls3 = _patch(monkeypatch, runs=[{"pack_id": "dvwa-fi-page-low",
                                        "classification": "CONFIRMED_LFI"}])
    assert _run(_svc(tmp_path))["bac_lane"] == "ALL_PACKS_DONE" and calls3 == []


def test_auto_fi_unknown_target_no_pack(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    assert _run(_svc(tmp_path), preset="juice")["bac_lane"] == "NO_PACK"   # no FI pack off-DVWA
    assert _run(_svc(tmp_path), preset=None)["bac_lane"] == "NO_PACK"
    assert calls == []


# --- chain wiring: SSRF / CSRF completion nudges FI ------------------------- #
def test_ssrf_completion_chains_fi(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(bl, "maybe_server_auto_ssrf", lambda s, o, **k: {"bac_lane": "ALL_PACKS_DONE"})
    monkeypatch.setattr(bl, "maybe_server_auto_fi", lambda s, o, **k: seen.append(k.get("source")))
    bl._chain_after_auto_ssrf(_svc(tmp_path), OID,
                              {"bac_lane": "SSRF_COMPLETED", "l3_state": lac.S_APPROVED})
    assert seen == [bl.SRC_SSRF_COMPLETE]


def test_csrf_completion_chains_fi(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(bl, "maybe_server_auto_csrf", lambda s, o, **k: {"bac_lane": "ALL_PACKS_DONE"})
    monkeypatch.setattr(bl, "maybe_server_auto_ssrf", lambda s, o, **k: {"bac_lane": "NO_PACK"})
    monkeypatch.setattr(bl, "maybe_server_auto_fi", lambda s, o, **k: seen.append(k.get("source")))
    bl._chain_after_auto_csrf(_svc(tmp_path), OID,
                              {"bac_lane": "CSRF_COMPLETED", "l3_state": lac.S_APPROVED})
    assert seen == [bl.SRC_CSRF_COMPLETE]


def test_sweep_fires_fi_for_active_orchestrations(tmp_path, monkeypatch):
    from pentest_subsystem.bac_lane_repository import BacLaneRepository
    svc = _svc(tmp_path, orchestrations=[{"orchestration_id": OID}])
    monkeypatch.setattr(BacLaneRepository, "latest", lambda self, oid: {"status": "x"})
    monkeypatch.setattr(bl, "maybe_server_auto_fi",
                        lambda s, o, **k: {"bac_lane": "AWAITING_L3_FI"})
    out = bl.sweep_bac_fi_tier(svc)
    assert out["swept"] == 1 and out["launched"] == 1
