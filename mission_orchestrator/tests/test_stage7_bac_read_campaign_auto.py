"""WS-BAC-LANE — server-side READ-tier campaign-L3 auto-trigger (envelope-free).

The READ tier auto-runs by itself only inside a granted AL-025 autonomy envelope. An operator
who does not grant an envelope but will approve a per-campaign L3 card wants the SAME automation
via the campaign route: maybe_server_auto_read mints ONE campaign L3 card (request_run) server-
side, WITHOUT the page open, for a mission stuck at DRY_RUN_MATRIX (applicable + enough
identities + NO envelope). Fail-closed glue over request_run: nothing is minted and the card
still needs a human APPROVE before any target I/O. These tests isolate the gating by injecting
its collaborators (no worker ever touches a target).

Run: python3 tests/test_stage7_bac_read_campaign_auto.py  (or via pytest)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem.bac_lane_repository import BacLaneRepository, bac_lane_sidecar_path_for

STAGE_7_BAC_READ_CAMPAIGN_AUTO_ACCEPTANCE = "apts-stage7-bac-read-campaign-auto-acceptance-v1"

OID = "paorch-" + "c" * 48
ORIGIN = "http://127.0.0.1:3000"


class _Repo:
    def __init__(self, path):
        self.sqlite_path = str(path)


class _Service:
    def __init__(self, path):
        self.repository = _Repo(path)


def _svc(tmp_path):
    return _Service(tmp_path / "pentest_subsystem.db")


def _idents(n):
    return [{"identity_id": f"ident-{i}", "label": f"u{i}", "role_rank": i} for i in range(n)]


@pytest.fixture(autouse=True)
def _clear():
    for s in (bl._INFLIGHT, bl._SERVER_AUTO_READ_FIRED):
        s.clear()
    yield
    for s in (bl._INFLIGHT, bl._SERVER_AUTO_READ_FIRED):
        s.clear()


def _patch_auto_read(monkeypatch, *, approved, pending=(), envelope_in=False, run_out=None):
    """Make maybe_server_auto_read's dependencies deterministic. Returns the recorded
    request_run call list so a test can assert whether (and with what) it fired."""
    calls = []
    monkeypatch.setattr(bl, "_resolve_campaign_target",
                        lambda s, o, f: {"target_type": "URL", "target_value": ORIGIN})
    monkeypatch.setattr(bl, "_authenticated_identities",
                        lambda db, origin, *a, **k: _idents(approved))
    monkeypatch.setattr(bl, "_pending_campaign_cards", lambda db, oid: list(pending))

    class _IdSvc:
        def reconcile_pending(self, *, l3_repo):
            return []
    monkeypatch.setattr(bl, "_identity_service", lambda db: _IdSvc())
    # Envelope gate: envelope-FREE by default, so the campaign route is the one that fires.
    monkeypatch.setattr(bl.eof, "resolve_mission_envelope", lambda s, o: {})
    monkeypatch.setattr(bl, "evaluate_dispatch_envelope",
                        lambda env, **k: {"in_envelope": bool(envelope_in)})

    def _fake_run(service, oid, target, **kw):
        calls.append({"oid": oid, "target": dict(target), "mission_id": kw.get("mission_id")})
        return dict(run_out or {"bac_lane": "AWAITING_L3", "approval_id": "l3appr-x", "worker": "AWAITING"})
    monkeypatch.setattr(bl, "request_run", _fake_run)
    return calls


def test_auto_read_fires_campaign_when_ready(tmp_path, monkeypatch):
    calls = _patch_auto_read(monkeypatch, approved=2)
    out = bl.maybe_server_auto_read(_svc(tmp_path), OID)
    assert out["bac_lane"] == "AWAITING_L3"
    assert len(calls) == 1 and calls[0]["oid"] == OID
    assert calls[0]["target"]["target_value"] == ORIGIN
    # durable ledger latched on AWAITING_L3
    repo = BacLaneRepository(bac_lane_sidecar_path_for(str(tmp_path / "pentest_subsystem.db")))
    assert repo.autoread_launched(OID) is True
    assert repo.get_autoread_trigger(OID)["approval_id"] == "l3appr-x"


def test_auto_read_needs_two_identities_no_fire(tmp_path, monkeypatch):
    calls = _patch_auto_read(monkeypatch, approved=1)      # < MIN_IDENTITIES
    out = bl.maybe_server_auto_read(_svc(tmp_path), OID)
    assert out["bac_lane"] == "NEEDS_IDENTITIES" and out["identities_approved"] == 1
    assert calls == []                                     # request_run NOT called — fail-closed
    repo = BacLaneRepository(bac_lane_sidecar_path_for(str(tmp_path / "pentest_subsystem.db")))
    assert repo.autoread_launched(OID) is False            # not-ready attempt never latches


def test_auto_read_defers_when_envelope_in(tmp_path, monkeypatch):
    # An envelope-in mission is launched DIRECTLY by maybe_run_bac_lane, so the campaign route
    # must not mint a (redundant) card — it defers with ENVELOPE_PATH.
    calls = _patch_auto_read(monkeypatch, approved=2, envelope_in=True)
    out = bl.maybe_server_auto_read(_svc(tmp_path), OID)
    assert out["bac_lane"] == "ENVELOPE_PATH"
    assert calls == []


def test_auto_read_one_shot_after_launch(tmp_path, monkeypatch):
    calls = _patch_auto_read(monkeypatch, approved=2)
    svc = _svc(tmp_path)
    assert bl.maybe_server_auto_read(svc, OID)["bac_lane"] == "AWAITING_L3"
    out2 = bl.maybe_server_auto_read(svc, OID)             # a later re-entry
    assert out2["bac_lane"] == "ALREADY_FIRED"
    assert len(calls) == 1                                 # campaign card minted once


def test_auto_read_dedupes_pending_campaign_card(tmp_path, monkeypatch):
    calls = _patch_auto_read(monkeypatch, approved=2,
                             pending=[{"approval_id": "a1",
                                       "action_class": bl.ACTION_CLASS_ACTIVE_EXPLOITATION}])
    out = bl.maybe_server_auto_read(_svc(tmp_path), OID)
    assert out["bac_lane"] == "ALREADY_PENDING"
    assert calls == []                                     # a card already awaits approval


def test_auto_read_disabled_flag_is_noop(tmp_path, monkeypatch):
    calls = _patch_auto_read(monkeypatch, approved=2)
    monkeypatch.setattr(bl, "bac_lane_enabled", lambda explicit=None: False)
    out = bl.maybe_server_auto_read(_svc(tmp_path), OID)
    assert out["bac_lane"] == "DISABLED_FLAG" and calls == []


def test_auto_read_persists_across_restart(tmp_path, monkeypatch):
    calls = _patch_auto_read(monkeypatch, approved=2)
    svc = _svc(tmp_path)
    assert bl.maybe_server_auto_read(svc, OID, source="running_sweep")["bac_lane"] == "AWAITING_L3"
    assert len(calls) == 1
    # simulate RESTART: in-process cache gone, DB latch still blocks a re-trigger
    bl._SERVER_AUTO_READ_FIRED.clear()
    out2 = bl.maybe_server_auto_read(svc, OID, source="running_sweep")
    assert out2["bac_lane"] == "ALREADY_FIRED" and len(calls) == 1


def test_identity_card_hook_routes_identity_card(tmp_path, monkeypatch):
    seen = {}

    def _fake(service, oid, **k):
        seen["oid"] = oid
        seen["source"] = k.get("source")
        return {"bac_lane": "AWAITING_L3"}
    monkeypatch.setattr(bl, "maybe_server_auto_read", _fake)
    card = {"binding": {"primitive_id": "authz-identity:ident-7"}, "orchestration_id": OID}
    out = bl.maybe_server_auto_read_on_identity_card(_svc(tmp_path), card)
    assert out["bac_lane"] == "AWAITING_L3" and seen["oid"] == OID
    assert seen["source"] == bl.SRC_IDENTITY_APPROVAL


def test_identity_card_hook_ignores_non_identity_card(tmp_path, monkeypatch):
    monkeypatch.setattr(bl, "maybe_server_auto_read",
                        lambda *a, **k: pytest.fail("must not fire for a non-identity card"))
    for pid in ("authz-write:cand-1", "authz-campaign", ""):
        card = {"binding": {"primitive_id": pid}, "orchestration_id": OID}
        assert bl.maybe_server_auto_read_on_identity_card(_svc(tmp_path), card) is None


# ---------- durable auto-read ledger (survives restart) ----------
def test_autoread_ledger_latches_only_on_awaiting_l3(tmp_path):
    repo = BacLaneRepository(bac_lane_sidecar_path_for(str(tmp_path / "pentest_subsystem.db")))
    repo.mark_autoread_trigger(orchestration_id=OID, mission_id="m", target_origin=ORIGIN,
                               outcome="NEEDS_IDENTITIES", source="running_sweep")
    assert repo.autoread_launched(OID) is False
    repo.mark_autoread_trigger(orchestration_id=OID, mission_id="m", target_origin=ORIGIN,
                               outcome="AWAITING_L3", approval_id="l3appr-z", source="running_sweep")
    assert repo.autoread_launched(OID) is True
    rec = repo.get_autoread_trigger(OID)
    assert rec["outcome"] == "AWAITING_L3" and rec["approval_id"] == "l3appr-z" and rec["launched"] == 1
    # a later not-ready attempt must NOT un-latch the launched row
    repo.mark_autoread_trigger(orchestration_id=OID, mission_id="m", target_origin=ORIGIN,
                               outcome="ENVELOPE_PATH", source="identity_approval")
    assert repo.autoread_launched(OID) is True
    assert repo.get_autoread_trigger(OID)["outcome"] == "AWAITING_L3"


# ---------- running-mission sweep fires the campaign route on DRY_RUN ----------
class _SweepService(_Service):
    def __init__(self, path, orchestrations):
        super().__init__(path)
        self._orchestrations = orchestrations

    def list_agentic_orchestrations(self, *, orchestration_status=None, limit=100):
        assert orchestration_status == "ACTIVE"
        return list(self._orchestrations)


def test_read_sweep_fires_campaign_on_dry_run(tmp_path, monkeypatch):
    # maybe_run_bac_lane parks at DRY_RUN_MATRIX (no envelope); the sweep then fires the campaign
    # route, which mints the card (AWAITING_L3) and counts as launched.
    monkeypatch.setattr(bl, "maybe_run_bac_lane",
                        lambda service, oid, **k: {"bac_lane": "DRY_RUN_MATRIX"})
    fired = []
    monkeypatch.setattr(bl, "maybe_server_auto_read",
                        lambda service, oid, **k: fired.append(oid) or {"bac_lane": "AWAITING_L3"})

    class _Repo2:
        def latest(self, oid):
            return {"status": "DRY_RUN_MATRIX"}
    monkeypatch.setattr(bl, "_lane_repo", lambda db: _Repo2())
    svc = _SweepService(tmp_path / "pentest_subsystem.db", [{"orchestration_id": "oid-A"}])
    out = bl.sweep_bac_read_tier(svc)
    assert fired == ["oid-A"]
    assert out["swept"] == 1 and out["launched"] == 1
    assert out["by_outcome"]["DRY_RUN_MATRIX"] == 1
    assert out["campaign_by_outcome"]["AWAITING_L3"] == 1


def test_read_sweep_no_campaign_when_envelope_launched(tmp_path, monkeypatch):
    # When maybe_run_bac_lane LAUNCHED directly (envelope path), the campaign route is not invoked.
    monkeypatch.setattr(bl, "maybe_run_bac_lane",
                        lambda service, oid, **k: {"bac_lane": "LAUNCHED"})
    monkeypatch.setattr(bl, "maybe_server_auto_read",
                        lambda *a, **k: pytest.fail("campaign route must not fire when launched"))

    class _Repo2:
        def latest(self, oid):
            return {"status": "RUNNING_READ_TIER"}
    monkeypatch.setattr(bl, "_lane_repo", lambda db: _Repo2())
    svc = _SweepService(tmp_path / "pentest_subsystem.db", [{"orchestration_id": "oid-A"}])
    out = bl.sweep_bac_read_tier(svc)
    assert out["swept"] == 1 and out["launched"] == 1
    assert "campaign_by_outcome" not in out


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
