"""WS-BAC-LANE acceptance — GSS opt-in auto-arm of the WRITE tier.

A mission's Human Layer form may record a one-time, explicit arming opt-in
(``metadata.write_tier_arm_intent = {"requested": true, ...}``) plus
``metadata.governance_actor``. The BAC Lane consumes it fail-closed to create the
SAME ARMED record a human would create by pressing "Arm" on the panel — never a new
authorization path:

  * only on an explicit opt-in (requested truthy) AND a non-empty actor,
  * only on a loopback-LAB target,
  * only when NO arming decision exists yet (a later manual ARM/DISARM is respected),
  * the armed class is CONTROLLED_STATE_MUTATION only, and every write still needs its
    per-action L3 card (untouched here).

Run: python3 tests/test_stage7_bac_write_tier_arm_intent.py  (or via pytest)
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import write_tier_arming_service as wts
from pentest_subsystem import write_tier_arming_contract as wtc
from pentest_subsystem import exploitation_roe as roe_mod
from pentest_subsystem.active_exploitation_execution import ACTION_CLASS_STATE_MUTATION

OID = "paorch-armintent0001"
ORIGIN = "http://127.0.0.1:3000"
NON_LOOPBACK = "http://example.com"


def _mission_db():
    return os.path.join(tempfile.mkdtemp(prefix="apts_armintent_"), "mission.db")


class _Repo:
    def __init__(self, db):
        self.sqlite_path = db


class _Svc:
    def __init__(self, db):
        self.repository = _Repo(db)


# --------------------------------------------------------------------------- #
# ensure_armed_from_intent — the core fail-closed consumer
# --------------------------------------------------------------------------- #
def test_opt_in_intent_arms_loopback_target():
    db = _mission_db()
    out = wts.ensure_armed_from_intent(
        db, OID, ORIGIN, intent={"requested": True, "reason": "uji BOLA tulis"},
        actor="litmalem")
    assert out["auto_arm"] == "ARMED"
    # effective: RoE now carries the class AND the predicate is True
    assert wts.is_write_tier_armed(db, OID, ORIGIN)
    roe = roe_mod.resolve_exploitation_roe(_Svc(db), OID, target_value=ORIGIN)
    assert ACTION_CLASS_STATE_MUTATION in roe["allowed_action_classes"]
    # attribution + auto-arm provenance recorded, no token minted
    card = out["card"]
    assert card["armed_by"] == "litmalem"
    assert card["state"] == wtc.STATE_ARMED
    assert "auto-arm" in (card["reason"] or "")


def test_no_intent_is_noop():
    db = _mission_db()
    assert wts.ensure_armed_from_intent(db, OID, ORIGIN, intent=None, actor="litmalem")["auto_arm"] == "NO_INTENT"
    assert wts.ensure_armed_from_intent(db, OID, ORIGIN, intent={"requested": False}, actor="litmalem")["auto_arm"] == "NO_INTENT"
    assert not wts.is_write_tier_armed(db, OID, ORIGIN)


def test_requires_actor():
    db = _mission_db()
    out = wts.ensure_armed_from_intent(db, OID, ORIGIN, intent={"requested": True}, actor="")
    assert out["auto_arm"] == "NO_ACTOR"
    assert not wts.is_write_tier_armed(db, OID, ORIGIN)


def test_non_loopback_never_armed():
    db = _mission_db()
    out = wts.ensure_armed_from_intent(db, OID, NON_LOOPBACK, intent={"requested": True}, actor="litmalem")
    assert out["auto_arm"] == "NOT_LOOPBACK"
    assert not wts.is_write_tier_armed(db, OID, NON_LOOPBACK)


def test_does_not_override_manual_disarm():
    db = _mission_db()
    # human explicitly DISARMED first
    wts.disarm_write_tier(db, OID, ORIGIN, actor="litmalem", reason="hold")
    out = wts.ensure_armed_from_intent(db, OID, ORIGIN, intent={"requested": True}, actor="someoneelse")
    assert out["auto_arm"] == "DECISION_EXISTS"
    # still disarmed — the opt-in never clobbers a human decision
    assert not wts.is_write_tier_armed(db, OID, ORIGIN)


def test_idempotent_second_call():
    db = _mission_db()
    assert wts.ensure_armed_from_intent(db, OID, ORIGIN, intent={"requested": True}, actor="litmalem")["auto_arm"] == "ARMED"
    assert wts.ensure_armed_from_intent(db, OID, ORIGIN, intent={"requested": True}, actor="litmalem")["auto_arm"] == "DECISION_EXISTS"
    assert wts.is_write_tier_armed(db, OID, ORIGIN)


# --------------------------------------------------------------------------- #
# BAC Lane seam — reads the sealed mission intent (read-only), then delegates
# --------------------------------------------------------------------------- #
def test_bac_lane_seam_consumes_mission_intent(monkeypatch):
    from pentest_subsystem import bac_lane_service as bls
    from pentest_subsystem import web_ui

    db = _mission_db()
    monkeypatch.setattr(
        web_ui, "mission_write_tier_arm_intent_from_mission_api",
        lambda mission_id, *a, **k: {"actor": "litmalem",
                                     "intent": {"requested": True, "reason": "seam"}})
    out = bls._maybe_auto_arm_from_mission_intent(_Svc(db), OID, "miss-1", ORIGIN)
    assert out["auto_arm"] == "ARMED"
    assert wts.is_write_tier_armed(db, OID, ORIGIN)


def test_bac_lane_seam_noop_without_mission(monkeypatch):
    from pentest_subsystem import bac_lane_service as bls
    db = _mission_db()
    out = bls._maybe_auto_arm_from_mission_intent(_Svc(db), OID, None, ORIGIN)
    assert out["auto_arm"] == "NO_MISSION"
    assert not wts.is_write_tier_armed(db, OID, ORIGIN)


if __name__ == "__main__":
    raise SystemExit(pytest.main([os.path.abspath(__file__), "-q"]))
