"""WS-BAC-LANE acceptance W5 — GOVERNANCE arming of the WRITE tier.

Arming CONTROLLED_STATE_MUTATION is a human governance decision, never a code default
(CLAUDE.md inv. 3). The LAB-default RoE allows only CONTROLLED_ACTIVE_EXPLOITATION, so a
state-mutating write (Manipulate Basket, POST /api/BasketItems) is fail-closed at the
gateway's AE-CLASS eligibility BEFORE any L3 approval. This proves the additive,
fail-closed arming record that moves the class in-scope for ONE mission + ONE
loopback-LAB target, leaving the sealed default and the per-action L3 requirement intact.

Run: python3 tests/test_stage7_bac_write_tier_arming.py  (or via pytest)
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import write_tier_arming_contract as wtc
from pentest_subsystem import write_tier_arming_service as wts
from pentest_subsystem import exploitation_roe as roe_mod
from pentest_subsystem.active_exploitation_execution import (
    evaluate_active_exploitation_eligibility,
    ACTION_CLASS_STATE_MUTATION, ACTION_CLASS_DESTRUCTIVE)

OID = "paorch-armtest0001"
ORIGIN = "http://127.0.0.1:3000"
OTHER_ORIGIN = "http://127.0.0.1:4000"
NON_LOOPBACK = "http://example.com"


def _mission_db():
    return os.path.join(tempfile.mkdtemp(prefix="apts_arm_"), "mission.db")


class _Repo:
    def __init__(self, db):
        self.sqlite_path = db


class _Svc:
    def __init__(self, db):
        self.repository = _Repo(db)


def _post_eligibility(roe):
    return evaluate_active_exploitation_eligibility(
        {"action_class": ACTION_CLASS_STATE_MUTATION, "http_method": "POST",
         "target": {"target_type": "URL", "target_value": ORIGIN}, "environment": "LAB"},
        roe=roe)["status"]


# --------------------------------------------------------------------------- #
# contract
# --------------------------------------------------------------------------- #
def test_contract_seals_and_verifies_armed_record():
    core = {
        "arming_id": wtc.arming_id(OID, "127.0.0.1:3000"),
        "orchestration_id": OID, "target_host_port": "127.0.0.1:3000",
        "action_class": wtc.ARMABLE_ACTION_CLASS, "state": wtc.STATE_ARMED,
        "environment": "LAB", "loopback": True, "armed_by": "litmalem",
        "reason": "manipulate basket", "decided_at": 1.0,
    }
    rec = wtc.seal_write_tier_arming(core)
    assert wtc.verify_write_tier_arming(rec)
    assert wtc.is_armed_record(rec)
    # tamper -> verify fails
    tampered = dict(rec); tampered["state"] = wtc.STATE_DISARMED
    assert not wtc.verify_write_tier_arming(tampered)


def test_contract_rejects_non_loopback_and_destructive_and_missing_actor():
    base = {
        "arming_id": "wtarm-x", "orchestration_id": OID,
        "target_host_port": "127.0.0.1:3000", "action_class": wtc.ARMABLE_ACTION_CLASS,
        "state": wtc.STATE_ARMED, "environment": "LAB", "loopback": True,
        "armed_by": "litmalem",
    }
    with pytest.raises(wtc.WriteTierArmingError):
        wtc.seal_write_tier_arming({**base, "loopback": False})
    with pytest.raises(wtc.WriteTierArmingError):
        wtc.seal_write_tier_arming({**base, "environment": "PROD"})
    with pytest.raises(wtc.WriteTierArmingError):
        wtc.seal_write_tier_arming({**base, "action_class": ACTION_CLASS_DESTRUCTIVE})
    with pytest.raises(wtc.WriteTierArmingError):
        wtc.seal_write_tier_arming({**base, "armed_by": ""})


# --------------------------------------------------------------------------- #
# service: arm / disarm / is_armed, fail-closed
# --------------------------------------------------------------------------- #
def test_service_arm_disarm_roundtrip():
    db = _mission_db()
    assert wts.is_write_tier_armed(db, OID, ORIGIN) is False  # default: not armed
    out = wts.arm_write_tier(db, OID, ORIGIN, armed_by="litmalem", reason="solve MB")
    assert out["status"] == "ARMED" and out["authorization_minted"] is False
    assert wts.is_write_tier_armed(db, OID, ORIGIN) is True
    assert wts.arming_status(db, OID, ORIGIN)["armed"] is True
    out2 = wts.disarm_write_tier(db, OID, ORIGIN, actor="litmalem")
    assert out2["status"] == "DISARMED"
    assert wts.is_write_tier_armed(db, OID, ORIGIN) is False


def test_service_refuses_non_loopback_target():
    db = _mission_db()
    with pytest.raises(wts.WriteTierArmingRefused):
        wts.arm_write_tier(db, OID, NON_LOOPBACK, armed_by="litmalem")
    assert wts.is_write_tier_armed(db, OID, NON_LOOPBACK) is False


def test_arming_is_scoped_per_mission_and_per_target():
    db = _mission_db()
    wts.arm_write_tier(db, OID, ORIGIN, armed_by="litmalem")
    # same mission, different target port -> NOT armed
    assert wts.is_write_tier_armed(db, OID, OTHER_ORIGIN) is False
    # different mission, same target -> NOT armed
    assert wts.is_write_tier_armed(db, "paorch-other", ORIGIN) is False


# --------------------------------------------------------------------------- #
# RoE integration: arming flips eligibility, default untouched, L3 kept
# --------------------------------------------------------------------------- #
def test_resolve_roe_unarmed_blocks_write_but_armed_allows_with_l3():
    db = _mission_db()
    svc = _Svc(db)

    r0 = roe_mod.resolve_exploitation_roe(svc, OID, target_value=ORIGIN, allow_fuzzing=False)
    assert ACTION_CLASS_STATE_MUTATION not in r0["allowed_action_classes"]
    assert _post_eligibility(r0) == "INELIGIBLE"  # fail-closed at AE-CLASS

    wts.arm_write_tier(db, OID, ORIGIN, armed_by="litmalem", reason="MB")
    r1 = roe_mod.resolve_exploitation_roe(svc, OID, target_value=ORIGIN, allow_fuzzing=False)
    assert ACTION_CLASS_STATE_MUTATION in r1["allowed_action_classes"]
    # AE-CLASS now passes (no longer INELIGIBLE); gate 1 open for the write candidate.
    assert _post_eligibility(r1) != "INELIGIBLE"
    # per-action L3 requirement is untouched -> every write still needs a human card.
    assert ACTION_CLASS_STATE_MUTATION in r1["human_approval_required_for"]

    wts.disarm_write_tier(db, OID, ORIGIN, actor="litmalem")
    r2 = roe_mod.resolve_exploitation_roe(svc, OID, target_value=ORIGIN, allow_fuzzing=False)
    assert ACTION_CLASS_STATE_MUTATION not in r2["allowed_action_classes"]
    assert _post_eligibility(r2) == "INELIGIBLE"


def test_arming_does_not_arm_a_non_loopback_resolved_roe():
    """A non-loopback target is fail-closed in the resolver; arming cannot change that."""
    db = _mission_db()
    svc = _Svc(db)
    # cannot even arm a non-loopback target (service refuses), and the resolver stays closed.
    r = roe_mod.resolve_exploitation_roe(svc, OID, target_value=NON_LOOPBACK, allow_fuzzing=False)
    assert r["active_exploitation_allowed"] is False
    assert ACTION_CLASS_STATE_MUTATION not in r["allowed_action_classes"]


def test_governance_first_hook_still_wins_verbatim():
    """If the service exposes a per-mission governance RoE, it is used verbatim and the
    arming consult is bypassed (governance-first, never widened by this module)."""
    db = _mission_db()
    wts.arm_write_tier(db, OID, ORIGIN, armed_by="litmalem")

    class _GovSvc(_Svc):
        def get_exploitation_rules_of_engagement(self, oid):
            return {"allowed_action_classes": ["CONTROLLED_ACTIVE_EXPLOITATION"],
                    "active_exploitation_allowed": True, "environment": "LAB",
                    "human_approval_required_for": [ACTION_CLASS_STATE_MUTATION],
                    "target_allowlist": ["127.0.0.1:3000"]}

    r = roe_mod.resolve_exploitation_roe(_GovSvc(db), OID, target_value=ORIGIN, allow_fuzzing=False)
    # verbatim governance — the arming did NOT widen it.
    assert r["allowed_action_classes"] == ["CONTROLLED_ACTIVE_EXPLOITATION"]


if __name__ == "__main__":
    import pytest as _pt
    raise SystemExit(_pt.main([__file__, "-q"]))
