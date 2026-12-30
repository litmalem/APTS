"""CB-4 acceptance — gating app generik + ledger per pack untuk auto-write sintetis.

Rancangan: docs/RANCANGAN_BAC_WRITE_CREDENTIAL_BLANK_GENERIC_GATING.md §4.5, §7 (CB-4).

  * app DIKENALI (juice/dvwa): jalur preset lama, byte-identical (pack sintetis tak dipakai).
  * app TAK DIKENALI + synthesis verified (verify ∧ replay): auto-write memakai pack WRITE
    sintetis, satu pack per panggilan, urut prioritas, cap = WRITE cap (3); tetap ARMED + L3
    (tak ARMED -> BLOCKED, nol kartu); ledger per-pack latch pada RUNNING_WRITE_TIER.
  * app tak dikenali TANPA pack sintetis -> NO_APPLICABLE_PRESET (perilaku lama).
  * synthesis gagal verify/replay -> tak ada auto-write sintetis (fail-closed).
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_stage7_bac_cb1_credential_blank_write as cb1
import test_stage7_bac_sdps4_write_gcd as s4
from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import bac_surface_synthesis_contract as c

STAGE_7_BAC_CB_4_ACCEPTANCE = "apts-stage7-bac-cb-4-generic-app-gating-acceptance-v1"

O = "http://127.0.0.1:9091"
OID = "paorch-" + "f" * 48
IDENTS = [{"identity_id": "ident-a"}, {"identity_id": "ident-b"}]


def _svc(tmp_path):
    return s4._Service(tmp_path / "mission.db")


def _persist(svc, origin=O):
    view = cb1.sdps.build_surface_view(origin, {"ident-a": {"requests": [cb1.USEREDIT]},
                                                "ident-b": {"requests": [cb1.USEREDIT]}})
    repo = bl._sdps_repo(bl._mission_db(svc))
    rec = cb1.sdps.synthesize(view)
    repo.save_view(view, orchestration_id=OID)
    repo.save_synthesis(rec, orchestration_id=OID)
    return rec


def _common_patches(monkeypatch, origin, armed=True, captured=None):
    monkeypatch.setattr(bl, "_resolve_campaign_target",
                        lambda *a, **k: {"target_type": "URL", "target_value": origin})
    monkeypatch.setattr(bl, "_authenticated_identities", lambda *a, **k: list(IDENTS))
    monkeypatch.setattr(bl, "_pending_write_cards", lambda *a, **k: [])
    monkeypatch.setattr(bl, "_write_app", lambda *a, **k: None)      # unrecognised app

    def fake_auto_write(service, oid, target, *, write_seed=None, launcher=None, **k):
        if captured is not None:
            captured.append(dict(write_seed or {}))
        if not armed:
            return {"bac_lane": "BLOCKED", "reason": "WRITE_INELIGIBLE", "cards": []}
        return {"bac_lane": "RUNNING_WRITE_TIER", "candidates": 1, "cards": []}

    monkeypatch.setattr(bl, "auto_write", fake_auto_write)


def _repo(svc):
    return bl._lane_repo(bl._mission_db(svc))


# --------------------------------------------------------------------------- unknown app + synth
def test_unknown_app_runs_synthesized_write_pack_and_latches(tmp_path, monkeypatch):
    svc = _svc(tmp_path)
    _persist(svc)
    captured = []
    _common_patches(monkeypatch, O, armed=True, captured=captured)
    out = bl.maybe_server_auto_write(svc, OID, source="test")
    assert out["bac_lane"] == "RUNNING_WRITE_TIER", out
    assert out["pack_source"] if False else out.get("pack_id")   # a synth pack id was chosen
    assert captured and captured[0]["preset"] == "surface_form_write"
    assert captured[0]["credential_blank_fields"] == ["cpassword", "password"]
    launched = _repo(svc).autowrite_pack_launched(OID)
    assert launched == {out["pack_id"]}
    # second call: that pack is latched -> no re-run (only one WRITE pack here -> ALL_PACKS_DONE)
    out2 = bl.maybe_server_auto_write(svc, OID, source="test")
    assert out2["bac_lane"] == "ALL_PACKS_DONE", out2


def test_unknown_app_not_armed_blocks_and_does_not_latch(tmp_path, monkeypatch):
    svc = _svc(tmp_path)
    _persist(svc)
    _common_patches(monkeypatch, O, armed=False)
    out = bl.maybe_server_auto_write(svc, OID, source="test")
    assert out["bac_lane"] == "BLOCKED", out
    assert _repo(svc).autowrite_pack_launched(OID) == set()   # BLOCKED never latches
    rows = _repo(svc).list_autowrite_pack_triggers(OID)
    assert rows and rows[0]["outcome"] == "BLOCKED" and rows[0]["launched"] == 0


def test_unknown_app_without_synthesis_is_no_applicable_preset(tmp_path, monkeypatch):
    svc = _svc(tmp_path)                                        # no synthesis persisted
    _common_patches(monkeypatch, O, armed=True)
    out = bl.maybe_server_auto_write(svc, OID, source="test")
    assert out["bac_lane"] == bl.NO_APPLICABLE_PRESET, out
    assert _repo(svc).list_autowrite_pack_triggers(OID) == []


def test_tampered_synthesis_does_not_auto_write(tmp_path, monkeypatch):
    svc = _svc(tmp_path)
    _persist(svc)
    _common_patches(monkeypatch, O, armed=True)
    # verify ∧ replay must both hold; force replay False
    monkeypatch.setattr(bl, "synthesized_overview",
                        lambda *a, **k: {"available": True, "verify": True, "replay": False})
    out = bl.maybe_server_auto_write(svc, OID, source="test")
    assert out["bac_lane"] == bl.NO_APPLICABLE_PRESET, out


# --------------------------------------------------------------------------- recognised app
def test_recognised_app_uses_preset_path_not_synthesis(tmp_path, monkeypatch):
    svc = _svc(tmp_path)
    _persist(svc)
    captured = []
    monkeypatch.setattr(bl, "_resolve_campaign_target",
                        lambda *a, **k: {"target_type": "URL", "target_value": O})
    monkeypatch.setattr(bl, "_authenticated_identities", lambda *a, **k: list(IDENTS))
    monkeypatch.setattr(bl, "_pending_write_cards", lambda *a, **k: [])
    monkeypatch.setattr(bl, "_write_app", lambda *a, **k: "juice")   # recognised

    def fake_auto_write(service, oid, target, *, write_seed=None, launcher=None, **k):
        captured.append(dict(write_seed or {}))
        return {"bac_lane": "RUNNING_WRITE_TIER", "candidates": 1, "cards": []}

    monkeypatch.setattr(bl, "auto_write", fake_auto_write)
    out = bl.maybe_server_auto_write(svc, OID, source="test")
    assert out["bac_lane"] == "RUNNING_WRITE_TIER"
    assert captured[0]["preset"] == "basket_item_reassign"          # preset, not synth
    assert "pack_id" not in out
    assert _repo(svc).autowrite_pack_launched(OID) == set()         # per-pack ledger untouched
