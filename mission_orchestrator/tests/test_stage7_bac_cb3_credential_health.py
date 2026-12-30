"""CB-3 acceptance — health-check login pasca-run + stop auto WRITE.

Rancangan: docs/RANCANGAN_BAC_WRITE_CREDENTIAL_BLANK_GENERIC_GATING.md §4.4, §7 (CB-3).

  * credential_health_check: login ulang tiap identitas (checker injeksi di test); semua OK ->
    status OK; satu gagal / checker error -> CREDENTIAL_INTEGRITY_FAILED; tiap hasil tercatat
    append-only (ok + error code saja, tak pernah secret).
  * ledger: credential_integrity_failed() latch setelah ada satu kegagalan.
  * maybe_server_auto_write: integrity gagal -> AUTO_STOPPED (fail-closed), tak merencanakan apa pun.
  * repo health check: unreadable/empty -> tidak latch (hanya kegagalan nyata yang menghentikan).
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_stage7_bac_sdps4_write_gcd as s4
from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem.bac_lane_repository import BacLaneRepository

STAGE_7_BAC_CB_3_ACCEPTANCE = "apts-stage7-bac-cb-3-credential-health-acceptance-v1"

O = "http://127.0.0.1:9091"
OID = "paorch-" + "e" * 48
IDENTS = [{"identity_id": "ident-a"}, {"identity_id": "ident-b"}]


def _svc(tmp_path):
    return s4._Service(tmp_path / "mission.db")


def _repo(svc):
    return bl._lane_repo(bl._mission_db(svc))


# --------------------------------------------------------------------------- health check
def test_all_logins_ok_status_ok_and_recorded(tmp_path):
    svc = _svc(tmp_path)
    out = bl.credential_health_check(svc, OID, O, IDENTS, run_id="r1",
                                     login_checker=lambda i: {"ok": True, "error_code": None})
    assert out["status"] == bl.CREDENTIAL_HEALTH_OK
    assert [r["ok"] for r in out["identities"]] == [True, True]
    rows = _repo(svc).list_credential_health(OID)
    assert len(rows) == 2 and all(r["ok"] for r in rows)
    assert not _repo(svc).credential_integrity_failed(OID)


def test_one_login_fails_latches_integrity_failure(tmp_path):
    svc = _svc(tmp_path)

    def checker(ident):
        return {"ok": ident["identity_id"] != "ident-b", "error_code":
                None if ident["identity_id"] != "ident-b" else "LOGIN_FAILED"}

    out = bl.credential_health_check(svc, OID, O, IDENTS, run_id="r2", login_checker=checker)
    assert out["status"] == bl.CREDENTIAL_INTEGRITY_FAILED
    assert _repo(svc).credential_integrity_failed(OID)


def test_checker_error_counts_as_failure(tmp_path):
    svc = _svc(tmp_path)

    def boom(ident):
        raise RuntimeError("transport down")

    out = bl.credential_health_check(svc, OID, O, IDENTS, login_checker=boom)
    assert out["status"] == bl.CREDENTIAL_INTEGRITY_FAILED
    assert all(r["error_code"].startswith("CHECK_ERROR:") for r in out["identities"])


def test_no_secret_in_recorded_rows(tmp_path):
    svc = _svc(tmp_path)
    bl.credential_health_check(svc, OID, O, IDENTS,
                               login_checker=lambda i: {"ok": True, "error_code": None})
    import json
    blob = json.dumps(_repo(svc).list_credential_health(OID))
    assert "password" not in blob and "pw" not in blob.lower().replace("ap", "")


# --------------------------------------------------------------------------- auto-write stop
def test_auto_write_stops_after_integrity_failure(tmp_path, monkeypatch):
    svc = _svc(tmp_path)
    _repo(svc).record_credential_health(orchestration_id=OID, run_id="r", identity_id="ident-b",
                                        ok=False, error_code="LOGIN_FAILED")
    # Even with everything else ready, the latched failure stops planning before any work.
    monkeypatch.setattr(bl, "_resolve_campaign_target",
                        lambda *a, **k: {"target_type": "URL", "target_value": O})
    monkeypatch.setattr(bl, "_authenticated_identities", lambda *a, **k: list(IDENTS))
    out = bl.maybe_server_auto_write(svc, OID, source="test")
    assert out["bac_lane"] == "AUTO_STOPPED"
    assert out["reason"] == bl.CREDENTIAL_INTEGRITY_FAILED


def test_auto_write_not_stopped_when_health_clean(tmp_path, monkeypatch):
    svc = _svc(tmp_path)
    _repo(svc).record_credential_health(orchestration_id=OID, run_id="r", identity_id="ident-a",
                                        ok=True, error_code=None)
    monkeypatch.setattr(bl, "_resolve_campaign_target",
                        lambda *a, **k: {"target_type": "URL", "target_value": O})
    monkeypatch.setattr(bl, "_authenticated_identities", lambda *a, **k: [])
    # clean health -> it proceeds past the CB-3 gate (then stops at NEEDS_IDENTITIES here)
    out = bl.maybe_server_auto_write(svc, OID, source="test")
    assert out["bac_lane"] != "AUTO_STOPPED"


def test_empty_health_does_not_latch(tmp_path):
    svc = _svc(tmp_path)
    assert not _repo(svc).credential_integrity_failed(OID)
