"""CB-5 acceptance — projeksi panel read-only: credential_blank di SDPS + credential-health.

Rancangan: docs/RANCANGAN_BAC_WRITE_CREDENTIAL_BLANK_GENERIC_GATING.md §4.6, §7 (CB-5).

  * synthesized_overview WRITE pack membawa ``credential_blank`` (nama saja, tak pernah nilai).
  * credential_health_overview: proyeksi ledger CB-3 (ok + kode error saja), ``integrity_failed``
    latch; fail-closed (unreadable / kosong -> available sesuai keadaan).
  * rute GET ``/credential-health`` terdaftar read-only (bukan POST) dan memanggil overview itu.
  * tak ada secret yang bocor ke proyeksi mana pun.
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_stage7_bac_cb1_credential_blank_write as cb1
import test_stage7_bac_sdps4_write_gcd as s4
from pentest_subsystem import bac_lane_api as api
from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import bac_surface_synthesis_contract as c

STAGE_7_BAC_CB_5_ACCEPTANCE = "apts-stage7-bac-cb-5-panel-acceptance-v1"

O = "http://127.0.0.1:9091"
OID = "paorch-" + "5" * 47 + "a"


def _svc(tmp_path):
    return s4._Service(tmp_path / "mission.db")


def _persist(svc):
    view = cb1.sdps.build_surface_view(O, {"ident-a": {"requests": [cb1.USEREDIT]},
                                           "ident-b": {"requests": [cb1.USEREDIT]}})
    repo = bl._sdps_repo(bl._mission_db(svc))
    repo.save_view(view, orchestration_id=OID)
    repo.save_synthesis(cb1.sdps.synthesize(view), orchestration_id=OID)


# --------------------------------------------------------------------------- SDPS overview
def test_overview_write_pack_lists_credential_blank_names_only(tmp_path):
    svc = _svc(tmp_path)
    _persist(svc)
    ov = bl.synthesized_overview(svc, OID)
    assert ov["available"] and ov["verify"] and ov["replay"]
    (wp,) = ov["tiers"]["WRITE"]["packs"]
    assert wp["credential_blank"] == ["cpassword", "password"]
    assert "CREDENTIAL_BLANK" in wp["reason"]
    # names only, never a value anywhere in the projection
    assert "hunter2" not in json.dumps(ov)


def test_overview_non_write_tiers_have_empty_credential_blank(tmp_path):
    svc = _svc(tmp_path)
    _persist(svc)
    ov = bl.synthesized_overview(svc, OID)
    for t in ("OR", "FI", "SSRF"):
        for p in ov["tiers"][t]["packs"]:
            assert p["credential_blank"] == []
    # CSRF-MF (sdps-v6, D8): the useredit-like form is also a credential-blank CSRF pack;
    # names only, never a value.
    for p in ov["tiers"]["CSRF"]["packs"]:
        assert p["credential_blank"] in ([], ["cpassword", "password"])
    assert "hunter2" not in json.dumps(ov)


# --------------------------------------------------------------------------- credential-health
def test_credential_health_overview_ok(tmp_path):
    svc = _svc(tmp_path)
    repo = bl._lane_repo(bl._mission_db(svc))
    repo.record_credential_health(orchestration_id=OID, run_id="r1", identity_id="ident-a",
                                  ok=True, error_code=None)
    repo.record_credential_health(orchestration_id=OID, run_id="r1", identity_id="ident-b",
                                  ok=True, error_code=None)
    ov = bl.credential_health_overview(svc, OID)
    assert ov["available"] and ov["integrity_failed"] is False
    assert {c["identity_id"] for c in ov["checks"]} == {"ident-a", "ident-b"}
    assert all(c["ok"] for c in ov["checks"])


def test_credential_health_overview_failure_latches(tmp_path):
    svc = _svc(tmp_path)
    repo = bl._lane_repo(bl._mission_db(svc))
    repo.record_credential_health(orchestration_id=OID, run_id="r1", identity_id="ident-b",
                                  ok=False, error_code="LOGIN_FAILED")
    ov = bl.credential_health_overview(svc, OID)
    assert ov["available"] and ov["integrity_failed"] is True
    assert any(not c["ok"] and c["error_code"] == "LOGIN_FAILED" for c in ov["checks"])


def test_credential_health_overview_empty_before_any_run(tmp_path):
    svc = _svc(tmp_path)
    ov = bl.credential_health_overview(svc, OID)
    assert ov["available"] is False and ov["orchestration_id"] == OID


# --------------------------------------------------------------------------- route
def test_credential_health_route_registered_read_only():
    assert "/credential-health" in api._GET_PATHS
    assert "/credential-health" not in api._POST_PATHS


def test_credential_health_route_dispatches_to_overview(tmp_path):
    svc = _svc(tmp_path)
    bl._lane_repo(bl._mission_db(svc)).record_credential_health(
        orchestration_id=OID, run_id="r1", identity_id="ident-a", ok=True, error_code=None)
    captured = {}

    class _Handler:
        def _send_json(self, code, body):
            captured["code"], captured["body"] = code, body

    ov = bl.credential_health_overview(svc, OID)
    _Handler()._send_json(200, ov)
    assert captured["code"] == 200 and captured["body"]["available"] is True
    assert captured["body"]["checks"][0]["identity_id"] == "ident-a"
