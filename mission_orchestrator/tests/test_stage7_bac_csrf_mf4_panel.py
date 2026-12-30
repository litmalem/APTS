"""Stage 7 BAC Lane — CSRF-MF fase MF-4: plan_reason + alasan drop per form + panel.

Rancangan: docs/RANCANGAN_BAC_CSRF_MULTIFIELD_CREDENTIAL_BLANK.md §4.6–4.7 (D11).

Kriteria penerimaan (read-only, tanpa I/O target):
  P1 Tanpa preset & tanpa sintesis → NO_PRESET_NO_SURFACE_SYNTHESIS.
  P2 Sintesis sdps-v6 pola DVNA → PACKS_AVAILABLE + pack_shapes (carry/credential-blank NAMA
     saja) + alasan drop per form; tak ada nilai (hidden/prefill) di proyeksi.
  P3 Sintesis tanpa form layak → NO_PRESET_AND_NO_SYNTH_PACK + alasan drop.
  P4 Record versi lama (sdps-v5) → SYNTHESIS_OUTDATED (minta READ ulang).
  P5 Diagnostik tidak menulis ledger auto-CSRF dan tidak me-mint kartu.
  P6 Panel: bac.js memuat auto_diag/CSRF_PLAN_REASON; bac.html cache-bust csrf-mf-1.

Run: python tests/test_stage7_bac_csrf_mf4_panel.py  (atau via pytest)
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pytest

import test_stage7_bac_csrf_mf2_synthesis as mf2
import test_stage7_bac_sdps4_write_gcd as s4
from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import bac_surface_pack_synthesis as sdps
from pentest_subsystem import bac_surface_synthesis_contract as c
from pentest_subsystem.authz_identity_provider import PUBLIC_SESSION_REF
from pentest_subsystem.boundary_contract import _with_integrity

STAGE_7_BAC_CSRF_MF4_ACCEPTANCE = "apts-stage7-bac-csrf-mf4-panel-acceptance-v1"
O = mf2.O
OID = "paorch-" + "6" * 47 + "b"
WEB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "pentest_web")


def _svc(tmp_path):
    return s4._Service(tmp_path / "mission.db")


def _persist(svc, *forms, version=None):
    view = sdps.build_surface_view(O, {"ident-a": {"requests": list(forms)},
                                       PUBLIC_SESSION_REF: {"requests": []}})
    rec = sdps.synthesize(view)
    if version:
        core = {k: v for k, v in rec.items() if k not in ("integrity", "schema_version")}
        core["synthesizer_version"] = version
        core["synthesis_id"] = c.synthesis_id(core["parent_reference"], version)
        rec = _with_integrity({"schema_version": c.SYNTHESIS_SCHEMA, **core},
                              domain=c.SYNTHESIS_DOMAIN)
    repo = bl._sdps_repo(bl._mission_db(svc))
    repo.save_view(view, orchestration_id=OID)
    repo.save_synthesis(rec, orchestration_id=OID)


def _diag(svc):
    return bl.csrf_auto_diagnostics(svc, OID, preset_getter=lambda s, o: None)


def test_p1_no_synthesis(tmp_path):
    d = _diag(_svc(tmp_path))
    assert d["plan_reason"] == bl.CSRF_PLAN_NO_SYNTHESIS
    assert d["csrf_drops"] == [] and d["pack_shapes"] == []


def test_p2_dvna_pack_available_with_shapes_and_drops(tmp_path):
    svc = _svc(tmp_path)
    _persist(svc, mf2.useredit(), mf2._form("/app/ping", ["address"]))
    d = _diag(svc)
    assert d["plan_reason"] == bl.CSRF_PLAN_PACKS_AVAILABLE
    assert d["preset_basis"] == "surface_synthesized"
    (sh,) = d["pack_shapes"]
    assert sh["path"] == "/app/useredit" and sh["value_fields"] == ["name"]
    assert sh["carry_fields"] == ["email"]
    assert sh["credential_blank_fields"] == ["cpassword", "password"]
    assert {"reason": "NOT_PREFILLED", "observation": "FORM POST /app/ping",
            "pack_id": ""} in d["csrf_drops"]
    assert '"7"' not in json.dumps(d)          # nilai hidden tak pernah diproyeksikan


def test_p3_no_eligible_form(tmp_path):
    svc = _svc(tmp_path)
    _persist(svc, mf2._form("/app/ping", ["address"]),
             mf2._form("/app/modifyproduct", ["code", "id", "name", "tags"], hidden=["id"]))
    d = _diag(svc)
    assert d["plan_reason"] == bl.CSRF_PLAN_NO_SYNTH_PACK
    assert sorted(x["reason"] for x in d["csrf_drops"]) == ["MULTI_FIELD_NOT_ALL_PREFILLED",
                                                            "NOT_PREFILLED"]


def test_p4_outdated_synthesis(tmp_path):
    svc = _svc(tmp_path)
    _persist(svc, mf2._form("/app/ping", ["address"]), version="sdps-v5")
    d = _diag(svc)
    assert d["plan_reason"] == bl.CSRF_PLAN_SYNTHESIS_OUTDATED
    assert d["synthesizer_version"] == "sdps-v5" and d["current_synthesizer_version"] == "sdps-v6"


def test_p5_read_only(tmp_path):
    svc = _svc(tmp_path)
    _persist(svc, mf2.useredit())
    _diag(svc)
    assert bl.csrf_auto_status(svc, OID) == {"triggers": [], "stopped": None}


def test_p6_panel_wired():
    js = open(os.path.join(WEB, "bac.js"), encoding="utf-8").read()
    html = open(os.path.join(WEB, "bac.html"), encoding="utf-8").read()
    assert "res.body.auto_diag" in js and "CSRF_PLAN_REASON" in js and "csrfShapeBadge" in js
    assert "bac.js?v=ssrf-diag-1" in html


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
