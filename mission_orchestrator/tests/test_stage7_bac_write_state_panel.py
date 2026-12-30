"""WS-PANEL acceptance — GET ``/write-state``: state tier tulis server di panel saat dibuka.

Akar masalah (orkestrasi live DVNA): tier tulis SUDAH jalan otomatis lewat pack sintetis SDPS,
tetapi kartu "Tier tulis (V6 + rollback)" hanya menampilkan state lokal browser ("belum di-arm",
"Belum ada rencana tulis"). Rute ini memproyeksikan, read-only:

  * arming efektif (record tersegel terakhir untuk mission+target),
  * ledger auto-write server (preset + pack sintetis),
  * run WRITE tersegel TERAKHIR (urutan simpan, bukan urutan run_id hash).

Tanpa I/O target, tanpa kartu L3, tanpa worker; rute terdaftar GET saja.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_stage7_bac_run_report as rr
from pentest_subsystem import bac_lane_api as a
from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import write_tier_arming_service as wtarm

STAGE_7_BAC_WRITE_STATE_PANEL_ACCEPTANCE = "apts-stage7-bac-write-state-panel-acceptance-v1"

OID = rr.OID
ORIGIN = rr.ORIGIN


def _get(svc, query):
    h = rr._Handler(svc, a.PREFIX + "/write-state?" + query)
    assert a.handle_get(h) is True
    return h.sent


def test_route_registered_read_only():
    assert "/write-state" in a._GET_PATHS
    assert "/write-state" not in a._POST_PATHS


def test_empty_orchestration_is_inert(tmp_path):
    svc = rr._Service(tmp_path / "pentest_subsystem.db")
    status, body = _get(svc, "orchestration_id=" + OID)
    assert status == 200
    assert body["projection_only"] is True and body["authorization_minted"] is False
    assert body["arming"] is None and body["autowrite"] is None
    assert body["autowrite_packs"] == [] and body["latest_write_run"] is None


def test_full_state_arming_ledger_and_latest_write_run(tmp_path):
    svc, _repo, _rrun, wrun = rr._seeded_service(tmp_path)
    mdb = bl._mission_db(svc)
    wtarm.arm_write_tier(mdb, OID, ORIGIN, armed_by="operator-lab")
    lane = bl._lane_repo(mdb)
    lane.mark_autowrite_trigger(orchestration_id=OID, mission_id="m1", target_origin=ORIGIN,
                                outcome=bl.NO_APPLICABLE_PRESET, candidates=0,
                                source=bl.SRC_FINALIZE)
    lane.mark_autowrite_pack_trigger(orchestration_id=OID, pack_id="gen-write-x", mission_id="m1",
                                     target_origin=ORIGIN, outcome="RUNNING_WRITE_TIER",
                                     source=bl.SRC_READ_COMPLETE)
    # no target_origin in the query -> falls back to the ledger's origin for the arming lookup
    status, body = _get(svc, "orchestration_id=" + OID)
    assert status == 200
    assert body["target_origin"] == ORIGIN
    assert body["arming"]["armed"] is True and body["arming"]["armed_by"] == "operator-lab"
    assert body["autowrite"]["outcome"] == bl.NO_APPLICABLE_PRESET
    assert body["autowrite"]["launched"] == 0
    (pack,) = body["autowrite_packs"]
    assert pack["pack_id"] == "gen-write-x" and pack["launched"] == 1
    run = body["latest_write_run"]
    assert run["run_id"] == wrun["run_id"] and run["verify"] is True
    assert run["outcome"] == wrun["outcome"] and run["summary"] == wrun["summary"]


def test_latest_run_uses_storage_order_and_tier(tmp_path):
    svc, repo, rrun, wrun = rr._seeded_service(tmp_path)
    assert repo.latest_run(orchestration_id=OID, tier="WRITE")["run_id"] == wrun["run_id"]
    assert repo.latest_run(orchestration_id=OID, tier="READ")["run_id"] == rrun["run_id"]
    assert repo.latest_run(orchestration_id="paorch-other", tier="WRITE") is None


def test_panel_loads_write_state_on_refresh_get_only():
    root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "pentest_web")
    js = open(os.path.join(root, "bac.js"), encoding="utf-8").read()
    html = open(os.path.join(root, "bac.html"), encoding="utf-8").read()
    assert 'id="bac-write-server"' in html
    body = js[js.index("function refresh()"):]
    body = body[:body.index("function recipePreset")]
    assert "loadWriteState();" in body
    fn = js[js.index("function loadWriteState()"):]
    fn = fn[:fn.index("function loadGcd()")]
    assert "getJSON(" in fn and "postJSON(" not in fn   # opening the page stays inert
