"""GCD-AB acceptance — panel report (read-only) for the BAC Lane :8790 panel.

``GET /api/pentest/ui/bac/gcd?orchestration_id=`` projects the sealed axis-divergence
sweeps + V6-canary write candidates of one orchestration. Proves: the projection re-verifies
every record (a tampered record is shown as NOT valid, never silently trusted), orders the
finding first, flags only inconsistent guards, never exposes a canary VALUE, mints nothing,
and the panel page carries the section + loads it read-only.

Run: python tests/test_stage7_bac_gcd_report.py  (or via pytest --basetemp=...)
"""
import copy
import json
import os
import sys

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))
sys.path.insert(0, _HERE)

import pytest

import test_stage7_bac_gcd_e_axis_sweep as ge
import test_stage7_bac_run_report as rr
from pentest_subsystem import authz_matrix_contract as amc
from pentest_subsystem import bac_lane_api as a
from pentest_subsystem.authz_matrix_repository import (AuthzMatrixRepository,
                                                       authz_matrix_sidecar_path_for)
from pentest_subsystem.bac_gcd_report import build_gcd_report

STAGE_7_BAC_GCD_REPORT_ACCEPTANCE = "apts-stage7-bac-gcd-ab-panel-report-acceptance-v1"

dvwa_e = ge.dvwa_e
OID = "orch-gcd-e"


def _canary_cand(verdict=amc.VERDICT_CONFIRMED, rollback=amc.ROLLBACK_DONE_VERIFIED):
    core = {"candidate_id": "cand-w1", "pair": {"u1": "ident-a", "u2": "public-session",
                                                "relation": "UNAUTHENTICATED"},
            "candidate": {"template": None, "method": "POST",
                          "endpoint_template": "/dvwa/vulnerabilities/authbypass/change_user_details.php",
                          "mutation": amc.MUTATION_M1, "mutated_params": []},
            "validators": [{"id": "V1", "result": "PASS", "metric": 200},
                           {"id": "V6", "result": verdict, "metric": 2}],
            "state": {"s0_digest": "a" * 64, "s0b_digest": "a" * 64, "s1_digest": "b" * 64,
                      "delta_fields": ["first_name", "surname"]},
            "verdict": verdict,
            "params": {"theta3": 80, "theta5": 95, "tefx_version": "tefx-v1",
                       "tags_to_remove_digest": "c" * 64,
                       "canary": {"version": amc.CANARY_VERSION,
                                  "fields": ["first_name", "surname"], "digest": "d" * 64}},
            "rollback_status": rollback, "crawl_refs": {"u1": None, "u2": None},
            "parent_reference": None, "gcd": None}
    return amc.seal_candidate(core)


def test_report_projects_sweep_and_canary_writes(dvwa_e, tmp_path):
    _httpd, origin, port = dvwa_e
    rec, _repo, ids, *_ = ge._sweep(origin, port, tmp_path)
    labels = {ids["admin"]: "admin", ids["smithy"]: "smithy"}
    rep = build_gcd_report(OID, [rec], [("authzrun-w", [_canary_cand()])], labels)
    assert rep["projection_only"] and rep["authorization_minted"] is False
    assert rep["verdicts_rewritten"] is False
    sw = rep["sweeps"][0]
    assert sw["verify"] is True and sw["axis_name"] == "security_level"
    assert sw["reference_value"] == "impossible" and sw["values"] == ge.LEVELS
    assert sw["rows"][0]["class"] == amc.DIVERGENCE_BYPASS             # the finding first
    assert {r["u2"] for r in sw["rows"]} >= {"smithy", "anonim"}       # labels, not ids
    assert sw["guard_inconsistent"] and all(g["parent"] == amc.GUARD_DENY
                                            for g in sw["guard_inconsistent"])
    assert ("medium", "smithy") in {(g["value"], g["u2"]) for g in sw["guard_inconsistent"]}
    w = rep["canary_writes"][0]
    assert w["verify"] and w["verdict"] == amc.VERDICT_CONFIRMED and w["u2"] == "anonim"
    assert w["canary_fields"] == ["first_name", "surname"]
    assert rep["totals"]["canary_confirmed"] == 1 and rep["totals"]["restore_failed"] == 0
    assert rep["totals"]["bypass_divergent"] == rec["summary"][amc.DIVERGENCE_BYPASS]
    assert "d" * 64 not in json.dumps(rep)                             # no canary digest/value
    # non-canary WRITE candidates are not part of the GCD view
    plain = copy.deepcopy(_canary_cand())
    assert build_gcd_report(OID, [], [("r", [{**plain, "params": {}}])], {})["canary_writes"] == []


def test_report_flags_tampered_records_and_failed_restore(dvwa_e, tmp_path):
    _httpd, origin, port = dvwa_e
    rec, *_ = ge._sweep(origin, port, tmp_path)
    bad = copy.deepcopy(rec)
    bad["summary"][amc.DIVERGENCE_BYPASS] += 1
    cand = copy.deepcopy(_canary_cand(rollback=amc.ROLLBACK_FAILED))
    cand["verdict"] = amc.VERDICT_REFUTED                               # tampered after sealing
    rep = build_gcd_report(OID, [bad], [("authzrun-w", [cand])], {})
    assert rep["sweeps"][0]["verify"] is False
    assert rep["canary_writes"][0]["verify"] is False
    assert rep["totals"]["restore_failed"] == 1


def test_gcd_api_route_read_only(dvwa_e, tmp_path):
    _httpd, origin, port = dvwa_e
    svc = rr._Service(tmp_path / "pentest_subsystem.db")
    repo = AuthzMatrixRepository(authz_matrix_sidecar_path_for(svc.repository.sqlite_path))
    rec, *_ = ge._sweep(origin, port, tmp_path, repository=repo)
    hits = len(_httpd.hits)
    h = rr._Handler(svc, a.PREFIX + "/gcd?orchestration_id=" + OID)
    assert a.handle_get(h) is True
    status, body = h.sent
    assert status == 200 and body["sweeps"][0]["divergence_id"] == rec["divergence_id"]
    assert body["authorization_minted"] is False and body["projection_only"] is True
    assert len(_httpd.hits) == hits                                     # zero target I/O
    empty = rr._Handler(svc, a.PREFIX + "/gcd?orchestration_id=orch-none")
    assert a.handle_get(empty) is True and empty.sent[1]["sweeps"] == []
    missing = rr._Handler(svc, a.PREFIX + "/gcd")
    assert a.handle_get(missing) is True and missing.sent[0] == 400       # same as other routes


def test_panel_page_has_gcd_section_and_loads_it():
    html = open(os.path.join(rr.WEB_ROOT, "bac.html"), encoding="utf-8").read()
    js = open(os.path.join(rr.WEB_ROOT, "bac.js"), encoding="utf-8").read()
    assert 'id="bac-gcd-card"' in html and "Guard-Consistency Differential (GCD-AB)" in html
    assert 'id="bac-gcd"' in html and 'id="bac-gcd-reload"' in html
    assert 'getJSON("/gcd?orchestration_id="' in js and "loadGcd();" in js
    assert 'postJSON("/gcd' not in js                                   # read-only view


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q", "--basetemp=.pytest-tmp"]))
