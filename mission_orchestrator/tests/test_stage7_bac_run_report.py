"""WS-BAC-LANE acceptance — read-only run report (proses & output per tier).

Proves the panel's READ/WRITE report is a pure projection of the sealed records:
  * per-endpoint view (endpoint · metode scan · jumlah scan · status · bukti);
  * evaluations counted from the run's ``authz_record_refs`` (collapsed upserts are
    flagged, not hidden), summary consistency checked;
  * READ replay requests derived (1 GET per evaluation), WRITE left ``None``;
  * advisories (public-content FP suspect, immutable owner-ref) never change a verdict;
  * deterministic, no secret / raw body, and the API surfaces are GET-only.

Run: python3 tests/test_stage7_bac_run_report.py  (or via pytest)
"""
import json
import os
import re
import sys

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pentest_subsystem import authz_matrix_contract as amc
from pentest_subsystem import bac_lane_api as a
from pentest_subsystem.authz_matrix_repository import (AuthzMatrixRepository,
                                                       authz_matrix_sidecar_path_for)
from pentest_subsystem.bac_run_report import REPORT_SCHEMA, build_run_report
from pentest_subsystem.web_ui import WEB_ROOT

STAGE_7_BAC_RUN_REPORT_ACCEPTANCE = "apts-stage7-bac-run-report-view-acceptance-v1"

OID = "paorch-test-report"
ORIGIN = "http://127.0.0.1:3000"
U1, U2, PUB = "ident-aaaa", "ident-bbbb", "public"
LABELS = {U1: "user1", U2: "user2"}


def _crawl(iid):
    cid = amc.crawl_id(ORIGIN, iid)
    return amc.seal_crawl({"crawl_id": cid, "identity_id": iid, "target_origin": ORIGIN,
                           "entries": [{"method": "GET", "url_template": "/", "status": 200}]})


CRAWLS = {i: _crawl(i) for i in (U1, U2, PUB)}
CRAWL_REFS = {i: c["crawl_id"] for i, c in CRAWLS.items()}


def _cand(u1, u2, rel, method, tmpl, verdict, validators, mutation="M1", mutated=None,
          rollback=amc.ROLLBACK_NOT_NEEDED, source=None):
    pair = {"u1": u1, "u2": u2, "relation": rel}
    cand = {"template": tmpl, "method": method, "endpoint_template": tmpl,
            "mutation": mutation, "mutated_params": list(mutated or [])}
    core = {"candidate_id": amc.candidate_id(pair, cand), "pair": pair, "candidate": cand,
            "validators": validators, "verdict": verdict,
            "state": {"s0_digest": None, "s0b_digest": None, "s1_digest": None, "delta_fields": []},
            "params": {"theta3": 80, "theta5": 95}, "rollback_status": rollback,
            "crawl_refs": {"u1": CRAWL_REFS.get(u1), "u2": CRAWL_REFS.get(u2)},
            "parent_reference": CRAWL_REFS.get(u1)}
    if source:
        core["candidate_source"] = source
    return amc.seal_candidate(core)


_CONF = [{"id": "V1", "result": "PASS", "metric": 200}, {"id": "V3", "result": "PASS", "metric": None},
         {"id": "V4", "result": "CONFIRMED", "metric": None},
         {"id": "V5", "result": "CONFIRMED", "metric": None}]
_REF = [{"id": "V1", "result": "FAIL", "metric": 401}]


def _read_records():
    return {
        # real horizontal BOLA (both directions) + an UNAUTH refuted M2 tried 5x (collapsed)
        "basket_12": _cand(U1, U2, "BOLA", "GET", "/rest/basket/{id}", "CONFIRMED", _CONF, "M2", ["6"]),
        "basket_21": _cand(U2, U1, "BOLA", "GET", "/rest/basket/{id}", "CONFIRMED", _CONF, "M2", ["7"]),
        "basket_pub": _cand(U1, PUB, "UNAUTHENTICATED", "GET", "/rest/basket/{id}", "REFUTED", _REF, "M2", ["6"]),
        # public shared content: confirmed under BOLA AND UNAUTHENTICATED -> FP suspect
        "lang_12": _cand(U1, U2, "BOLA", "GET", "/rest/languages", "CONFIRMED", _CONF, source="ENUM"),
        "lang_pub": _cand(U1, PUB, "UNAUTHENTICATED", "GET", "/rest/languages", "CONFIRMED", _CONF,
                          source="ENUM"),
        "admin": _cand(U1, U2, "BOLA", "GET", "/rest/admin", "REFUTED", _REF),
    }


def _read_run(recs, *, reps=None, summary=None, requests=40):
    refs = []
    for k, r in recs.items():
        refs += [r["candidate_id"]] * int((reps or {}).get(k, 1))
    if summary is None:
        from collections import Counter
        cnt = Counter()
        for k, r in recs.items():
            cnt[r["verdict"].lower()] += int((reps or {}).get(k, 1))
        summary = {k: cnt.get(k, 0) for k in ("confirmed", "refuted", "indeterminate", "blocked")}
    return amc.seal_run({
        "run_id": amc.run_id(OID, ORIGIN, "READ", nonce=OID), "orchestration_id": OID,
        "target_origin": ORIGIN, "tier": "READ", "outcome": "COMPLETED",
        "pairs": [[U1, U2], [U2, U1], [U1, PUB]], "summary": summary,
        "requests_performed": requests, "failed_rule_ids": [], "authz_record_refs": refs,
        "crawl_refs": dict(sorted(CRAWL_REFS.items())),
        "semantics": {"authorization_minted": False, "loopback_enforced": True,
                      "environment": "LAB", "external_network_io_performed": True,
                      "stage": "7-BAC-LANE"},
        "seed_source": "ENUM_SURFACE", "seeded_endpoint_count": 3})


def _stored(recs, run_id):
    return {r["candidate_id"]: (run_id, r) for r in recs.values()}


def _report(recs, run, crawls_run=None):
    crawl_map = {c["crawl_id"]: (crawls_run or run["run_id"], c) for c in CRAWLS.values()}
    return build_run_report(run, _stored(recs, run["run_id"]), crawl_map, LABELS)


def _ep(rep, tmpl):
    return next(e for e in rep["endpoints"] if e["endpoint_template"] == tmpl)


# ----------------------------- READ tier view -------------------------------
def test_read_report_counts_evaluations_from_refs_and_flags_collapse():
    recs = _read_records()
    run = _read_run(recs, reps={"basket_pub": 5}, requests=50)
    rep = _report(recs, run)
    assert rep["schema_version"] == REPORT_SCHEMA and rep["projection_only"] is True
    assert rep["authorization_minted"] is False and rep["target_io_performed_by_view"] is False
    r = rep["run"]
    assert r["verify"] is True and r["evaluations"] == 10 and r["unique_candidates"] == 6
    assert r["requests_performed"] == 50 and r["summary_matches_evaluations"] is True
    basket = _ep(rep, "/rest/basket/{id}")
    assert basket["evaluations"] == 7 and basket["unique_candidates"] == 3
    assert basket["status"] == "CONFIRMED"
    assert basket["replay_requests"] == 7 and basket["replay_requests_derived"] is True
    assert "ATTEMPTS_COLLAPSED" in [x["code"] for x in basket["advisories"]]
    assert any("hanya record terakhir" in n for n in rep["integrity_notes"])
    # process strip: READ overhead = requests - evaluations
    step = next(p for p in rep["process"] if p["step"] == "Request HTTP ke target")
    assert step["status"] == "50" and "10 replay GET" in step["detail"] and "40 login" in step["detail"]


def test_scan_method_and_evidence_columns_present():
    recs = _read_records()
    rep = _report(recs, _read_run(recs))
    basket = _ep(rep, "/rest/basket/{id}")
    sm = basket["scan_method"]
    assert sm["tier"] == "READ" and sm["mutations"] == ["M2"]
    assert sm["relations"] == ["BOLA", "UNAUTHENTICATED"]
    assert sm["validator_chain"] == ["V1", "V3", "V4", "V5"]
    cell = next(c for c in basket["cells"] if c["verdict"] == "CONFIRMED")
    assert cell["record_verified"] is True and cell["record_sha256"]
    assert cell["pair"]["u1_label"] == "user1" and cell["pair"]["u2_label"] in ("user2", "user1")
    assert [v["id"] for v in cell["validators"]] == ["V1", "V3", "V4", "V5"]
    assert all(v["label"] for v in cell["validators"])


def test_public_content_fp_advisory_never_changes_verdict():
    recs = _read_records()
    rep = _report(recs, _read_run(recs))
    lang = _ep(rep, "/rest/languages")
    assert "PUBLIC_SHARED_CONTENT_SUSPECT" in [x["code"] for x in lang["advisories"]]
    assert lang["status"] == "CONFIRMED"                       # verdict untouched
    assert {c["verdict"] for c in lang["cells"]} == {"CONFIRMED"}
    assert lang["scan_method"]["candidate_sources"] == ["ENUM"]
    basket = _ep(rep, "/rest/basket/{id}")                     # UNAUTH refuted -> no FP flag
    assert "PUBLIC_SHARED_CONTENT_SUSPECT" not in [x["code"] for x in basket["advisories"]]


def test_endpoints_ordered_most_significant_first():
    recs = _read_records()
    rep = _report(recs, _read_run(recs))
    statuses = [e["status"] for e in rep["endpoints"]]
    assert statuses == sorted(statuses, key=["CONFIRMED", "INDETERMINATE", "BLOCKED", "REFUTED"].index)


def test_summary_mismatch_and_missing_records_are_reported():
    recs = _read_records()
    run = _read_run(recs, summary={"confirmed": 99, "refuted": 0, "indeterminate": 0, "blocked": 0})
    stored = _stored(recs, run["run_id"])
    stored.pop(recs["admin"]["candidate_id"])
    rep = build_run_report(run, stored, {}, LABELS)
    assert rep["run"]["summary_matches_evaluations"] is False
    assert any("tidak ditemukan" in n for n in rep["integrity_notes"])
    assert any("Ringkasan run" in n for n in rep["integrity_notes"])


def test_overwritten_crawl_and_candidate_records_are_flagged():
    recs = _read_records()
    run = _read_run(recs)
    stored = _stored(recs, run["run_id"])
    cid = recs["admin"]["candidate_id"]
    stored[cid] = ("authzrun-other", stored[cid][1])
    crawl_map = {c["crawl_id"]: ("authzrun-other", c) for c in CRAWLS.values()}
    rep = build_run_report(run, stored, crawl_map, LABELS)
    admin = _ep(rep, "/rest/admin")
    assert admin["cells"][0]["record_from_other_run"] is True
    assert "RECORD_FROM_OTHER_RUN" in [x["code"] for x in admin["advisories"]]
    assert all(p["crawl_entries"] is None and p["crawl_record_overwritten_by"] == "authzrun-other"
               for p in rep["principals"])


def test_report_is_deterministic_and_has_no_secret_or_raw_body():
    recs = _read_records()
    run = _read_run(recs, reps={"basket_pub": 3})
    a1 = json.dumps(_report(recs, run), sort_keys=True)
    a2 = json.dumps(_report(dict(reversed(list(recs.items()))), run), sort_keys=True)
    assert a1 == a2
    for banned in ("body_text", "body_json", "password", "Authorization", "token\":"):
        assert banned not in a1


# ----------------------------- WRITE tier view ------------------------------
def _write_records():
    immut = [{"id": "V1", "result": "INDETERMINATE", "metric": 400},
             {"id": "V6", "result": "INDETERMINATE", "metric": None,
              "reason": "TARGET_IMMUTABLE_OWNER_REF"}]
    return {"w12": _cand(U1, U2, "BOLA", "POST", "/api/BasketItems", "INDETERMINATE", immut),
            "w21": _cand(U2, U1, "BOLA", "POST", "/api/BasketItems", "REFUTED", _REF)}


def _write_run(recs):
    return amc.seal_run({
        "run_id": amc.run_id(OID, ORIGIN, "WRITE", nonce=OID), "orchestration_id": OID,
        "target_origin": ORIGIN, "tier": "WRITE", "outcome": "COMPLETED",
        "pairs": [[U1, U2], [U2, U1]],
        "summary": {"confirmed": 0, "refuted": 1, "indeterminate": 1, "blocked": 0},
        "requests_performed": 13, "failed_rule_ids": [],
        "authz_record_refs": [r["candidate_id"] for r in recs.values()],
        "crawl_refs": dict(sorted(CRAWL_REFS.items())),
        "semantics": {"authorization_minted": False, "loopback_enforced": True,
                      "environment": "LAB", "external_network_io_performed": True,
                      "stage": "7-BAC-LANE"}})


def test_write_report_has_no_derived_request_count_and_immutable_advisory():
    recs = _write_records()
    rep = _report(recs, _write_run(recs))
    assert rep["run"]["tier"] == "WRITE" and rep["run"]["evaluations"] == 2
    ep = _ep(rep, "/api/BasketItems")
    assert ep["status"] == "INDETERMINATE"                     # never promoted to CONFIRMED
    assert ep["replay_requests"] is None and ep["replay_requests_derived"] is False
    assert "TARGET_IMMUTABLE_OWNER_REF" in [x["code"] for x in ep["advisories"]]
    assert ep["scan_method"]["validator_chain"] == ["V1", "V6"]
    step = next(p for p in rep["process"] if p["step"] == "Seed permukaan")
    assert step["status"] == "ROOT"
    assert rep["per_endpoint_http_requests_recorded"] is False


def test_blocked_run_process_shows_gate_failure():
    run = amc.seal_run({
        "run_id": amc.run_id(OID, ORIGIN, "READ", nonce="b"), "orchestration_id": OID,
        "target_origin": ORIGIN, "tier": "READ", "outcome": "BLOCKED", "pairs": [],
        "summary": {"confirmed": 0, "refuted": 0, "indeterminate": 0, "blocked": 0},
        "requests_performed": 0, "failed_rule_ids": ["NO_ENVELOPE_NO_APPROVAL"],
        "authz_record_refs": [], "crawl_refs": {},
        "semantics": {"authorization_minted": False, "loopback_enforced": True,
                      "environment": "LAB", "external_network_io_performed": False,
                      "stage": "7-BAC-LANE"}})
    rep = build_run_report(run, {}, {}, {})
    gate = rep["process"][0]
    assert gate["status"] == "BLOCKED" and "NO_ENVELOPE_NO_APPROVAL" in gate["detail"]
    assert rep["endpoints"] == [] and rep["run"]["requests_performed"] == 0


# ----------------------------- repository + API -----------------------------
class _Headers(dict):
    def get(self, k, default=None):
        return super().get(k, default)


class _Service:
    class _R:
        def __init__(self, p):
            self.sqlite_path = str(p)

    def __init__(self, p):
        self.repository = self._R(p)


class _Handler:
    def __init__(self, service, path):
        self.service = service
        self.path = path
        self.headers = _Headers({"Host": "127.0.0.1:8790"})
        self.sent = None

    def _send_json(self, status, payload):
        self.sent = (status, payload)


def _seeded_service(tmp_path):
    svc = _Service(tmp_path / "pentest_subsystem.db")
    repo = AuthzMatrixRepository(authz_matrix_sidecar_path_for(svc.repository.sqlite_path))
    rrecs, wrecs = _read_records(), _write_records()
    rrun, wrun = _read_run(rrecs, reps={"basket_pub": 4}), _write_run(wrecs)
    for c in CRAWLS.values():
        repo.save_crawl(c, run_id=rrun["run_id"])
    for r in rrecs.values():
        repo.save_candidate(r, run_id=rrun["run_id"])
    for r in wrecs.values():
        repo.save_candidate(r, run_id=wrun["run_id"])
    repo.save_run(rrun)
    repo.save_run(wrun)
    return svc, repo, rrun, wrun


def test_repository_lookup_by_ids(tmp_path):
    _svc, repo, rrun, _w = _seeded_service(tmp_path)
    got = repo.candidates_by_ids(rrun["authz_record_refs"] + ["cand-missing"])
    assert len(got) == 6 and "cand-missing" not in got
    assert all(rid == rrun["run_id"] for rid, _rec in got.values())
    crawls = repo.crawls_by_ids(CRAWL_REFS.values())
    assert set(crawls) == set(CRAWL_REFS.values())
    assert repo.candidates_by_ids([]) == {} and repo.crawls_by_ids([None]) == {}


def test_tier_reports_api_groups_both_tiers(tmp_path):
    svc, _repo, rrun, wrun = _seeded_service(tmp_path)
    h = _Handler(svc, a.PREFIX + "/tier-reports?orchestration_id=" + OID)
    assert a.handle_get(h) is True
    status, body = h.sent
    assert status == 200 and body["projection_only"] is True and body["authorization_minted"] is False
    assert [r["run"]["run_id"] for r in body["tiers"]["READ"]] == [rrun["run_id"]]
    assert [r["run"]["run_id"] for r in body["tiers"]["WRITE"]] == [wrun["run_id"]]
    assert body["tiers"]["READ"][0]["run"]["evaluations"] == 9


def test_run_report_api_and_unknown_run_404(tmp_path):
    svc, _repo, rrun, _w = _seeded_service(tmp_path)
    h = _Handler(svc, a.PREFIX + "/run-report?run_id=" + rrun["run_id"])
    assert a.handle_get(h) is True and h.sent[0] == 200
    assert h.sent[1]["report"]["run"]["tier"] == "READ"
    h404 = _Handler(svc, a.PREFIX + "/run-report?run_id=authzrun-nope")
    assert a.handle_get(h404) is True and h404.sent[0] == 404


def test_runs_listing_adds_request_and_evaluation_counts(tmp_path):
    svc, _repo, rrun, _w = _seeded_service(tmp_path)
    h = _Handler(svc, a.PREFIX + "/runs?orchestration_id=" + OID)
    assert a.handle_get(h) is True
    run = next(r for r in h.sent[1]["runs"] if r["run_id"] == rrun["run_id"])
    assert run["requests_performed"] == 40 and run["evaluations"] == 9 and run["verify"] is True


def test_report_surfaces_are_get_only():
    for p in ("/run-report", "/tier-reports"):
        assert p in a._GET_PATHS and p not in a._POST_PATHS


def test_panel_loads_reports_read_only():
    src = (WEB_ROOT / "bac.js").read_text(encoding="utf-8")
    m = re.search(r"function loadTierReports\(\) \{(.*?)\n  \}\n", src, re.S)
    assert m, "loadTierReports harus ada"
    body = m.group(1)
    assert 'getJSON("/tier-reports' in body and "postJSON" not in body
    assert "loadTierReports();" in src
    html = (WEB_ROOT / "bac.html").read_text(encoding="utf-8")
    assert 'id="bac-tier-reports"' in html and "bac.js?v=tier-report-2" in html


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-q"]))
