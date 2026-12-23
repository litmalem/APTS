"""WS-BAC-LANE acceptance — run report Fase 2: per-attempt accounting (authz-run v3).

Proves, against a real loopback HTTP target through the gateway:
  * every evaluation is a sealed ATTEMPT (``apts-bac-attempt-v1``) — repeated evaluations
    of one candidate_id are NOT collapsed (the candidate table still is, by design);
  * the request accounting is exact: ``requests_performed`` == HTTP hits seen by the
    target, ``requests_by_phase`` sums to it, ``evaluation`` == sum of attempt requests,
    budget-blocked attempts cost 0;
  * the run (``apts-stage7-ae-authz-run-v3``) seals ``attempt_refs`` + ``attempts_digest``
    (tamper-evident chain); v1/v2 seals stay byte-identical (explicit version bump);
  * crawl records are kept per run; a re-run of the same deterministic run id supersedes
    its own attempts (no stale rows);
  * the run report uses the attempts (RECORDED) and flags a broken chain.

Run: python3 tests/test_stage7_bac_run_attempts.py  (or via pytest)
"""
import collections
import json
import os
import sys
import threading
from http.server import ThreadingHTTPServer

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))
sys.path.insert(0, _HERE)

import pytest

import test_stage7_bac_enum_seeded_crawl as esc
import test_stage7_bac_gateway_read as gr
from pentest_subsystem import active_exploitation_execution as ae
from pentest_subsystem import authz_matrix_contract as amc
from pentest_subsystem import bac_lane_api as api
from pentest_subsystem.authz_matrix_repository import (AuthzMatrixRepository,
                                                       authz_matrix_sidecar_path_for)
from pentest_subsystem.bac_run_report import build_run_report

STAGE_7_BAC_RUN_ATTEMPTS_ACCEPTANCE = "apts-stage7-bac-run-attempts-v3-acceptance-v1"

app = gr.app  # re-export the gateway-read loopback fixture


class _MultiIdHandler(esc._M2Handler):
    """M2 target whose whoami exposes 3 numeric ids per principal, so the gateway's M2
    swap tries several victim ids for the SAME candidate_id (the Juice collapse case)."""

    def do_GET(self):
        if self.path == "/rest/user/whoami":
            self.server.hits.append(self.path)
            uid = self._uid()
            body = ({"user": {"id": int(uid)},
                     "orders": [{"id": int(uid) + 10}, {"id": int(uid) + 20}]} if uid else {})
            return self._ok(json.dumps(body).encode(), "application/json")
        return super().do_GET()


def _serve(handler):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.hits = []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    return httpd, f"http://127.0.0.1:{port}", port


@pytest.fixture()
def multi_app():
    srv = _serve(_MultiIdHandler)
    yield srv
    srv[0].shutdown()


@pytest.fixture()
def m2_app():
    srv = _serve(esc._M2Handler)
    yield srv
    srv[0].shutdown()


def _m2(app_, tmp_path):
    httpd, run, cands = esc._run_m2(app_, probe=True, tmp_path=tmp_path)
    repo = AuthzMatrixRepository(tmp_path / "dmi.db")
    return httpd, run, cands, repo, repo.attempts_for(run["run_id"])


# ----------------------------- contract --------------------------------------
def _att_core(run_id="authzrun-x", seq=0, **over):
    core = {"attempt_id": amc.attempt_id(run_id, seq), "run_id": run_id, "seq": seq,
            "candidate_id": "cand-1", "parent_reference": "sha-c",
            "pair": {"u1": "a", "u2": "b", "relation": "BOLA"},
            "candidate": {"template": "/x/{id}", "method": "GET", "endpoint_template": "/x/{id}",
                          "mutation": "M2", "mutated_params": ["4"]},
            "target_digest": amc.target_digest("GET", "http://127.0.0.1/x/7"),
            "verdict": "REFUTED", "validators": [{"id": "V1", "result": "FAIL", "metric": 403}],
            "rollback_status": "NOT_NEEDED", "delta_fields": [], "requests_performed": 1}
    core.update(over)
    return core


def _run_core(**over):
    core = {"run_id": "authzrun-x", "orchestration_id": "o", "target_origin": "http://127.0.0.1:1",
            "tier": "READ", "outcome": "COMPLETED", "pairs": [], "summary": {},
            "requests_performed": 5, "failed_rule_ids": [], "authz_record_refs": [],
            "crawl_refs": {}, "semantics": {}}
    core.update(over)
    return core


def _v3_fields(attempts, phases=None):
    return {"attempt_refs": [a["attempt_id"] for a in attempts],
            "attempts_digest": amc.attempts_digest(attempts),
            "requests_by_phase": phases or {"discovery": 0, "login_crawl": 4, "object_probe": 0,
                                            "evaluation": 1, "other": 0}}


def test_attempt_seal_verify_and_tamper():
    a = amc.seal_attempt(_att_core())
    assert a["schema_version"] == amc.ATTEMPT_SCHEMA and amc.verify_attempt(a)
    t = dict(a); t["requests_performed"] = 0
    assert not amc.verify_attempt(t)
    for bad in ({"attempt_id": "attempt-forged"}, {"requests_performed": -1},
                {"requests_performed": True}, {"verdict": "EXPLOITED"}, {"seq": -1},
                {"candidate_source": "BOGUS"}):
        with pytest.raises(amc.AuthzMatrixError):
            amc.seal_attempt(_att_core(**bad))


def test_run_v3_schema_and_v1_v2_byte_identical():
    a = amc.seal_attempt(_att_core())
    v3 = amc.seal_run(_run_core(**_v3_fields([a])))
    assert v3["schema_version"] == amc.RUN_SCHEMA_V3 and amc.verify_run(v3)
    v3s = amc.seal_run(_run_core(seed_source=amc.SEED_SOURCE_ENUM, seeded_endpoint_count=2,
                                 **_v3_fields([a])))
    assert v3s["schema_version"] == amc.RUN_SCHEMA_V3 and v3s["seed_source"] == amc.SEED_SOURCE_ENUM
    # no attempt fields -> unchanged v1 / v2 seals (non-regression of every stored record)
    v1 = amc.seal_run(_run_core())
    v2 = amc.seal_run(_run_core(seed_source=amc.SEED_SOURCE_ENUM, seeded_endpoint_count=2))
    assert v1["schema_version"] == amc.RUN_SCHEMA and "attempt_refs" not in v1
    assert v2["schema_version"] == amc.RUN_SCHEMA_V2 and amc.verify_run(v1) and amc.verify_run(v2)


def test_run_v3_rejects_inconsistent_accounting():
    a = amc.seal_attempt(_att_core())
    good = _v3_fields([a])
    with pytest.raises(amc.AuthzMatrixError):   # phases don't sum to requests_performed
        amc.seal_run(_run_core(**dict(good, requests_by_phase=dict(good["requests_by_phase"],
                                                                   evaluation=9))))
    with pytest.raises(amc.AuthzMatrixError):   # a phase missing
        amc.seal_run(_run_core(**dict(good, requests_by_phase={"evaluation": 5})))
    with pytest.raises(amc.AuthzMatrixError):   # duplicate attempt ref
        amc.seal_run(_run_core(**dict(good, attempt_refs=[a["attempt_id"]] * 2)))
    v3 = amc.seal_run(_run_core(**good))
    t = dict(v3); t["attempts_digest"] = "0" * 64
    assert not amc.verify_run(t)


def test_attempts_digest_detects_swapped_record():
    a0 = amc.seal_attempt(_att_core(seq=0))
    a1 = amc.seal_attempt(_att_core(seq=1, verdict="CONFIRMED"))
    a1b = amc.seal_attempt(_att_core(seq=1, verdict="REFUTED"))
    assert amc.attempts_digest([a0, a1]) != amc.attempts_digest([a0, a1b])
    assert amc.attempts_digest([a0, a1]) != amc.attempts_digest([a1, a0])


# ----------------------------- gateway (real loopback target) ----------------
def test_gateway_accounting_matches_target_hits(m2_app, tmp_path):
    httpd, run, _c, repo, atts = _m2(m2_app, tmp_path)
    assert run["schema_version"] == amc.RUN_SCHEMA_V3 and ae.verify_ae_authz_run(run)
    phases = run["requests_by_phase"]
    assert set(phases) == set(amc.REQUEST_PHASES)
    assert sum(phases.values()) == run["requests_performed"] == len(httpd.hits)
    assert phases["evaluation"] == sum(a["requests_performed"] for a in atts)
    assert phases["discovery"] >= 1 and phases["object_probe"] >= 1 and phases["login_crawl"] >= 1
    assert [a["attempt_id"] for a in atts] == run["attempt_refs"]
    assert [a["candidate_id"] for a in atts] == run["authz_record_refs"]
    assert amc.attempts_digest(atts) == run["attempts_digest"]
    assert all(amc.verify_attempt(a) for a in atts)
    assert run["semantics"]["authorization_minted"] is False


def test_repeated_evaluations_are_kept_as_separate_attempts(multi_app, tmp_path):
    httpd, run, cands, repo, atts = _m2(multi_app, tmp_path)
    refs = collections.Counter(run["authz_record_refs"])
    assert any(n > 1 for n in refs.values()), "fixture must repeat a candidate_id"
    assert len(cands) == len(refs) < len(atts) == len(run["authz_record_refs"])  # table collapses
    per_cand = collections.Counter(a["candidate_id"] for a in atts)
    assert per_cand == refs                                  # every evaluation preserved
    dup = next(c for c, n in refs.items() if n > 1)
    digests = {a["target_digest"] for a in atts if a["candidate_id"] == dup}
    assert len(digests) == refs[dup]                         # distinct concrete targets
    assert sum(a["requests_performed"] for a in atts) == run["requests_by_phase"]["evaluation"]
    assert run["requests_performed"] == len(httpd.hits)
    summary_total = sum(run["summary"].values())
    assert summary_total == len(atts)
    assert collections.Counter(a["verdict"].lower() for a in atts) == collections.Counter(
        {k: v for k, v in run["summary"].items() if v})


def test_budget_blocked_attempts_cost_zero(app, tmp_path):
    full, _ = gr._run_full(app, tmp_path / "full")
    crawl_cost = full["requests_performed"] - full["requests_by_phase"]["evaluation"]
    run, _c = gr._run_full(app, tmp_path / "cut", budget={"total": crawl_cost + 1})
    atts = AuthzMatrixRepository(tmp_path / "cut" / "dmi.db").attempts_for(run["run_id"])
    blocked = [a for a in atts if a["verdict"] == "BLOCKED"]
    assert blocked and all(a["requests_performed"] == 0 for a in blocked)
    assert sum(run["requests_by_phase"].values()) == run["requests_performed"] <= crawl_cost + 1
    assert ae.verify_ae_authz_run(run)


def test_blocked_gate_run_has_no_attempts_and_stays_v1(app, tmp_path):
    httpd, origin, port = app
    _v, idents, provider, _broker, gw = gr._setup(origin, port)
    repo = AuthzMatrixRepository(tmp_path / "dmi.db")
    run = gw.run_authz_matrix_campaign("orch-b", {"target_type": "URL", "target_value": origin},
                                       identities=idents, pairs=gr._pairs(idents),
                                       provider=provider, repository=repo)  # no envelope/L3
    assert run["outcome"] == "BLOCKED" and run["requests_performed"] == 0
    assert run["schema_version"] == amc.RUN_SCHEMA and "attempt_refs" not in run
    assert repo.attempts_for(run["run_id"]) == []


def test_rerun_supersedes_own_attempts_and_keeps_crawls_per_run(m2_app, tmp_path):
    _h, run1, _c, repo, atts1 = _m2(m2_app, tmp_path)
    _h, run2, _c, repo, atts2 = _m2(m2_app, tmp_path)
    assert run1["run_id"] == run2["run_id"]                  # deterministic run id
    assert len(repo.attempts_for(run2["run_id"])) == len(run2["attempt_refs"])  # no stale rows
    crawls = repo.crawls_for_run(run2["run_id"])
    assert set(crawls) == set(run2["crawl_refs"].values())
    assert all(amc.verify_crawl(c) for c in crawls.values())


def test_save_attempts_rejects_foreign_or_unsealed(tmp_path):
    repo = AuthzMatrixRepository(tmp_path / "dmi.db")
    a = amc.seal_attempt(_att_core(run_id="authzrun-x"))
    with pytest.raises(ValueError):
        repo.save_attempts("authzrun-other", [a])
    t = dict(a); t["verdict"] = "CONFIRMED"
    with pytest.raises(ValueError):
        repo.save_attempts("authzrun-x", [t])
    assert repo.attempts_for("authzrun-x") == []             # all-or-nothing


# ----------------------------- report + API on v3 ----------------------------
def _report_for(repo, run):
    crawls = {cid: (run["run_id"], rec) for cid, rec in repo.crawls_for_run(run["run_id"]).items()}
    return build_run_report(run, repo.candidates_by_ids(run["authz_record_refs"]), crawls, {},
                            attempts=repo.attempts_for(run["run_id"]))


def test_report_uses_recorded_attempts(multi_app, tmp_path):
    _h, run, _c, repo, atts = _m2(multi_app, tmp_path)
    rep = _report_for(repo, run)
    r = rep["run"]
    assert r["accounting"] == "RECORDED" and r["attempts_verified"] is True
    assert rep["per_endpoint_http_requests_recorded"] is True
    assert sum(e["http_requests"] for e in rep["endpoints"]) == run["requests_by_phase"]["evaluation"]
    assert all(e["http_requests_source"] == "RECORDED" for e in rep["endpoints"])
    assert sum(sum(e["verdicts"].values()) for e in rep["endpoints"]) == len(atts)
    assert not any(c["attempts_collapsed"] for e in rep["endpoints"] for c in e["cells"])
    assert "ATTEMPTS_COLLAPSED" not in {x["code"] for e in rep["endpoints"] for x in e["advisories"]}
    cell = next(c for e in rep["endpoints"] for c in e["cells"] if c["evaluations"] > 1)
    assert len(cell["attempts"]) == cell["evaluations"]
    assert all(x["record_verified"] for x in cell["attempts"])
    assert all(p["crawl_entries"] is not None for p in rep["principals"])
    step = next(p for p in rep["process"] if p["step"] == "Request HTTP ke target")
    assert step["detail"].startswith("tercatat:")
    blob = json.dumps(rep)
    assert "SESS-ALICE-M2" not in blob and "SESS-BOB-M2" not in blob


def test_report_flags_broken_attempt_chain(m2_app, tmp_path):
    _h, run, _c, repo, atts = _m2(m2_app, tmp_path)
    tampered = [dict(a) for a in atts]
    tampered[0]["requests_performed"] += 5
    rep = build_run_report(run, repo.candidates_by_ids(run["authz_record_refs"]), {}, {},
                           attempts=tampered)
    assert rep["run"]["accounting"] == "RECORDED_UNVERIFIED"
    assert rep["per_endpoint_http_requests_recorded"] is False
    assert any("verifikasi segel" in n or "attempts_digest" in n for n in rep["integrity_notes"])
    rep2 = build_run_report(run, repo.candidates_by_ids(run["authz_record_refs"]), {}, {},
                            attempts=[])
    assert rep2["run"]["accounting"] == "LEGACY"
    assert any("record attempt tidak ditemukan" in n for n in rep2["integrity_notes"])


class _Svc:
    class _R:
        def __init__(self, p):
            self.sqlite_path = str(p)

    def __init__(self, p):
        self.repository = self._R(p)


class _H:
    def __init__(self, svc, path):
        self.service, self.path, self.sent = svc, path, None
        self.headers = {"Host": "127.0.0.1:8790"}

    def _send_json(self, status, payload):
        self.sent = (status, payload)


def test_api_tier_reports_on_v3_run(m2_app, tmp_path):
    httpd, origin, port = m2_app
    idents, provider, gw = esc._setup_m2(origin, port)
    svc = _Svc(tmp_path / "pentest_subsystem.db")
    repo = AuthzMatrixRepository(authz_matrix_sidecar_path_for(svc.repository.sqlite_path))
    run = gw.run_authz_matrix_campaign("orch-api", {"target_type": "URL", "target_value": origin},
                                       identities=idents, pairs=esc._pairs_m2(idents),
                                       provider=provider, envelope_in=True, discover_surface=True,
                                       probe_object_ids=True, repository=repo)
    h = _H(svc, api.PREFIX + "/tier-reports?orchestration_id=orch-api")
    assert api.handle_get(h) is True and h.sent[0] == 200
    rep = h.sent[1]["tiers"]["READ"][0]
    assert rep["run"]["run_id"] == run["run_id"] and rep["run"]["accounting"] == "RECORDED"
    assert rep["run"]["requests_by_phase"] == run["requests_by_phase"]


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
