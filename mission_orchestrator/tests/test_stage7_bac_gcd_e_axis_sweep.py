"""GCD-AB acceptance — fase GCD-E: configuration-axis sweep with a negative control.

DVWA's ``security_level`` (cookie ``security``) is swept low -> medium -> high -> impossible,
``impossible`` being the REFERENCE (the app's own correct implementation; McKeeman 1998
differential testing). Proves, through the real gateway against a loopback DVWA-like app
whose level comes from the ``security`` cookie:

  * one approval for the whole sweep (token consumed ONCE; replaying it -> BLOCKED with
    zero requests); every per-value run still passes the campaign's own gates; the cookie
    overlay is always cleared;
  * runs/candidates of different values never overwrite each other (axis folded into the
    run id and candidate id ONLY when an axis is given; axis-less ids unchanged);
  * the sealed AXIS_DIVERGENCE record classifies, per request × pair:
      page -> smithy: CONFIRMED at low only            -> BYPASS_DIVERGENT
      get_user_data.php -> smithy/public: low+medium   -> BYPASS_DIVERGENT
      motd.php (open to all, at every level)           -> PUBLIC_BY_DESIGN (not a bypass)
      status.php (fail envelope to everyone)           -> NO_BYPASS
    and the guard profile flags the medium-level inconsistency (parent DENY, child ALLOW);
  * sealed candidate verdicts are never rewritten; record verifies; tamper is detected;
  * fail-closed sweep gates (invalid axis, no repository, kill-switch, WRITE tier, no
    envelope/token) -> BLOCKED with zero requests;
  * lane wiring: a DVWA target runs the sweep (security_level, impossible reference,
    script_endpoints + gcd_oracle on); a non-DVWA target keeps the single campaign.

Run: python tests/test_stage7_bac_gcd_e_axis_sweep.py  (or via pytest --basetemp=...)
"""
import copy
import os
import sys
import threading
from http.server import ThreadingHTTPServer

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))
sys.path.insert(0, _HERE)

import pytest

import test_stage7_bac_gcd_c_script_graph as gc
import test_stage7_bac_gcd_d_oracle as gd
from pentest_subsystem import active_exploitation_execution as ae
from pentest_subsystem import authz_matrix_contract as amc
from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem.authz_identity_provider import PUBLIC_SESSION_REF
from pentest_subsystem.authz_matrix_repository import AuthzMatrixRepository

STAGE_7_BAC_GCD_E_ACCEPTANCE = "apts-stage7-bac-gcd-ab-e-axis-sweep-acceptance-v1"

LEVELS = ["low", "medium", "high", "impossible"]
MOTD = gc.PAGE + "motd.php"
_JS_E = gd._JS_D + b"function motd(){ fetch('motd.php'); }\n"


class _DvwaCookie(gd._DvwaD):
    """Level from the request's ``security`` cookie (DVWA semantics; default impossible)."""

    def do_GET(self):
        level = "impossible"
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == "security":
                    level = v
        self.server.level = level
        self.server.levels_seen.append(level)
        if self.path == gc.PAGE + "authbypass.js":
            self.server.hits.append(("GET", self.path))
            return self._send(200, _JS_E, "application/javascript")
        if self.path == MOTD:
            self.server.hits.append(("GET", self.path))
            return self._send(200, b'{"motd":"Welcome to the lab","build":"2026.12"}',
                              "application/json")
        return super().do_GET()


@pytest.fixture()
def dvwa_e():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _DvwaCookie)
    httpd.hits, httpd.level, httpd.levels_seen = [], "impossible", []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    yield httpd, f"http://127.0.0.1:{port}", port
    httpd.shutdown()


def _sweep(origin, port, tmp_path, *, token=True, setup=None, **over):
    idents, provider, broker, gw, ids, pairs = setup or gc._setup(origin, port)
    target = {"target_type": "URL", "target_value": origin}
    repo = over.pop("repository", AuthzMatrixRepository(tmp_path / "authz-e.sqlite3"))
    tok = gc.gr._token(broker, target) if token is True else token
    kw = dict(axis_name="security_level", values=list(LEVELS), reference_value="impossible",
              cookie_name="security", provider=provider, repository=repo,
              identities=idents, pairs=pairs, script_endpoints=True, gcd_oracle=True)
    kw.update(over)
    rec = gw.run_authz_axis_sweep("orch-gcd-e", target, approval_token=tok, **kw)
    return rec, repo, ids, (idents, provider, broker, gw, ids, pairs), tok


def _rows(rec, ids):
    out = {}
    for r in rec["rows"]:
        if r["mutation"] != amc.MUTATION_M1:
            continue
        who = "public" if r["u2"] == PUBLIC_SESSION_REF else (
            "smithy" if r["u2"] == ids["smithy"] else r["u2"])
        out[(who, r["endpoint_template"])] = r
    return out


# -- pure rule ---------------------------------------------------------------
@pytest.mark.parametrize("verdicts,want", [
    ({"low": "CONFIRMED", "impossible": "REFUTED"}, amc.DIVERGENCE_BYPASS),
    ({"low": "CONFIRMED", "impossible": "CONFIRMED"}, amc.DIVERGENCE_PUBLIC),
    ({"low": "REFUTED", "impossible": "CONFIRMED"}, amc.DIVERGENCE_PUBLIC),
    ({"low": "CONFIRMED", "impossible": None}, amc.DIVERGENCE_REF_INCONCLUSIVE),
    ({"low": "CONFIRMED", "impossible": "INDETERMINATE"}, amc.DIVERGENCE_REF_INCONCLUSIVE),
    ({"low": "REFUTED", "impossible": "REFUTED"}, amc.DIVERGENCE_NONE),
    ({"low": "INDETERMINATE", "impossible": "REFUTED"}, amc.DIVERGENCE_NONE),
])
def test_classify_divergence(verdicts, want):
    assert amc.classify_divergence(verdicts, "impossible") == want


def test_axis_less_ids_unchanged():
    pair = {"u1": "a", "u2": "b", "relation": "BFLA"}
    cand = {"method": "GET", "endpoint_template": "/x", "mutation": "M1", "mutated_params": []}
    assert amc.candidate_id(pair, cand) == amc.candidate_id(pair, cand, None)
    assert amc.candidate_id(pair, cand, {"name": "security_level", "value": "low"}) != \
        amc.candidate_id(pair, cand, {"name": "security_level", "value": "high"})


# -- sweep E2E ---------------------------------------------------------------
def test_sweep_divergence_matches_dvwa_ground_truth(dvwa_e, tmp_path):
    httpd, origin, port = dvwa_e
    rec, repo, ids, (_i, provider, broker, _g, _ids, _p), tok = _sweep(origin, port, tmp_path)
    assert rec["outcome"] == amc.SWEEP_COMPLETED and amc.verify_axis_divergence(rec)
    assert rec["authorization_basis"] == amc.AUTH_BASIS_APPROVAL
    assert rec["values"] == LEVELS and set(rec["runs"]) == set(LEVELS)
    assert len(set(rec["runs"].values())) == 4                      # no run overwrote another
    assert set(httpd.levels_seen) == set(LEVELS)
    assert provider._cookie_overlay == {}                           # overlay always cleared
    r = _rows(rec, ids)
    page, api = r[("smithy", gc.PAGE)], r[("smithy", gc.API_GET)]
    assert page["verdicts"] == {"low": "CONFIRMED", "medium": "REFUTED", "high": "REFUTED",
                                "impossible": "REFUTED"}
    assert page["class"] == amc.DIVERGENCE_BYPASS
    assert api["verdicts"] == {"low": "CONFIRMED", "medium": "CONFIRMED", "high": "REFUTED",
                               "impossible": "REFUTED"}
    assert api["class"] == amc.DIVERGENCE_BYPASS
    assert r[("public", gc.API_GET)]["class"] == amc.DIVERGENCE_BYPASS
    assert r[("public", gc.PAGE)]["class"] == amc.DIVERGENCE_NONE    # 302 -> login everywhere
    assert r[("smithy", MOTD)]["class"] == amc.DIVERGENCE_PUBLIC     # negative control works
    assert r[("smithy", gd.STATUS_API)]["class"] == amc.DIVERGENCE_NONE
    # guard inconsistency exactly at medium (parent 403, child open) for smithy
    inc = {(g["value"], g["u2"]) for g in rec["guard_profiles"] if g["inconsistent"]}
    assert ("medium", ids["smithy"]) in inc
    assert not any(v in ("low", "high", "impossible") and u == ids["smithy"] for v, u in inc)
    med = next(g for g in rec["guard_profiles"]
               if g["value"] == "medium" and g["u2"] == ids["smithy"])
    assert med["guard_profile"]["parent"] == amc.GUARD_DENY
    assert med["guard_profile"]["children"][amc.child_key("GET", gc.API_GET)] == amc.GUARD_ALLOW
    assert med["guard_profile"]["children"][amc.child_key("POST", gc.API_POST)] == amc.GUARD_UNOBSERVED
    assert rec["summary"][amc.DIVERGENCE_BYPASS] >= 3 and rec["summary"]["guard_inconsistent"] >= 1
    # per-value candidates all present and sealed with params.axis; verdicts never rewritten
    for v, rid in rec["runs"].items():
        cands = repo.candidates_for(rid)
        assert cands and all(c["params"]["axis"] == {"name": "security_level", "value": v}
                             and amc.verify_candidate(c) for c in cands)
        run = repo.get_run(rid)
        assert ae.verify_ae_authz_run(run)
    motd_low = [c for c in repo.candidates_for(rec["runs"]["low"])
                if c["candidate"]["endpoint_template"] == MOTD
                and c["pair"]["u2"] == ids["smithy"]]
    assert motd_low and motd_low[0]["verdict"] == amc.VERDICT_CONFIRMED  # untouched
    assert repo.axis_divergences("orch-gcd-e") == [rec]
    assert not any(m == "POST" for m, _ in httpd.hits)
    # tamper detection
    bad = copy.deepcopy(rec)
    bad["rows"][0]["class"] = amc.DIVERGENCE_PUBLIC if bad["rows"][0]["class"] != \
        amc.DIVERGENCE_PUBLIC else amc.DIVERGENCE_NONE
    assert not amc.verify_axis_divergence(bad)
    # one approval for the whole sweep: replaying the consumed token is BLOCKED, zero I/O
    before = len(httpd.hits)
    again, *_ = _sweep(origin, port, tmp_path / "again", token=tok,
                       setup=(_i, provider, broker, _g, _ids, _p))
    assert again["outcome"] == amc.SWEEP_BLOCKED and again["runs"] == {}
    assert any(f.startswith("APPROVAL_INVALID") for f in again["failed_rule_ids"])
    assert len(httpd.hits) == before


def test_sweep_is_deterministic(dvwa_e, tmp_path):
    httpd, origin, port = dvwa_e
    a, *_ = _sweep(origin, port, tmp_path / "a")
    b, *_ = _sweep(origin, port, tmp_path / "b")
    assert a["rows"] == b["rows"] and a["guard_profiles"] == b["guard_profiles"]
    assert a["integrity"] == b["integrity"]


@pytest.mark.parametrize("over,rule", [
    ({"values": ["low", "Bad Value"]}, "AXIS_INVALID"),
    ({"reference_value": "ultra"}, "AXIS_INVALID"),
    ({"values": ["low", "low"]}, "AXIS_INVALID"),
    ({"cookie_name": "sec;urity"}, "AXIS_COOKIE_INVALID"),
    ({"repository": None}, "REPOSITORY_REQUIRED"),
    ({"tier": "WRITE"}, "SWEEP_READ_TIER_ONLY"),
])
def test_sweep_gates_block_with_zero_requests(dvwa_e, tmp_path, over, rule):
    httpd, origin, port = dvwa_e
    rec, *_ = _sweep(origin, port, tmp_path, **over)
    assert rec["outcome"] == amc.SWEEP_BLOCKED and rule in rec["failed_rule_ids"]
    assert rec["runs"] == {} and httpd.hits == []
    assert amc.verify_axis_divergence(rec)


def test_sweep_blocked_without_envelope_or_token_and_on_kill_switch(dvwa_e, tmp_path):
    httpd, origin, port = dvwa_e
    rec, *_ = _sweep(origin, port, tmp_path / "n", token=None)
    assert rec["outcome"] == amc.SWEEP_BLOCKED
    assert "NO_ENVELOPE_NO_APPROVAL" in rec["failed_rule_ids"]
    setup = gc._setup(origin, port)
    setup[3]._halted = True
    rec2, *_ = _sweep(origin, port, tmp_path / "k", setup=setup)
    assert rec2["outcome"] == amc.SWEEP_BLOCKED and "KILL_SWITCH" in rec2["failed_rule_ids"]
    assert httpd.hits == []


# -- lane wiring -------------------------------------------------------------
def _lane_idents(login_url):
    return [{"identity_id": f"ident-{i}", "label": f"u{i}", "role_rank": i,
             "auth_recipe": {"login_url": login_url}} for i in range(2)]


@pytest.fixture()
def _no_chain(monkeypatch):
    for name in ("maybe_server_auto_write", "maybe_server_auto_csrf", "maybe_server_auto_ssrf"):
        monkeypatch.setattr(bl, name, lambda *a, **k: None)
    bl._INFLIGHT.clear()
    yield
    bl._INFLIGHT.clear()
    bl._GATEWAYS.clear()


class _Svc:
    def __init__(self, path):
        self.repository = type("R", (), {"sqlite_path": str(path)})()


def test_lane_dvwa_runs_axis_sweep(tmp_path, _no_chain):
    calls = {}

    def _fake_sweep(oid, target, **kw):
        calls.update(kw)
        return {"outcome": "COMPLETED", "runs": {"impossible": "authzrun-ref"},
                "divergence_id": "axdiv-x", "summary": {"BYPASS_DIVERGENT": 3}}

    def _no_campaign(*a, **k):
        raise AssertionError("single campaign must not run for DVWA")

    inputs = {"mission_id": "m-e", "orchestration_id": "oid-e",
              "target": {"target_type": "URL", "target_value": "http://127.0.0.1:80/dvwa"},
              "enum_output": {}}
    out = bl.run_lane_worker(_Svc(tmp_path / "pentest_subsystem.db"), "oid-e", inputs,
                             _lane_idents("http://127.0.0.1:80/dvwa/login.php"),
                             vault=object(), run_campaign=_no_campaign, run_sweep=_fake_sweep,
                             approval_token="appr-e")
    assert out.get("error") is None, out
    assert out["status"] == "COMPLETED" and out["axis_divergence"] == "axdiv-x"
    assert calls["axis_name"] == "security_level" and calls["cookie_name"] == "security"
    assert calls["values"] == LEVELS and calls["reference_value"] == "impossible"
    assert calls["script_endpoints"] is True and calls["gcd_oracle"] is True
    assert calls["approval_token"] == "appr-e" and calls["envelope_in"] is False


def test_lane_non_dvwa_keeps_single_campaign(tmp_path, _no_chain):
    seen = {}

    def _campaign(oid, target, **kw):
        seen.update(kw)
        return {"outcome": "COMPLETED", "run_id": "authzrun-1"}

    def _no_sweep(*a, **k):
        raise AssertionError("no axis sweep for an unrecognised target")

    inputs = {"mission_id": "m-e", "orchestration_id": "oid-j",
              "target": {"target_type": "URL", "target_value": "http://127.0.0.1:3000"},
              "enum_output": {}}
    out = bl.run_lane_worker(_Svc(tmp_path / "pentest_subsystem.db"), "oid-j", inputs,
                             _lane_idents("http://127.0.0.1:3000/rest/user/login"),
                             vault=object(), run_campaign=_campaign, run_sweep=_no_sweep,
                             approval_token="appr-j")
    assert out.get("error") is None, out
    assert out["status"] == "COMPLETED" and "axis_divergence" not in out
    assert seen["tier"] == "READ" and seen["script_endpoints"] is True
    assert "axis" not in seen


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q", "--basetemp=.pytest-tmp"]))
