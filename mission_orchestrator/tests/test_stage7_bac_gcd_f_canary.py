"""GCD-AB acceptance — fase GCD-F: V6-canary for a JS-extracted write (DVWA authbypass).

A ``{"result":"ok"}`` from ``change_user_details.php`` is NOT proof. With a per-action L3
approval the attacker principal writes a DETERMINISTIC alphanumeric canary
(``apts<8 hex>`` = f(run_id, candidate_id, field), gcd-canary-v2) into the RoE-designated victim row; the
OWNER re-reads it through ``get_user_data.php``. Proves, through the real lane + gateway
against a loopback DVWA-like app:

  * CONFIRMED only when the owner sees exactly the canary; the sent body carried the canary
    (never the plan-time markers); the record is candidate v3 with ``params.canary`` (field
    names + digest only); the victim row is restored and the restore is verified;
  * ack without an owner-visible change -> INDETERMINATE (ACK_WITHOUT_STATE_DELTA);
    a structured denial (``{"result":"fail","error":"Access denied"}``) -> REFUTED (V3);
  * canary already present before the write (leftover) -> INDETERMINATE with ZERO writes;
  * a non-alphanumeric payload (e.g. an SQL metachar in the id) -> BLOCKED PAYLOAD_NOT_ALNUM
    with ZERO writes and the L3 token NOT consumed;
  * a restore that does not land -> ROLLBACK_FAILED and the gateway kill-switch is raised;
  * the generic seed derived from the jsx-v1 endpoints (POST change_user_details + sibling GET
    get_user_data) equals the hand-written preset's shape and runs to the same verdict;
    ambiguous shapes are skipped, never guessed.

Run: python tests/test_stage7_bac_gcd_f_canary.py  (or via pytest --basetemp=...)
"""
import json
import os
import re
import sys

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))
sys.path.insert(0, _HERE)

import pytest

import test_stage7_bac_write_dvwa as wd
from pentest_subsystem import authz_matrix_contract as amc
from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import bac_write_spec_catalog as wsc
from pentest_subsystem.authz_matrix_repository import (
    AuthzMatrixRepository, authz_matrix_sidecar_path_for)

STAGE_7_BAC_GCD_F_ACCEPTANCE = "apts-stage7-bac-gcd-ab-f-v6-canary-acceptance-v1"

OID = "paorch-" + "f" * 48
CANARY_RE = re.compile(r"^apts[0-9a-f]{8}$")
PAGE = "/dvwa/vulnerabilities/authbypass/"
GET_T = PAGE + "get_user_data.php"
POST_T = PAGE + "change_user_details.php"
JS_T = PAGE + "authbypass.js"


def _ep(method, tmpl, keys=(), ctype=None, script=JS_T):
    return {"parent_template": PAGE, "script_template": script, "method": method,
            "url_template": tmpl, "content_type": ctype, "body_keys": list(keys),
            "extractor_version": "jsx-v1"}


JSX_EPS = [_ep("GET", GET_T), _ep("POST", POST_T, ["first_name", "id", "surname"],
                                  "application/json")]
OBSERVED = {GET_T: wsc.response_field_names(["user_id:1", "first_name:admin",
                                             "surname:admin", "user_id:2"])}


# -- pure contract / derivation ---------------------------------------------
def test_canary_value_deterministic_alnum():
    a = amc.canary_value("authzrun-x", "cand-1", "first_name")
    assert CANARY_RE.match(a) and a == amc.canary_value("authzrun-x", "cand-1", "first_name")
    assert a != amc.canary_value("authzrun-y", "cand-1", "first_name")
    assert a != amc.canary_value("authzrun-x", "cand-1", "surname")


@pytest.mark.parametrize("v,ok", [(1, True), ("1", True), ("aptsab12", True), (True, True),
                                  ("1'", False), ("a b", False), ("<x>", False), ("", False),
                                  ({"a": 1}, False), (None, False), ("x" * 65, False)])
def test_alnum_payload(v, ok):
    assert amc.alnum_payload_ok(v) is ok


def test_params_canary_only_v3_and_validated():
    blk = {"version": amc.CANARY_VERSION, "fields": ["first_name", "surname"], "digest": "a" * 64}
    amc.check_canary(blk)
    for bad in ({**blk, "fields": ["surname", "first_name"]}, {**blk, "fields": []},
                {**blk, "digest": "x"}, {**blk, "version": "v0"}, {"fields": ["a"]}):
        with pytest.raises(amc.AuthzMatrixError):
            amc.check_canary(bad)
    core = {"candidate_id": "cand-x", "pair": {"u1": "a", "u2": "b", "relation": "BOLA"},
            "candidate": {"template": None, "method": "POST", "endpoint_template": POST_T,
                          "mutation": amc.MUTATION_M1, "mutated_params": []},
            "validators": [], "state": {"s0_digest": None, "s0b_digest": None,
                                        "s1_digest": None, "delta_fields": []},
            "verdict": amc.VERDICT_BLOCKED, "params": {"canary": blk},
            "rollback_status": amc.ROLLBACK_NOT_NEEDED, "crawl_refs": {"u1": None, "u2": None},
            "parent_reference": None}
    with pytest.raises(amc.AuthzMatrixError):
        amc.seal_candidate(core)                                  # v1/v2 never carry canary
    rec = amc.seal_candidate({**core, "gcd": None})
    assert rec["schema_version"] == amc.CANDIDATE_SCHEMA_V3 and amc.verify_candidate(rec)


def test_seed_from_jsx_matches_hand_written_preset():
    seeds = wsc.seed_from_script_endpoints(JSX_EPS, OBSERVED, victim_ref=1,
                                           cookie_overlay={"security": "low"})
    assert len(seeds) == 1
    derived = wsc.build_spec(wsc.resolve_params(seeds[0]))
    preset = wsc.build_spec(wsc.resolve_params({"preset": "dvwa_authbypass_details"}))
    assert derived["write"]["path"] == preset["write"]["path"]
    assert derived["write"]["owner_ref_field"] == "id"
    assert derived["observe"] == preset["observe"]                # incl. key_field + canary
    assert derived["rollback"]["body_template"] == preset["rollback"]["body_template"]
    assert wsc.cookie_overlay(wsc.resolve_params(seeds[0])) == {"security": "low"}
    assert wsc.preset_applicable("script_write_canary", "dvwa")
    assert not wsc.preset_applicable("script_write_canary", None)


@pytest.mark.parametrize("eps,obs,victim", [
    ([_ep("GET", GET_T), _ep("POST", POST_T, ["id", "user_id", "surname"], "application/json")],
     OBSERVED, 1),                                                # two id-like fields
    ([_ep("GET", GET_T), _ep("POST", POST_T, ["first_name", "id", "surname"], None)],
     OBSERVED, 1),                                                # not a JSON write
    (JSX_EPS, {GET_T: ["first_name", "user_id"]}, 1),             # surname not observable
    (JSX_EPS, {GET_T: ["first_name", "surname"]}, 1),             # no key field
    ([_ep("GET", GET_T, script=PAGE + "other.js"),
      _ep("POST", POST_T, ["first_name", "id", "surname"], "application/json")], OBSERVED, 1),
    (JSX_EPS, OBSERVED, "1' OR '1"),                              # victim ref not alnum
    (JSX_EPS, OBSERVED, None),                                    # RoE named no victim
])
def test_seed_derivation_skips_ambiguous_shapes(eps, obs, victim):
    assert wsc.seed_from_script_endpoints(eps, obs, victim_ref=victim) == []


# -- E2E through lane + gateway --------------------------------------------
class _Run:
    def __init__(self, tmp_path, monkeypatch, *, mode="vuln"):
        self.httpd, origin, port = wd._app()
        self.httpd.mode = mode
        self.httpd.posts = []
        self._wrap(self.httpd)
        campaign = origin + "/dvwa"
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: wd._roe(port))
        monkeypatch.setattr(bl, "_online_loop_active", lambda *a, **k: False)
        monkeypatch.setattr(bl, "_resolve_campaign_target",
                            lambda *a, **k: {"target_type": "URL", "target_value": campaign})
        monkeypatch.setattr(bl, "maybe_server_auto_csrf", lambda *a, **k: None)
        monkeypatch.setattr(bl, "maybe_server_auto_ssrf", lambda *a, **k: None)
        self.svc = wd._Service(tmp_path / "mission.db")
        self.idents, vault = wd._idents_vault(origin)
        monkeypatch.setattr(bl, "default_vault", lambda: vault)
        monkeypatch.setattr(bl, "_authenticated_identities", lambda *a, **k: list(self.idents))
        self.target = {"target_type": "URL", "target_value": campaign}

    @staticmethod
    def _wrap(httpd):
        """Behaviour variants on top of the shared fake DVWA, selected by ``httpd.mode``."""
        handler = httpd.RequestHandlerClass
        orig_post = handler.do_POST

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            if path.endswith("change_user_details.php"):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n).decode() if n else ""
                body = json.loads(raw or "{}")
                self.server.posts.append(body)
                mode = self.server.mode
                restore = not str(body.get("first_name", "")).startswith("apts")
                if mode == "ack_only" or (mode == "no_restore" and restore):
                    return self._send(200, json.dumps({"result": "ok"}).encode())
                if mode == "deny":
                    return self._send(200, json.dumps(
                        {"result": "fail", "error": "Access denied"}).encode())
                if mode in ("varchar15", "trunc10"):  # DVWA users.first_name is varchar(15)
                    width = 15 if mode == "varchar15" else 10
                    body = {k: (v[:width] if isinstance(v, str) else v) for k, v in body.items()}
                    raw = json.dumps(body)
                self.rfile = __import__("io").BytesIO(raw.encode())
                self.headers.replace_header("Content-Length", str(len(raw)))
            return orig_post(self)

        handler.do_POST = do_POST
        httpd._orig_post = orig_post

    def run(self, seed):
        held = {}
        out = bl.auto_write(self.svc, OID, self.target, write_seed=seed,
                            launcher=lambda fn, *a: held.update(fn=fn, args=a))
        assert out["bac_lane"] == "RUNNING_WRITE_TIER", out
        assert self.httpd.posts == [] or self._before is not None
        wd._approve_all(self.svc.repository.sqlite_path, out["cards"])
        res = held["fn"](*held["args"])
        bl._INFLIGHT.clear()
        return out, res

    _before = None

    def records(self):
        repo = AuthzMatrixRepository(authz_matrix_sidecar_path_for(self.svc.repository.sqlite_path))
        runs = [x for x in repo.runs(orchestration_id=OID) if x.get("tier") == "WRITE"] \
            or repo.runs(orchestration_id=OID)
        cands = repo.candidates_for(runs[0]["run_id"]) if runs else []
        return [c for c in cands if c["candidate"]["method"] == "POST"]

    def close(self):
        self.httpd.RequestHandlerClass.do_POST = self.httpd._orig_post
        self.httpd.shutdown()


@pytest.fixture()
def run_factory(tmp_path, monkeypatch):
    made = []

    def make(mode="vuln"):
        r = _Run(tmp_path / f"r{len(made)}", monkeypatch, mode=mode)
        made.append(r)
        return r
    yield make
    for r in made:
        r.close()
    bl._INFLIGHT.clear()


def _canary_posts(posts):
    return [p for p in posts if CANARY_RE.match(str(p.get("first_name", "")))]


@pytest.mark.parametrize("seed", [
    {"preset": "dvwa_authbypass_details"},
    wsc.seed_from_script_endpoints(JSX_EPS, OBSERVED, victim_ref=1,
                                   cookie_overlay={"security": "low"})[0],
], ids=["hand_preset", "jsx_derived"])
def test_canary_confirmed_and_restored(run_factory, seed):
    r = run_factory()
    out, res = r.run(seed)
    assert res.get("status") == "COMPLETED", res
    assert res["summary"]["confirmed"] >= 1, res["summary"]
    sent = _canary_posts(r.httpd.posts)
    assert sent and all(CANARY_RE.match(p["surname"]) for p in sent)
    assert not any(p.get("first_name") in ("APTS", "aptscanary") for p in r.httpd.posts)
    assert r.httpd.users[1] == {"first_name": "admin", "surname": "admin"}   # restored
    recs = r.records()
    conf = [c for c in recs if c["verdict"] == amc.VERDICT_CONFIRMED]
    assert conf and all(c["schema_version"] == amc.CANDIDATE_SCHEMA_V3 and amc.verify_candidate(c)
                        for c in conf)
    c = conf[0]
    assert c["params"]["canary"]["fields"] == ["first_name", "surname"]
    assert c["rollback_status"] == amc.ROLLBACK_DONE_VERIFIED
    assert c["state"]["delta_fields"] == ["first_name", "surname"]
    raw = json.dumps(c)
    assert not any(p["first_name"] in raw for p in sent)          # canary VALUE never sealed


def test_live_regression_varchar15_column_still_confirms(run_factory):
    # live DVWA 2026-12-24: the v1 16-char canary was cut to 15 by varchar(15) and left in place
    r = run_factory("varchar15")
    _out, res = r.run({"preset": "dvwa_authbypass_details"})
    assert res["summary"]["confirmed"] >= 1, res["summary"]
    assert r.httpd.users[1] == {"first_name": "admin", "surname": "admin"}
    assert all(len(p["first_name"]) <= 15 for p in r.httpd.posts)


def test_truncated_canary_is_indeterminate_but_restored(run_factory):
    r = run_factory("trunc10")
    _out, res = r.run({"preset": "dvwa_authbypass_details"})
    assert res["summary"]["confirmed"] == 0, res["summary"]
    recs = [c for c in r.records() if c["verdict"] != amc.VERDICT_BLOCKED]
    assert recs and all(c["verdict"] == amc.VERDICT_INDETERMINATE for c in recs)
    assert all(any(v.get("reason") == "CANARY_TRUNCATED" for v in c["validators"]) for c in recs)
    assert all(c["rollback_status"] == amc.ROLLBACK_DONE_VERIFIED for c in recs)
    assert r.httpd.users[1] == {"first_name": "admin", "surname": "admin"}   # reversible-first


def test_v1_canary_records_stay_verifiable():
    amc.check_canary({"version": "gcd-canary-v1", "fields": ["a"], "digest": "b" * 64})
    assert len(amc.canary_value("r", "c", "f")) == 12


def test_ack_without_state_delta_is_indeterminate(run_factory):
    r = run_factory("ack_only")
    _out, res = r.run({"preset": "dvwa_authbypass_details"})
    assert res["summary"]["confirmed"] == 0, res["summary"]
    recs = [c for c in r.records() if c["verdict"] != amc.VERDICT_BLOCKED]
    assert recs and all(c["verdict"] == amc.VERDICT_INDETERMINATE for c in recs)
    assert any(v.get("reason") == "ACK_WITHOUT_STATE_DELTA"
               for c in recs for v in c["validators"])
    assert r.httpd.users[1] == {"first_name": "admin", "surname": "admin"}


def test_structured_denial_is_refuted(run_factory):
    r = run_factory("deny")
    _out, res = r.run({"preset": "dvwa_authbypass_details"})
    assert res["summary"]["confirmed"] == 0
    recs = [c for c in r.records() if c["verdict"] != amc.VERDICT_BLOCKED]
    assert recs and all(c["verdict"] == amc.VERDICT_REFUTED for c in recs)
    assert all({"id": "V3", "result": "FAIL", "metric": "JSON_SOFT_DENY"} in c["validators"]
               for c in recs)


def test_canary_present_before_write_sends_nothing(run_factory):
    r = run_factory()
    r.run({"preset": "dvwa_authbypass_details"})
    sent = _canary_posts(r.httpd.posts)
    assert sent
    # leave the deterministic canary in place (as if an earlier restore had not landed)
    victim = next(p for p in sent if int(p["id"]) == 1)
    r.httpd.users[1] = {"first_name": victim["first_name"], "surname": victim["surname"]}
    r.httpd.posts.clear()
    r._before = True
    _out, res = r.run({"preset": "dvwa_authbypass_details"})
    # canaries are per candidate: THAT candidate's canary is never sent again (no write)
    # canaries are per candidate. The planted candidate sends NO write of its own; the only
    # posts carrying the planted pair are the OTHER candidates' restores back to their sealed
    # before-state (which is the planted leftover) -> one write + one restore per CONFIRMED.
    pair = (victim["first_name"], victim["surname"])
    confirmed = [c for c in r.records() if c["verdict"] == amc.VERDICT_CONFIRMED]
    pairs = [(p["first_name"], p["surname"]) for p in r.httpd.posts]
    assert len(r.httpd.posts) == 2 * len(confirmed)
    assert pairs.count(pair) == len(confirmed)
    assert len({x for x in pairs if x != pair}) == len(confirmed)
    assert r.httpd.users[1] == {"first_name": pair[0], "surname": pair[1]}   # before-state kept
    recs = [c for c in r.records()
            if any(v.get("reason") == "CANARY_PRESENT_BEFORE_WRITE" for v in c["validators"])]
    assert recs and all(c["verdict"] == amc.VERDICT_INDETERMINATE for c in recs)


def test_non_alnum_payload_blocked_zero_write(run_factory):
    r = run_factory()
    out, res = r.run({"preset": "dvwa_authbypass_details", "extra": {"owner_ref": "1'"}})
    assert r.httpd.posts == []                                     # nothing sent
    recs = r.records()
    assert recs and all(c["verdict"] == amc.VERDICT_BLOCKED for c in recs)
    assert all(c["validators"][0]["result"] == "PAYLOAD_NOT_ALNUM" for c in recs)
    # the per-action L3 token was NOT burned on a refused payload
    from pentest_subsystem import l3_approval_contract as lac
    from pentest_subsystem.l3_approval_repository import L3ApprovalRepository, l3_sidecar_path_for
    l3 = L3ApprovalRepository(l3_sidecar_path_for(r.svc.repository.sqlite_path))
    states = [l3.get(c["approval_id"])["state"] for c in out["cards"]]
    assert states and lac.S_CONSUMED not in states


def test_failed_restore_raises_kill_switch(run_factory):
    r = run_factory("no_restore")
    _out, res = r.run({"preset": "dvwa_authbypass_details"})
    recs = [c for c in r.records() if c["rollback_status"] == amc.ROLLBACK_FAILED]
    assert recs, [c["rollback_status"] for c in r.records()]
    assert CANARY_RE.match(r.httpd.users[1]["first_name"])         # leftover is visible...
    assert res["status"] == "HALTED"                               # ...and the run is halted
    assert len(_canary_posts(r.httpd.posts)) == 1                  # nothing sent after it


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q", "--basetemp=.pytest-tmp"]))
