"""GCD-AB acceptance — fase GCD-D: refute-only oracle extensions (profile gcd-oracle-v1).

See ``docs/BAC_AUTHBYPASS_GCD_PROPOSAL.md`` §3 S4. Proves:

  * closed-interpreter operators (no eval): ``json_soft_deny`` (structured JSON denial,
    abstains on non-JSON, a JSON array is data) and ``redirect_consistent`` (A2CT V2: owner
    not redirected + replay redirected -> REFUTED; same location -> consistent);
  * contract: ``params.oracle_profile`` only on candidate v3, only a known profile;
    ``gcd: None`` (node outside any graph) is a valid v3 record;
  * gateway E2E (loopback DVWA-like app): an XHR GET that answers EVERY principal, owner
    included, ``{"result":"fail","error":"Only POST requests are accepted"}`` (no regex
    word) is a FALSE POSITIVE CONFIRMED under the pre-GCD oracle, and REFUTED
    (V3 metric JSON_SOFT_DENY) under gcd-oracle-v1; the public 302 -> login on the owner's
    200 page becomes REFUTED (V2 REDIRECT_CONSISTENT) instead of INDETERMINATE; the real
    medium-level bypass stays CONFIRMED (refute-only: no confirmation is lost);
  * flag OFF -> records byte-identical to the GCD-C behaviour (no oracle_profile).

Run: python tests/test_stage7_bac_gcd_d_oracle.py  (or via pytest --basetemp=...)
"""
import copy
import os
import sys

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))
sys.path.insert(0, _HERE)

import threading
from http.server import ThreadingHTTPServer

import pytest

import test_stage7_bac_gcd_c_script_graph as gc
import test_stage7_bac_gcd_contract_jsx as ga
from pentest_subsystem import active_exploitation_execution as ae
from pentest_subsystem import authz_matrix_contract as amc
from pentest_subsystem.authz_identity_provider import PUBLIC_SESSION_REF
from pentest_subsystem.authz_matrix_repository import AuthzMatrixRepository
from pentest_subsystem.cae_success_oracle import (CONFIRMED, INDETERMINATE, REFUTED,
                                                  SuccessOracle)

STAGE_7_BAC_GCD_D_ACCEPTANCE = "apts-stage7-bac-gcd-ab-d-oracle-acceptance-v1"

O = SuccessOracle()
STATUS_API = gc.PAGE + "status.php"
_JS_D = gc._JS + b"function poll(){ var x = new XMLHttpRequest(); x.open('GET', 'status.php'); x.send(); }\n"
_FAIL_ENVELOPE = b'{"result":"fail","error":"Only POST requests are accepted"}'


# -- closed-interpreter operators -------------------------------------------
@pytest.mark.parametrize("body,want", [
    ({"result": "fail", "error": "Access denied"}, CONFIRMED),
    ({"result": "fail", "error": "Only POST requests are accepted"}, CONFIRMED),
    ({"Result": "Denied"}, CONFIRMED),
    ({"success": False, "data": None}, CONFIRMED),
    ({"error": {"code": 401}}, CONFIRMED),
    ({"message": "Login required to continue"}, CONFIRMED),
    ({"status": "ok", "users": [1, 2]}, REFUTED),
    ({"error": None, "data": [1]}, REFUTED),
    ({"success": True, "message": "saved"}, REFUTED),
    ([{"user_id": "1", "first_name": "Admin"}], REFUTED),   # array = data
    (None, INDETERMINATE),                                  # not JSON -> abstain
    ("plain text", INDETERMINATE),
])
def test_json_soft_deny(body, want):
    r = O.evaluate({"op": "json_soft_deny", "body": "response_json"}, {"response_json": body})
    assert r["verdict"] == want


@pytest.mark.parametrize("loc,u1_loc,u1_status,want", [
    ("/login.php", None, 200, REFUTED),          # owner served the page, replay -> login
    ("/login.php", None, 204, REFUTED),
    ("/next/", "/next", 302, CONFIRMED),          # owner redirected to the same place
    ("/login.php", "/next", 302, REFUTED),
    ("/login.php", None, None, INDETERMINATE),    # owner status unknown -> abstain
    ("/x", "/x", None, CONFIRMED),                # falls back to location equality
])
def test_redirect_consistent(loc, u1_loc, u1_status, want):
    ctx = {"headers": {"location": loc}, "te": {"u1_location": u1_loc, "u1_status": u1_status}}
    r = O.evaluate({"op": "redirect_consistent", "a": "headers.location",
                    "b": "te.u1_location", "owner_status": "te.u1_status"}, ctx)
    assert r["verdict"] == want


def test_legacy_location_eq_unchanged():
    ctx = {"headers": {"location": "/login.php"}, "te": {"u1_location": None}}
    r = O.evaluate({"op": "location_eq", "a": "headers.location", "b": "te.u1_location"}, ctx)
    assert r["verdict"] == INDETERMINATE


# -- contract ----------------------------------------------------------------
def test_oracle_profile_contract():
    params = {"theta3": 80, "theta5": 95, "oracle_profile": amc.ORACLE_PROFILE_GCD_V1}
    v3 = amc.seal_candidate(ga._cand_core(params=params, gcd=None))
    assert v3["schema_version"] == amc.CANDIDATE_SCHEMA_V3 and amc.verify_candidate(v3)
    with pytest.raises(amc.AuthzMatrixError):   # profile outside v3
        amc.seal_candidate(ga._cand_core(params=params))
    with pytest.raises(amc.AuthzMatrixError):   # unknown profile
        amc.seal_candidate(ga._cand_core(params=dict(params, oracle_profile="gcd-oracle-v0"),
                                         gcd=None))
    tampered = copy.deepcopy(v3)
    tampered["params"]["oracle_profile"] = None
    assert not amc.verify_candidate(tampered)


# -- gateway E2E -------------------------------------------------------------
class _DvwaD(gc._Dvwa):
    def do_GET(self):
        if self.path == gc.PAGE + "authbypass.js":
            self.server.hits.append(("GET", self.path))
            return self._send(200, _JS_D, "application/javascript")
        if self.path == STATUS_API:  # same envelope for EVERY principal (owner included)
            self.server.hits.append(("GET", self.path))
            return self._send(200, _FAIL_ENVELOPE, "application/json")
        return super().do_GET()


@pytest.fixture()
def dvwa_d():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _DvwaD)
    httpd.hits, httpd.level = [], "medium"
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    yield httpd, f"http://127.0.0.1:{port}", port
    httpd.shutdown()


def _run(httpd, origin, port, tmp_path, *, gcd_oracle):
    idents, provider, broker, gw, ids, pairs = gc._setup(origin, port)
    target = {"target_type": "URL", "target_value": origin}
    repo = AuthzMatrixRepository(tmp_path / f"authz-d-{gcd_oracle}.sqlite3")
    run = gw.run_authz_matrix_campaign(
        "orch-gcd-d", target, identities=idents, pairs=pairs, provider=provider,
        approval_token=gc.gr._token(broker, target), repository=repo,
        script_endpoints=True, gcd_oracle=gcd_oracle)
    assert ae.verify_ae_authz_run(run)
    return run, gc._verdicts(repo.candidates_for(run["run_id"]), ids)


def test_pre_gcd_oracle_has_the_false_positive(dvwa_d, tmp_path):
    httpd, origin, port = dvwa_d
    _run_, v = _run(httpd, origin, port, tmp_path, gcd_oracle=False)
    assert v[("smithy", "GET", STATUS_API)]["verdict"] == amc.VERDICT_CONFIRMED  # FP
    assert v[("public", "GET", gc.PAGE)]["verdict"] == amc.VERDICT_INDETERMINATE
    assert all("oracle_profile" not in c["params"] for c in v.values())


def test_gcd_oracle_refutes_soft_deny_and_inconsistent_redirect(dvwa_d, tmp_path):
    httpd, origin, port = dvwa_d
    run, v = _run(httpd, origin, port, tmp_path, gcd_oracle=True)
    fp = v[("smithy", "GET", STATUS_API)]
    assert fp["verdict"] == amc.VERDICT_REFUTED
    assert {"id": "V3", "result": "FAIL", "metric": "JSON_SOFT_DENY"} in fp["validators"]
    pub = v[("public", "GET", gc.PAGE)]
    assert pub["verdict"] == amc.VERDICT_REFUTED
    assert pub["validators"][-1] == {"id": "V2", "result": REFUTED, "metric": "REDIRECT_CONSISTENT"}
    # refute-only: the real medium-level bypass is still CONFIRMED
    assert v[("smithy", "GET", gc.API_GET)]["verdict"] == amc.VERDICT_CONFIRMED
    assert v[("public", "GET", gc.API_GET)]["verdict"] == amc.VERDICT_CONFIRMED
    # every READ candidate is v3 + profile; nodes outside a graph carry gcd None
    for c in v.values():
        assert c["schema_version"] == amc.CANDIDATE_SCHEMA_V3 and amc.verify_candidate(c)
        assert c["params"]["oracle_profile"] == amc.ORACLE_PROFILE_GCD_V1
    assert v[("smithy", "GET", gc.PAGE)]["gcd"]["node_role"] == amc.NODE_ROLE_PARENT
    assert not any(m == "POST" for m, _ in httpd.hits)


def test_high_level_text_deny_metric(dvwa_d, tmp_path):
    httpd, origin, port = dvwa_d
    httpd.level = "high"
    run, v = _run(httpd, origin, port, tmp_path, gcd_oracle=True)
    c = v[("smithy", "GET", gc.API_GET)]
    assert c["verdict"] == amc.VERDICT_REFUTED
    assert {"id": "V3", "result": "FAIL", "metric": "TEXT_DENY"} in c["validators"]
    assert run["summary"]["confirmed"] == 0


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q", "--basetemp=.pytest-tmp"]))
