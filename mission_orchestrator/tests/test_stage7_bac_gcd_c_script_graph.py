"""GCD-AB acceptance — fase GCD-C: jsx-v1 wired into the READ-tier crawl + function graphs.

A loopback fake of the DVWA Authorisation Bypass module (admin / smithy / public, cookie
sessions, ``server.level`` in {low, medium, high, impossible}): the admin-only page loads
``authbypass.js`` which calls ``GET get_user_data.php`` (XHR) and ``POST
change_user_details.php`` (fetch, JSON). Proves, through the real gateway:

  * OFF (default) -> byte-identical behaviour: crawl v1, no script fetched, and the XHR API
    is NEVER a candidate (the false negative GCD-AB fixes);
  * ON -> the owner crawl is v2 with exactly the two script endpoints; the GET API is
    crawled as the owner baseline and becomes a candidate even though its parent page is
    REFUTED for smithy (403) at medium/high; candidates carry the v3 ``gcd`` provenance;
    the sealed FUNCTION_GRAPH is persisted and verifies;
  * verdicts match the live DVWA ground truth (2026-12-24): medium API read CONFIRMED for
    smithy and public; high API read REFUTED (200 + "Access denied"); impossible nothing
    CONFIRMED (public 302 -> login stays fail-closed INDETERMINATE via the existing V2);
    low page + API CONFIRMED;
  * READ tier never sends the extracted POST (zero POST hits) and the run verifies.

Run: python tests/test_stage7_bac_gcd_c_script_graph.py  (or via pytest --basetemp=...)
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))
sys.path.insert(0, _HERE)

import pytest

import test_stage7_bac_gateway_read as gr
from pentest_subsystem import active_exploitation_execution as ae
from pentest_subsystem import authz_matrix_contract as amc
from pentest_subsystem.approval_broker import ApprovalBroker
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_identity_provider import IdentityProvider, PUBLIC_SESSION_REF
from pentest_subsystem.authz_matrix_repository import AuthzMatrixRepository
from pentest_subsystem.authz_transport import RawLoopbackTransport
from pentest_subsystem.cae_success_oracle import SuccessOracle

STAGE_7_BAC_GCD_C_ACCEPTANCE = "apts-stage7-bac-gcd-ab-c-script-graph-acceptance-v1"

PAGE = "/vulnerabilities/authbypass/"
API_GET = PAGE + "get_user_data.php"
API_POST = PAGE + "change_user_details.php"
_SESS = {"SESS-ADMIN-GCD": "admin", "SESS-SMITHY-GCD": "smithy"}
_USERS = json.dumps([{"user_id": "1", "first_name": "Admin", "surname": "Root"},
                     {"user_id": "2", "first_name": "Gordon", "surname": "Brown"},
                     {"user_id": "5", "first_name": "Bob", "surname": "Smith"}]).encode()
_JS = (b"function submit_change(id){ fetch('change_user_details.php', {method: 'POST',"
       b" headers: {'Content-Type': 'application/json'},"
       b" body: JSON.stringify({'id': id, 'first_name': f, 'surname': s})}); }\n"
       b"function populate_form(){ var xhr = new XMLHttpRequest();"
       b" xhr.open('GET', 'get_user_data.php', true); xhr.send(); }\n")
_PAGE_HTML = (b"<!DOCTYPE html><html><body><h1>Vulnerability: Authorisation Bypass</h1>"
              b"<p>Welcome to the user manager, please enjoy updating your users details.</p>"
              b"<script src='authbypass.js'></script><table id='user_table'><tr><th>ID</th>"
              b"<th>First Name</th><th>Surname</th></tr></table></body></html>")


class _Dvwa(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _role(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == "sess":
                    return _SESS.get(v)
        return None

    def _send(self, code, body=b"", ctype="text/html", location=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if location:
            self.send_header("Location", location)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        self.server.hits.append(("GET", self.path))
        role, level, p = self._role(), self.server.level, self.path
        if p == "/":
            links = (b'<a href="/vulnerabilities/authbypass/">Authorisation Bypass</a>'
                     if role == "admin" else b"")
            return self._send(200, b"<html><body>" + links +
                              b'<a href="/about">About</a></body></html>')
        if p == "/about":
            return self._send(200, b"<html><body><div>about-static-page</div></body></html>")
        if p == PAGE:
            if role is None:
                return self._send(302, location="/login.php")
            if role != "admin" and level != "low":
                return self._send(403, b"Unauthorised")
            return self._send(200, _PAGE_HTML)
        if p == PAGE + "authbypass.js":
            return self._send(200, _JS, "application/javascript")
        if p == API_GET:
            if role != "admin" and level in ("high", "impossible"):
                return self._send(200, b'{"result":"fail","error":"Access denied"}',
                                  "application/json")
            return self._send(200, _USERS, "application/json")
        return self._send(404)

    def do_POST(self):
        self.server.hits.append(("POST", self.path))
        return self._send(200, b'{"result":"ok"}', "application/json")


@pytest.fixture()
def dvwa():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Dvwa)
    httpd.hits, httpd.level = [], "medium"
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    yield httpd, f"http://127.0.0.1:{port}", port
    httpd.shutdown()


def _setup(origin, port):
    vault, idents = InMemoryVault(), []
    for label, role, rank, cval in (("admin", "admin", 2, "SESS-ADMIN-GCD"),
                                     ("smithy", "user", 1, "SESS-SMITHY-GCD")):
        rec, cval = gr._identity(origin, label, role, rank, cval)
        vault.put(rec["credential_ref"],
                  {"session": {"carrier": "cookie", "name": "sess", "value": cval}})
        idents.append(rec)
    provider = IdentityProvider(vault, RawLoopbackTransport())
    broker = ApprovalBroker()
    gw = ae.ActiveExploitationGateway(gr._roe(port), transport=RawLoopbackTransport(),
                                      oracle_fetcher=lambda: {"data": []},
                                      approval_broker=broker, success_oracle=SuccessOracle())
    ids = {i["label"]: i["identity_id"] for i in idents}
    pairs = [(ids["admin"], ids["smithy"]), (ids["admin"], PUBLIC_SESSION_REF)]
    return idents, provider, broker, gw, ids, pairs


def _run(httpd, origin, port, tmp_path, *, level, on):
    httpd.level = level
    idents, provider, broker, gw, ids, pairs = _setup(origin, port)
    target = {"target_type": "URL", "target_value": origin}
    repo = AuthzMatrixRepository(tmp_path / f"authz-{level}-{on}.sqlite3")
    run = gw.run_authz_matrix_campaign(
        "orch-gcd", target, identities=idents, pairs=pairs, provider=provider,
        approval_token=gr._token(broker, target), repository=repo, script_endpoints=on)
    cands = repo.candidates_for(run["run_id"])
    return run, repo, cands, ids


def _verdicts(cands, ids):
    out = {}
    for c in cands:
        u2 = c["pair"]["u2"]
        who = "public" if u2 == PUBLIC_SESSION_REF else ("smithy" if u2 == ids["smithy"] else u2)
        out[(who, c["candidate"]["method"], c["candidate"]["endpoint_template"])] = c
    return out


def test_off_is_v1_and_misses_the_xhr_api(dvwa, tmp_path):
    httpd, origin, port = dvwa
    run, repo, cands, ids = _run(httpd, origin, port, tmp_path, level="medium", on=False)
    assert ae.verify_ae_authz_run(run)
    crawls = repo.crawls_for_run(run["run_id"])
    assert crawls and all(c["schema_version"] == amc.CRAWL_SCHEMA for c in crawls.values())
    assert ("GET", PAGE + "authbypass.js") not in httpd.hits
    assert not any(c["candidate"]["endpoint_template"] == API_GET for c in cands)
    assert all(c["schema_version"] != amc.CANDIDATE_SCHEMA_V3 for c in cands)
    assert repo.function_graphs_for(run["run_id"]) == []


def test_on_medium_api_confirmed_despite_parent_refuted(dvwa, tmp_path):
    httpd, origin, port = dvwa
    run, repo, cands, ids = _run(httpd, origin, port, tmp_path, level="medium", on=True)
    assert ae.verify_ae_authz_run(run)
    # owner crawl v2 with exactly the two script endpoints
    crawls = repo.crawls_for_run(run["run_id"])
    admin_crawl = next(c for c in crawls.values() if c["identity_id"] == ids["admin"])
    assert admin_crawl["schema_version"] == amc.CRAWL_SCHEMA_V2 and amc.verify_crawl(admin_crawl)
    assert {(e["method"], e["url_template"]) for e in admin_crawl["script_endpoints"]} == {
        ("GET", API_GET), ("POST", API_POST)}
    # function graph persisted + verifies
    (graph,) = repo.function_graphs_for(run["run_id"])
    assert amc.verify_function_graph(graph)
    assert graph["owner_identity_id"] == ids["admin"] and graph["parent"]["url_template"] == PAGE
    assert [(c["method"], c["url_template"]) for c in graph["children"]] == [
        ("GET", API_GET), ("POST", API_POST)]
    v = _verdicts(cands, ids)
    assert v[("smithy", "GET", PAGE)]["verdict"] == amc.VERDICT_REFUTED       # 403 parent
    assert v[("smithy", "GET", API_GET)]["verdict"] == amc.VERDICT_CONFIRMED  # open child
    assert v[("public", "GET", API_GET)]["verdict"] == amc.VERDICT_CONFIRMED
    # 302 -> login while the owner got 200: the existing V2 (location_eq) is fail-closed
    # INDETERMINATE (pre-GCD oracle behaviour; revisited in GCD-D) -> never exploited.
    assert v[("public", "GET", PAGE)]["verdict"] in (amc.VERDICT_REFUTED,
                                                     amc.VERDICT_INDETERMINATE)
    child = v[("smithy", "GET", API_GET)]
    assert child["schema_version"] == amc.CANDIDATE_SCHEMA_V3 and amc.verify_candidate(child)
    assert child["gcd"]["node_role"] == amc.NODE_ROLE_CHILD
    assert child["gcd"]["child_kind"] == amc.CHILD_KIND_SCRIPT
    assert child["gcd"]["parent_template"] == PAGE
    assert child["gcd"]["graph_id"] == graph["graph_id"]
    assert v[("smithy", "GET", PAGE)]["gcd"]["node_role"] == amc.NODE_ROLE_PARENT
    # READ tier: the extracted POST is shape only, never sent
    assert not any(m == "POST" for m, _ in httpd.hits)
    # the script was fetched once per identity that reached the page (admin only here)
    assert httpd.hits.count(("GET", PAGE + "authbypass.js")) == 1


def test_on_high_soft_deny_refuted(dvwa, tmp_path):
    httpd, origin, port = dvwa
    run, _repo, cands, ids = _run(httpd, origin, port, tmp_path, level="high", on=True)
    v = _verdicts(cands, ids)
    assert v[("smithy", "GET", API_GET)]["verdict"] == amc.VERDICT_REFUTED
    assert v[("public", "GET", API_GET)]["verdict"] == amc.VERDICT_REFUTED
    assert run["summary"]["confirmed"] == 0


def test_on_impossible_all_refuted(dvwa, tmp_path):
    httpd, origin, port = dvwa
    run, _repo, cands, ids = _run(httpd, origin, port, tmp_path, level="impossible", on=True)
    assert cands and not any(c["verdict"] == amc.VERDICT_CONFIRMED for c in cands)
    v = _verdicts(cands, ids)
    for key in (("smithy", "GET", PAGE), ("smithy", "GET", API_GET), ("public", "GET", API_GET)):
        assert v[key]["verdict"] == amc.VERDICT_REFUTED
    assert run["summary"]["confirmed"] == 0


def test_on_low_page_and_api_confirmed(dvwa, tmp_path):
    httpd, origin, port = dvwa
    _run_, _repo, cands, ids = _run(httpd, origin, port, tmp_path, level="low", on=True)
    v = _verdicts(cands, ids)
    assert v[("smithy", "GET", PAGE)]["verdict"] == amc.VERDICT_CONFIRMED
    assert v[("smithy", "GET", API_GET)]["verdict"] == amc.VERDICT_CONFIRMED


def test_on_is_deterministic(dvwa, tmp_path):
    httpd, origin, port = dvwa
    a = _run(httpd, origin, port, tmp_path / "a", level="medium", on=True)
    b = _run(httpd, origin, port, tmp_path / "b", level="medium", on=True)
    assert [c["integrity"] for c in a[2]] == [c["integrity"] for c in b[2]]
    assert a[1].function_graphs_for(a[0]["run_id"]) == b[1].function_graphs_for(b[0]["run_id"])


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q", "--basetemp=.pytest-tmp"]))
