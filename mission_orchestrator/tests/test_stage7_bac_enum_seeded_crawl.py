"""WS-BAC-LANE acceptance B1 — enum-seeded crawl (SPA/API-aware).

Proves Fase A+B of docs/BAC_LANE_ENUM_SEEDED_CRAWL_DESIGN.md:

* ``authz_matrix_service.authz_seed_urls`` is pure & deterministic: empty surface
  -> ``[origin + "/"]`` (byte-identical to the pre-seed behaviour); a surface with
  GET endpoints -> root first, then deduped+sorted same-origin URLs; templated
  ``{id}`` paths and non-GET endpoints are skipped; cap is honoured.
* The gateway READ-tier campaign actively fetches an endpoint that is NOT linked
  from ``/`` only when it is supplied via ``enum_surface`` — a plain HTML spider
  (today's behaviour) never reaches it. Non-regression: with no surface the server
  sees only ``/`` per identity, exactly as before.

No invariant is relaxed: every request still goes through the gateway transport
(loopback-only), authorization is never minted, and an empty surface is a no-op.

Run: python3 tests/test_stage7_bac_enum_seeded_crawl.py  (or via pytest)
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import active_exploitation_execution as ae
from pentest_subsystem import authz_identity_contract as idc
from pentest_subsystem import authz_matrix_contract as amc
from pentest_subsystem import authz_matrix_service as ams
from pentest_subsystem.active_exploit_contract import ACTION_CLASS_ACTIVE_EXPLOITATION
from pentest_subsystem.approval_broker import ApprovalBroker
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_identity_provider import IdentityProvider, PUBLIC_SESSION_REF
from pentest_subsystem.authz_matrix_repository import AuthzMatrixRepository
from pentest_subsystem.authz_transport import RawLoopbackTransport
from pentest_subsystem.cae_success_oracle import SuccessOracle

# v2: gateway runs are now authz-run v3 (run-report Fase 2: per-attempt accounting); the
# enum provenance (seed_source) is still asserted, only the schema id moved v1/v2 -> v3.
STAGE_7_BAC_B1_ACCEPTANCE = "apts-stage7-bac-b1-enum-seeded-crawl-acceptance-v2"

# An unlinked API endpoint: a plain <a href> spider starting at "/" can never reach it.
HIDDEN_PATH = "/rest/adminboard"
_SESS = {"SESS-ADMVAL-UNIQUE": "adm", "SESS-ALICEVAL-UNIQUE": "u1"}


# --------------------------------------------------------------------------- #
# pure helper: authz_seed_urls
# --------------------------------------------------------------------------- #
def test_seed_urls_empty_surface_is_root_only():
    assert ams.authz_seed_urls("http://127.0.0.1:3000", None) == ["http://127.0.0.1:3000/"]
    assert ams.authz_seed_urls("http://127.0.0.1:3000/", {}) == ["http://127.0.0.1:3000/"]


def test_seed_urls_appends_sorted_deduped_get_endpoints():
    surface = {"endpoint_discoveries": [
        {"path": "/rest/products", "method": "GET"},
        {"path": "/rest/admin", "method": "GET"},
        {"path": "/rest/products", "method": "GET"},          # dup
        {"path": "/rest/order", "method": "POST"},            # non-GET -> skipped
        {"path": "/rest/user/{id}", "method": "GET"},         # templated -> skipped
        {"path": "http://evil.example/x", "method": "GET"},   # cross-origin -> skipped
    ]}
    out = ams.authz_seed_urls("http://127.0.0.1:3000", surface)
    assert out == ["http://127.0.0.1:3000/",
                   "http://127.0.0.1:3000/rest/admin",
                   "http://127.0.0.1:3000/rest/products"]


def test_seed_urls_is_deterministic_and_capped():
    surface = {"endpoint_discoveries": [{"path": f"/rest/e{i}", "method": "GET"} for i in range(10)]}
    a = ams.authz_seed_urls("http://127.0.0.1:3000", surface, cap=4)
    b = ams.authz_seed_urls("http://127.0.0.1:3000", surface, cap=4)
    assert a == b and len(a) == 4 and a[0] == "http://127.0.0.1:3000/"


# --------------------------------------------------------------------------- #
# gateway: the seed makes an unlinked endpoint actively reachable
# --------------------------------------------------------------------------- #
class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _role(self):
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == "sess":
                    return _SESS.get(v)
        return None

    def _ok(self, body):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        self.server.hits.append(self.path)
        if self.path == "/":
            # SPA shell: NO links -> an href spider never discovers HIDDEN_PATH.
            return self._ok(b"<html><body><div id='app'></div></body></html>")
        if self.path == HIDDEN_PATH:
            return self._ok(b"<div>admin-board row-1 row-2 row-3</div>")
        self.send_response(404)
        self.end_headers()


@pytest.fixture()
def app():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.hits = []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    yield httpd, f"http://127.0.0.1:{port}", port
    httpd.shutdown()


def _roe(port):
    return {"active_exploitation_allowed": True,
            "allowed_action_classes": [ACTION_CLASS_ACTIVE_EXPLOITATION],
            "allowed_http_methods": ["GET", "POST"],
            "allowed_auth_modes": ["SELF_REGISTERED_LAB_ACCOUNT"],
            "credential_usage_allowed": True,
            "target_allowlist": [f"127.0.0.1:{port}"],
            "environment": "LAB",
            "authz": {"max_requests_total": 600, "max_pages_per_identity": 60},
            "blast_radius": {"max_mutations": 50, "max_requests": 2000, "max_duration_s": 900}}


def _identity(origin, label, role_label, rank, cookie_value):
    recipe = idc.normalize_auth_recipe(
        {"kind": "SESSION_PASTE", "cookie_name": "sess", "success_check": "cookie_present"},
        target_origin=origin)
    iid = idc.identity_id(origin, label)
    core = {"identity_id": iid, "label": label, "target_origin": origin,
            "role_label": role_label, "role_rank": rank, "auth_recipe": recipe,
            "credential_kind": "SESSION_PASTE", "credential_ref": "apts-dmi-at/" + iid,
            "username_hint": "", "state": idc.STATE_APPROVED, "approval_id": "appr-x",
            "last_login_check": None, "expires_at": None}
    return idc.seal_identity(core), cookie_value


def _setup(origin, port):
    vault = InMemoryVault()
    idents = []
    for label, role, rank, cval in (("adminu", "admin", 2, "SESS-ADMVAL-UNIQUE"),
                                     ("alice", "user", 1, "SESS-ALICEVAL-UNIQUE")):
        rec, cval = _identity(origin, label, role, rank, cval)
        vault.put(rec["credential_ref"], {"session": {"carrier": "cookie", "name": "sess", "value": cval}})
        idents.append(rec)
    provider = IdentityProvider(vault, RawLoopbackTransport())
    gw = ae.ActiveExploitationGateway(_roe(port), transport=RawLoopbackTransport(),
                                      oracle_fetcher=lambda: {"data": []},
                                      approval_broker=ApprovalBroker(), success_oracle=SuccessOracle())
    return idents, provider, gw


def _pairs(idents):
    m = {i["label"]: i["identity_id"] for i in idents}
    return [(m["adminu"], m["alice"]), (m["alice"], PUBLIC_SESSION_REF)]


def _run(app, enum_surface):
    httpd, origin, port = app
    idents, provider, gw = _setup(origin, port)
    target = {"target_type": "URL", "target_value": origin}
    run = gw.run_authz_matrix_campaign("orch-seed", target, identities=idents,
                                       pairs=_pairs(idents), provider=provider,
                                       envelope_in=True, enum_surface=enum_surface)
    return httpd, run


def test_unseeded_crawl_never_reaches_hidden_endpoint(app):
    """Non-regression: with no surface the spider only sees '/'."""
    httpd, run = _run(app, {})
    assert run["outcome"] == "COMPLETED"
    assert ae.verify_ae_authz_run(run)
    assert HIDDEN_PATH not in httpd.hits
    assert "/" in httpd.hits


def test_enum_seed_makes_hidden_endpoint_actively_fetched(app):
    """Fase B: the discovered endpoint is actively hit via the gateway."""
    surface = {"endpoint_discoveries": [{"path": HIDDEN_PATH, "method": "GET"}]}
    httpd, run = _run(app, surface)
    assert run["outcome"] == "COMPLETED"
    assert ae.verify_ae_authz_run(run)
    assert HIDDEN_PATH in httpd.hits                 # actively interacted with the target
    assert run["semantics"]["external_network_io_performed"] is True
    assert run["semantics"]["authorization_minted"] is False


# --------------------------------------------------------------------------- #
# Fase C — union candidates (enum ∪ crawl), bypassing surface filters
# --------------------------------------------------------------------------- #
from pentest_subsystem.authz_crawler import CrawlResult, templatize  # noqa: E402


def _crawl_with(identity_id, origin, paths):
    c = CrawlResult(identity_id=identity_id, target_origin=origin)
    for p in paths:
        url = origin + p
        c.requests.append({"method": "GET", "url": url, "url_template": templatize(p),
                           "status": 200, "location": None, "content_type": "text/html",
                           "te": [], "te_hashes": [], "ids": [], "is_form": False,
                           "form_fields": [], "hidden_fields": {}})
    return c


def test_enum_candidates_keeps_endpoint_filter5_drops():
    """An endpoint BOTH principals crawled is dropped by filter 5 but kept by enum_candidates."""
    origin = "http://127.0.0.1:3000"
    crawls = {"adm": _crawl_with("adm", origin, ["/rest/board"]),
              "ali": _crawl_with("ali", origin, ["/rest/board"]),
              PUBLIC_SESSION_REF: _crawl_with(PUBLIC_SESSION_REF, origin, [])}
    surface = {"endpoint_discoveries": [{"path": "/rest/board", "method": "GET"}]}
    crawl_matrix = ams.filter_candidates(crawls, PUBLIC_SESSION_REF)
    enum_matrix = ams.enum_candidates(crawls, surface, PUBLIC_SESSION_REF)
    merged = ams.merge_candidates(crawl_matrix, enum_matrix)
    # filter 5 (F_adm \ F_ali) removes /rest/board from the crawl matrix …
    assert all(r["url_template"] != "/rest/board" for r in crawl_matrix.get(("adm", "ali"), []))
    # … but the union recovers it for cross-principal testing.
    assert any(r["url_template"] == "/rest/board" for r in merged[("adm", "ali")])


def test_merge_with_empty_is_identity():
    origin = "http://127.0.0.1:3000"
    crawls = {"adm": _crawl_with("adm", origin, ["/admin/x"]),
              "ali": _crawl_with("ali", origin, []),
              PUBLIC_SESSION_REF: _crawl_with(PUBLIC_SESSION_REF, origin, [])}
    base = ams.filter_candidates(crawls, PUBLIC_SESSION_REF)
    assert ams.merge_candidates(base, {}) == base       # true no-op (non-regression)


class _BolaHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.server.hits.append(self.path)
        if self.path == "/":
            return self._ok(b"<html><body><div id='app'></div></body></html>")  # SPA shell
        if self.path == "/rest/user/1":
            return self._ok(b"<div>user-one private-alpha</div>")  # VULNERABLE: no owner check
        self.send_response(404)
        self.end_headers()

    def _ok(self, body):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def bola_app():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _BolaHandler)
    httpd.hits = []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    yield httpd, f"http://127.0.0.1:{port}", port
    httpd.shutdown()


def _run_bola(bola_app, enum_surface, tmp_path):
    httpd, origin, port = bola_app
    idents, provider, gw = _setup(origin, port)
    target = {"target_type": "URL", "target_value": origin}
    repo = AuthzMatrixRepository(tmp_path / "dmi.db")
    run = gw.run_authz_matrix_campaign("orch-bola", target, identities=idents,
                                       pairs=_pairs(idents), provider=provider,
                                       envelope_in=True, enum_surface=enum_surface, repository=repo)
    return run, repo.candidates_for(run["run_id"])


def test_spa_bola_not_evaluated_without_enum(bola_app, tmp_path):
    """Non-regression: with no surface the SPA yields no evaluable candidate."""
    run, cands = _run_bola(bola_app, {}, tmp_path)
    assert run["outcome"] == "COMPLETED"
    assert all("/rest/user" not in c["candidate"]["endpoint_template"] for c in cands)


def test_spa_bola_evaluated_via_union(bola_app, tmp_path):
    """Fase C: the enum endpoint is actively fetched AND evaluated as a candidate,
    even though filter 5 would have dropped it (both principals can reach it)."""
    surface = {"endpoint_discoveries": [{"path": "/rest/user/1", "method": "GET"}]}
    httpd, run_cands = bola_app, _run_bola(bola_app, surface, tmp_path)
    run, cands = run_cands
    assert run["outcome"] == "COMPLETED"
    assert ae.verify_ae_authz_run(run)
    assert "/rest/user/1" in httpd[0].hits                     # actively interacted
    # templatize() rewrites the id segment -> endpoint_template "/rest/user/{id}"
    assert any(c["candidate"]["endpoint_template"] == "/rest/user/{id}" for c in cands)


# --------------------------------------------------------------------------- #
# Fase D — provenance + version-bump v2 (verify accepts v1 legacy AND v2)
# --------------------------------------------------------------------------- #
def _cand_core(**extra):
    core = {"candidate_id": "cand-x",
            "pair": {"u1": "a", "u2": "b", "relation": amc.RELATION_BOLA},
            "candidate": {"template": None, "method": "GET", "endpoint_template": "/x",
                          "mutation": amc.MUTATION_M1, "mutated_params": []},
            "validators": [{"id": "V1", "result": "ok", "metric": None}],
            "state": {"s0_digest": None, "s0b_digest": None, "s1_digest": None, "delta_fields": []},
            "verdict": amc.VERDICT_INDETERMINATE, "params": {},
            "rollback_status": amc.ROLLBACK_NOT_NEEDED,
            "crawl_refs": {"u1": None, "u2": None}, "parent_reference": None}
    core.update(extra)
    return core


def _run_core(**extra):
    core = {"run_id": "authzrun-x", "orchestration_id": "o", "target_origin": "http://127.0.0.1:1",
            "tier": "READ", "outcome": "COMPLETED", "pairs": [],
            "summary": {"confirmed": 0, "refuted": 0, "indeterminate": 0, "blocked": 0},
            "requests_performed": 0, "failed_rule_ids": [], "authz_record_refs": [], "crawl_refs": {},
            "semantics": {"authorization_minted": False, "loopback_enforced": True,
                          "environment": "LAB", "external_network_io_performed": False,
                          "stage": "7-BAC-LANE"}}
    core.update(extra)
    return core


def test_candidate_v1_default_v2_with_source_both_verify():
    v1 = amc.seal_candidate(_cand_core())
    v2 = amc.seal_candidate(_cand_core(candidate_source=amc.CANDIDATE_SOURCE_ENUM))
    assert v1["schema_version"] == amc.CANDIDATE_SCHEMA and amc.verify_candidate(v1)
    assert v2["schema_version"] == amc.CANDIDATE_SCHEMA_V2 and amc.verify_candidate(v2)
    assert v1["integrity"]["canonical_sha256"] != v2["integrity"]["canonical_sha256"]  # real bump


def test_candidate_bad_source_raises():
    with pytest.raises(amc.AuthzMatrixError):
        amc.seal_candidate(_cand_core(candidate_source="BOGUS"))


def test_candidate_source_tamper_rejected():
    v2 = amc.seal_candidate(_cand_core(candidate_source=amc.CANDIDATE_SOURCE_ENUM))
    tampered = dict(v2)
    tampered["candidate_source"] = amc.CANDIDATE_SOURCE_CRAWL
    assert not amc.verify_candidate(tampered)


def test_run_v1_default_v2_with_seed_both_verify():
    v1 = amc.seal_run(_run_core())
    v2 = amc.seal_run(_run_core(seed_source=amc.SEED_SOURCE_ENUM, seeded_endpoint_count=3))
    assert v1["schema_version"] == amc.RUN_SCHEMA and amc.verify_run(v1)
    assert v2["schema_version"] == amc.RUN_SCHEMA_V2 and amc.verify_run(v2)
    assert "seed_source" not in v1  # v1 byte-identical shape (non-regression)


def test_gateway_enum_run_is_v3_with_provenance(bola_app, tmp_path):
    surface = {"endpoint_discoveries": [{"path": "/rest/user/1", "method": "GET"}]}
    run, cands = _run_bola(bola_app, surface, tmp_path)
    assert run["schema_version"] == amc.RUN_SCHEMA_V3          # v3 keeps the v2 provenance
    assert run["seed_source"] == amc.SEED_SOURCE_ENUM and run["seeded_endpoint_count"] >= 1
    assert ae.verify_ae_authz_run(run)
    enum_cands = [c for c in cands if c["candidate"]["endpoint_template"] == "/rest/user/{id}"]
    assert enum_cands and all(c.get("candidate_source") == amc.CANDIDATE_SOURCE_ENUM for c in enum_cands)
    assert all(amc.verify_candidate(c) for c in cands)


def test_gateway_noenum_run_has_no_provenance(bola_app, tmp_path):
    run, cands = _run_bola(bola_app, {}, tmp_path)
    assert run["schema_version"] == amc.RUN_SCHEMA_V3          # no surface -> no provenance
    assert "seed_source" not in run
    assert ae.verify_ae_authz_run(run)


# --------------------------------------------------------------------------- #
# Fase 6 — automated gateway-side SPA/API discovery (general, no per-target rules)
# --------------------------------------------------------------------------- #
def test_script_srcs_same_origin_only():
    html = ('<script src="/main.js"></script><script src="/vendor.js"></script>'
            '<script src="https://cdn.evil/x.js"></script><script>inline()</script>')
    assert ae._script_srcs(html, "http://127.0.0.1:3000") == [
        "http://127.0.0.1:3000/main.js", "http://127.0.0.1:3000/vendor.js"]


_JS_BUNDLE = (b"const base='/rest/products';\n"
              b"axios.get('/api/Users');\n"
              b"const u='/api/BasketItems/'+id;\n"      # parametric -> not seeded
              b"routerLink=`/score-board`;\n")          # client route, not a server GET


class _SpaHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _ok(self, body, ctype="text/html"):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.hits.append(self.path)
        if self.path == "/":
            return self._ok(b"<html><head><script src=\"/main.js\"></script></head>"
                            b"<body><div id='app'></div></body></html>")
        if self.path == "/main.js":
            return self._ok(_JS_BUNDLE, "application/javascript")
        if self.path == "/rest/products":
            return self._ok(b"<div>product-catalog alpha beta</div>")
        if self.path == "/api/Users":
            return self._ok(b"<div>users-listing one two</div>")
        self.send_response(404)
        self.end_headers()


@pytest.fixture()
def spa_app():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _SpaHandler)
    httpd.hits = []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    yield httpd, f"http://127.0.0.1:{port}", port
    httpd.shutdown()


def _run_spa(spa_app, *, discover, tmp_path):
    httpd, origin, port = spa_app
    idents, provider, gw = _setup(origin, port)
    target = {"target_type": "URL", "target_value": origin}
    repo = AuthzMatrixRepository(tmp_path / "dmi.db")
    run = gw.run_authz_matrix_campaign("orch-spa", target, identities=idents,
                                       pairs=_pairs(idents), provider=provider,
                                       envelope_in=True, discover_surface=discover, repository=repo)
    return httpd, run, repo.candidates_for(run["run_id"])


def test_discovery_off_by_default_no_bundle_fetch(spa_app, tmp_path):
    """Non-regression: without discover_surface the JS bundle is never fetched."""
    httpd, run, _ = _run_spa(spa_app, discover=False, tmp_path=tmp_path)
    assert run["outcome"] == "COMPLETED"
    assert "/main.js" not in httpd.hits
    assert run["schema_version"] == amc.RUN_SCHEMA_V3 and "seed_source" not in run  # no surface


def test_discovery_finds_and_tests_api_endpoints_from_js(spa_app, tmp_path):
    """Fase 6: the gateway fetches the JS bundle, extracts /rest/products + /api/Users
    (general prefix heuristics), then actively crawls + evaluates them as candidates."""
    httpd, run, cands = _run_spa(spa_app, discover=True, tmp_path=tmp_path)
    assert run["outcome"] == "COMPLETED"
    assert ae.verify_ae_authz_run(run)
    assert "/main.js" in httpd.hits                          # bundle fetched via gateway
    assert "/rest/products" in httpd.hits and "/api/Users" in httpd.hits  # discovered -> crawled
    assert run["schema_version"] == amc.RUN_SCHEMA_V3 and run["seed_source"] == amc.SEED_SOURCE_ENUM
    eps = {c["candidate"]["endpoint_template"] for c in cands}
    assert "/rest/products" in eps                           # discovered endpoint evaluated
    assert all(amc.verify_candidate(c) for c in cands)


# --------------------------------------------------------------------------- #
# Fase M2 — own-id auth-crawl (horizontal BOLA auto-solve, general)
# --------------------------------------------------------------------------- #
def test_body_ids_reads_owner_fields_from_json():
    from pentest_subsystem.authz_crawler import _body_ids
    assert _body_ids({"user": {"id": 4, "name": "x"}}) == ["4"]
    assert _body_ids({"data": [{"id": 7}, {"id": 9}]}) == ["7", "9"]
    assert _body_ids({"total": 123, "page": 2}) == []     # non-owner keys ignored


def test_object_templates_and_ownid_candidates_pure():
    assert ams.object_templates({"object_endpoints": ["/rest/basket/{id}"]}) == {"/rest/basket/{id}"}
    assert ams.object_templates({}) == set()
    origin = "http://127.0.0.1:3000"
    crawls = {"alice": _crawl_with("alice", origin, ["/rest/basket/4"]),
              "bob": _crawl_with("bob", origin, ["/rest/basket/7"]),
              PUBLIC_SESSION_REF: _crawl_with(PUBLIC_SESSION_REF, origin, [])}
    # filter 5 drops the shared {id} template (both principals fetched their own) …
    base = ams.filter_candidates(crawls, PUBLIC_SESSION_REF)
    assert all(r["url_template"] != "/rest/basket/{id}" for r in base.get(("alice", "bob"), []))
    # … ownid_candidates recovers U1's OWN-object request for cross-principal testing.
    own = ams.ownid_candidates(crawls, {"/rest/basket/{id}"}, PUBLIC_SESSION_REF)
    assert any(r["url"] == origin + "/rest/basket/4" for r in own[("alice", "bob")])
    assert ams.ownid_candidates(crawls, set(), PUBLIC_SESSION_REF) == {}   # no-op


_M2_SESS = {"SESS-ALICE-M2": ("4", b"<div>basket-alice apple banana cherry date elderberry</div>"),
            "SESS-BOB-M2": ("7", b"<div>basket-bob xylophone yak zebra wombat vulture</div>")}
_M2_JS = (b"axios.get('/rest/user/whoami');\n"
          b"const b='/rest/basket/'+bid;\n")   # concrete whoami + parametric basket


class _M2Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _uid(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == "sess" and v in _M2_SESS:
                    return _M2_SESS[v][0]
        return None

    def _ok(self, body, ctype="text/html"):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.hits.append(self.path)
        p = self.path
        if p == "/":
            return self._ok(b"<html><head><script src=\"/main.js\"></script></head>"
                            b"<body><div id='app'></div></body></html>")
        if p == "/main.js":
            return self._ok(_M2_JS, "application/javascript")
        if p == "/rest/user/whoami":
            uid = self._uid()
            return self._ok(json.dumps({"user": {"id": int(uid)}}).encode() if uid else b"{}",
                            "application/json")
        if p.startswith("/rest/basket/"):
            bid = p.rsplit("/", 1)[1]
            for _c, (oid, body) in _M2_SESS.items():   # VULNERABLE BOLA: keyed by id, not caller
                if oid == bid:
                    return self._ok(body)
            return self._ok(b"<div>empty-basket</div>")
        self.send_response(404)
        self.end_headers()


def _setup_m2(origin, port):
    vault = InMemoryVault()
    idents = []
    for label, cval in (("alice", "SESS-ALICE-M2"), ("bob", "SESS-BOB-M2")):
        rec, cval = _identity(origin, label, "user", 1, cval)   # both rank 1 -> BOLA
        vault.put(rec["credential_ref"], {"session": {"carrier": "cookie", "name": "sess", "value": cval}})
        idents.append(rec)
    provider = IdentityProvider(vault, RawLoopbackTransport())
    gw = ae.ActiveExploitationGateway(_roe(port), transport=RawLoopbackTransport(),
                                      oracle_fetcher=lambda: {"data": []},
                                      approval_broker=ApprovalBroker(), success_oracle=SuccessOracle())
    return idents, provider, gw


def _pairs_m2(idents):
    m = {i["label"]: i["identity_id"] for i in idents}
    return [(m["alice"], m["bob"]), (m["bob"], m["alice"])]


@pytest.fixture()
def m2_app():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _M2Handler)
    httpd.hits = []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    yield httpd, f"http://127.0.0.1:{port}", port
    httpd.shutdown()


def _run_m2(m2_app, *, probe, tmp_path):
    httpd, origin, port = m2_app
    idents, provider, gw = _setup_m2(origin, port)
    target = {"target_type": "URL", "target_value": origin}
    repo = AuthzMatrixRepository(tmp_path / "dmi.db")
    run = gw.run_authz_matrix_campaign("orch-m2", target, identities=idents,
                                       pairs=_pairs_m2(idents), provider=provider,
                                       envelope_in=True, discover_surface=True,
                                       probe_object_ids=probe, repository=repo)
    return httpd, run, repo.candidates_for(run["run_id"])


def test_probe_off_never_fetches_own_object(m2_app, tmp_path):
    """Non-regression: without probe_object_ids no own-id object endpoint is fetched."""
    httpd, run, _ = _run_m2(m2_app, probe=False, tmp_path=tmp_path)
    assert run["outcome"] == "COMPLETED"
    assert not any(h.startswith("/rest/basket/") for h in httpd.hits)


def test_m2_ownid_crawl_auto_solves_horizontal_bola(m2_app, tmp_path):
    """Fase M2 end-to-end: the gateway discovers the parametric endpoint, observes each
    principal's own id from the whoami BODY, fetches each principal's OWN basket, then the
    DMI-AT oracle confirms horizontal BOLA when the other principal reads it. General."""
    httpd, run, cands = _run_m2(m2_app, probe=True, tmp_path=tmp_path)
    assert run["outcome"] == "COMPLETED"
    assert ae.verify_ae_authz_run(run)
    assert "/rest/basket/4" in httpd.hits and "/rest/basket/7" in httpd.hits   # own-id probe
    by_ep = {}
    for c in cands:
        by_ep.setdefault(c["candidate"]["endpoint_template"], set()).add(c["verdict"])
    assert "CONFIRMED" in by_ep.get("/rest/basket/{id}", set())     # BOLA auto-solved
    assert run["summary"]["confirmed"] >= 1
    assert run["semantics"]["authorization_minted"] is False
    assert all(amc.verify_candidate(c) for c in cands)


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
