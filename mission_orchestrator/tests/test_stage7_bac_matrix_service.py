"""WS-BAC-LANE acceptance B3 — crawler + pure filter/mutation/ordering.

Proves: a repeated crawl yields a byte-identical sealed record; logout links are
not requested and non-GET forms are never sent (recorded as templates only); the
A2CT other-user filter produces F_{admin,user} exactly on a synthetic fixture;
M2 only swaps same-shape observed ids and never a CSRF param; ordering is
deterministic; and dry_run_matrix estimates the matrix with no I/O.

Run: python3 tests/test_stage7_bac_matrix_service.py  (or via pytest)
"""
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import authz_matrix_service as svc
from pentest_subsystem import authz_matrix_contract as amc
from pentest_subsystem.authz_crawler import crawl, CrawlResult
from pentest_subsystem.authz_transport import RawLoopbackTransport

STAGE_7_BAC_B3_ACCEPTANCE = "apts-stage7-bac-b3-matrix-service-acceptance-v1"

_ROOT = (b'<html><body>'
         b'<a href="/admin/users">Users</a>'
         b'<a href="/about">About</a>'
         b'<a href="/profile/1">Profile</a>'
         b'<a href="/logout">Logout</a>'
         b'<form action="/useredit" method="post">'
         b'<input type="hidden" name="id" value="1">'
         b'<input type="hidden" name="user_token" value="TOK">'
         b'<input name="name" value="">'
         b'</form></body></html>')


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _ok(self, body):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.hits.append(("GET", self.path))
        if self.path == "/":
            return self._ok(_ROOT)
        if self.path == "/admin/users":
            return self._ok(b"<table><td>alice</td><td>bob</td></table>")
        if self.path == "/about":
            return self._ok(b"<div>About us static</div>")
        if self.path == "/profile/1":
            return self._ok(b"<div>Profile One</div>")
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        self.server.hits.append(("POST", self.path))
        self.send_response(200)
        self.end_headers()


@pytest.fixture()
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.hits = []
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    origin = f"http://127.0.0.1:{httpd.server_address[1]}"
    yield httpd, origin
    httpd.shutdown()


# --------------------------- crawler ----------------------------------------
def test_repeat_crawl_identical_digest_and_guards(server):
    httpd, origin = server
    tx = RawLoopbackTransport()
    r1 = crawl(tx, [origin + "/"], origin=origin, max_pages=20, max_depth=3, identity_id="ident-a")
    sha1 = r1.crawl_record()["integrity"]["canonical_sha256"]
    httpd.hits.clear()
    r2 = crawl(tx, [origin + "/"], origin=origin, max_pages=20, max_depth=3, identity_id="ident-a")
    sha2 = r2.crawl_record()["integrity"]["canonical_sha256"]
    assert sha1 == sha2
    # logout link never requested; the POST form never sent
    assert all(p != "/logout" for (_m, p) in httpd.hits)
    assert all(m != "POST" for (m, _p) in httpd.hits)
    # the non-GET form was recorded as a template
    forms = [r for r in r2.requests if r.get("is_form")]
    assert forms and forms[0]["url_template"] == "/useredit"


# --------------------------- filters ----------------------------------------
def _req(url, method="GET", is_form=False, hidden=None, template=None):
    from urllib.parse import urlsplit
    return {"method": method, "url": url,
            "url_template": template or urlsplit(url).path,
            "status": 200, "location": None, "content_type": "text/html",
            "te": [], "te_hashes": [], "ids": [], "is_form": is_form,
            "form_fields": list((hidden or {}).keys()), "hidden_fields": hidden or {}}


def _crawl(iid, reqs):
    c = CrawlResult(iid, "http://127.0.0.1:3000")
    c.requests = reqs
    return c


def test_other_user_filter_a2ct_fixture():
    admin = _crawl("admin", [_req("http://127.0.0.1:3000/admin/users"),
                             _req("http://127.0.0.1:3000/about")])
    user = _crawl("user", [_req("http://127.0.0.1:3000/about")])
    public = _crawl("public", [_req("http://127.0.0.1:3000/about")])
    matrix = svc.filter_candidates({"admin": admin, "user": user, "public": public}, "public")
    templates = [r["url_template"] for r in matrix[("admin", "user")]]
    assert templates == ["/admin/users"]
    # public owns nothing
    assert all(u1 != "public" for (u1, _u2) in matrix)


# --------------------------- mutation + order -------------------------------
def test_m2_same_shape_only_and_order():
    req = _req("http://127.0.0.1:3000/profile/1", template="/profile/{id}")
    ids = {"admin": [("num", "1")], "user": [("num", "2")], "x": [("uuid", "abcdef01-2345-6789-abcd-ef0123456789")]}
    cands = svc.mutate(req, ids, "admin", "user")
    m2 = [c for c in cands if c["mutation"] == "M2"]
    assert len(m2) == 1
    assert m2[0]["url"].endswith("/profile/2")
    assert all("abcdef01" not in c["url"] for c in m2)


def test_m3_never_mutates_csrf_and_order_deterministic():
    form = _req("http://127.0.0.1:3000/useredit", method="POST", is_form=True,
                hidden={"id": "1", "user_token": "TOK"}, template="/useredit")
    ids = {"victim": [("num", "1")], "attacker": [("num", "2")]}
    cands = svc.mutate(form, ids, "victim", "attacker")
    m3 = [c for c in cands if c["mutation"] == "M3"]
    assert m3, "expected an M3 owner-field tamper"
    for c in m3:
        assert c["mutated_params"] == ["id"]
        assert c["body"]["user_token"] == "TOK"  # CSRF never mutated
    for c in cands:
        c["relation"] = amc.RELATION_BOLA
    assert svc.order(cands) == svc.order(list(reversed(cands)))


def test_dry_run_matrix_no_io():
    enum = {"endpoint_discoveries": [
        {"attributes": {"endpoint": "/admin/users", "method": "GET"}},
        {"attributes": {"endpoint": "/profile/1", "method": "GET"}},
        {"attributes": {"endpoint": "/useredit", "method": "POST"}},
    ], "object_reference_params": ["id"]}
    out = svc.dry_run_matrix(enum, [{"id": "admin"}, {"id": "user"}],
                             [("admin", "user", amc.RELATION_BFLA)])
    assert out["status"] == "DRY_RUN_MATRIX"
    assert out["target_io_performed"] is False
    assert out["estimated_requests"] == len(out["candidates"]) > 0


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
