"""SDPS-0 acceptance — target-agnostic BAC Lane: the READ-tier crawl follows same-origin 3xx.

Trigger (live, DVNA :9091): every principal's ``GET /`` was ``302 -> /learn`` (or ``/login``
for public) with a plain-text body, so the crawl stopped at one entry and the READ tier made
0 evaluations. ``follow_redirects`` resolves the ``Location`` against the page URL and
enqueues it (GET, depth+1, same budget) — no per-target rule.

  * OFF (default) -> byte-identical: a redirect-only landing page yields one entry.
  * ON -> same-origin target crawled; cross-origin / do_not_call / static targets never sent.
  * Deterministic: same inputs -> same request sequence.
  * Gateway: the DVNA-like app gives 0 evaluations OFF and > 0 evaluations ON.
"""
from __future__ import annotations

import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pytest

import test_stage7_bac_gateway_read as gr
from pentest_subsystem import active_exploitation_execution as ae
from pentest_subsystem import authz_crawler as crawler
from pentest_subsystem.approval_broker import ApprovalBroker
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_identity_provider import IdentityProvider, PUBLIC_SESSION_REF
from pentest_subsystem.authz_matrix_repository import AuthzMatrixRepository
from pentest_subsystem.authz_transport import RawLoopbackTransport
from pentest_subsystem.cae_success_oracle import SuccessOracle

STAGE_7_BAC_SDPS_0_ACCEPTANCE = "apts-stage7-bac-sdps-0-follow-redirect-acceptance-v1"

ORIGIN = "http://127.0.0.1:9091"


# --------------------------------------------------------------------------- pure crawler
def _fake_site(routes):
    sent = []

    def send(desc):
        url = desc["url"]
        sent.append(url)
        path = url[len(ORIGIN):] or "/"
        code, loc, body = routes.get(path, (404, None, ""))
        headers = {"content_type": "text/html"}
        if loc:
            headers["location"] = loc
        return {"status_code": code, "headers": headers, "body_text": body}
    return send, sent


_ROUTES = {
    "/": (302, "/learn", "Found. Redirecting to /learn"),
    "/learn": (200, None, '<html><a href="/app/profile">p</a></html>'),
    "/app/profile": (200, None, "<html>me</html>"),
    "/off": (302, "http://evil.example/x", "Found."),
    "/bye": (302, "/logout", "Found."),
    "/img": (302, "/static/a.png", "Found."),
    "/abs": (301, ORIGIN + "/app/profile", "Moved"),
}


def _templates(res):
    return sorted(r["url_template"] for r in res.requests)


def test_off_is_byte_identical_single_entry():
    send, sent = _fake_site(_ROUTES)
    res = crawler.crawl(send, [ORIGIN + "/"], origin=ORIGIN)
    assert sent == [ORIGIN + "/"]
    assert _templates(res) == ["/"]


def test_on_follows_same_origin_location():
    send, sent = _fake_site(_ROUTES)
    res = crawler.crawl(send, [ORIGIN + "/"], origin=ORIGIN, follow_redirects=True)
    assert _templates(res) == ["/", "/app/profile", "/learn"]
    assert sent == [ORIGIN + "/", ORIGIN + "/learn", ORIGIN + "/app/profile"]


def test_on_absolute_same_origin_location_followed():
    send, sent = _fake_site(_ROUTES)
    crawler.crawl(send, [ORIGIN + "/abs"], origin=ORIGIN, follow_redirects=True)
    assert sent == [ORIGIN + "/abs", ORIGIN + "/app/profile"]


@pytest.mark.parametrize("start", ["/off", "/bye", "/img"])
def test_on_never_sends_cross_origin_blocked_or_static(start):
    send, sent = _fake_site(_ROUTES)
    crawler.crawl(send, [ORIGIN + start], origin=ORIGIN, follow_redirects=True)
    assert sent == [ORIGIN + start]


def test_on_respects_max_depth_and_budget():
    send, sent = _fake_site(_ROUTES)
    crawler.crawl(send, [ORIGIN + "/"], origin=ORIGIN, follow_redirects=True, max_depth=0)
    assert sent == [ORIGIN + "/"]
    send, sent = _fake_site(_ROUTES)
    crawler.crawl(send, [ORIGIN + "/"], origin=ORIGIN, follow_redirects=True, max_pages=2)
    assert len(sent) == 2


def test_on_is_deterministic_and_record_verifies():
    from pentest_subsystem import authz_matrix_contract as amc
    recs = []
    for _ in range(2):
        send, _sent = _fake_site(_ROUTES)
        res = crawler.crawl(send, [ORIGIN + "/"], origin=ORIGIN, follow_redirects=True,
                            identity_id="u1")
        recs.append(res.crawl_record())
    assert recs[0] == recs[1]
    assert recs[0]["schema_version"] == amc.CRAWL_SCHEMA and amc.verify_crawl(recs[0])


# --------------------------------------------------------------------------- gateway (DVNA-like)
_SESS = {"SESS-A-SDPS": "alice", "SESS-B-SDPS": "bob"}


class _Dvna(BaseHTTPRequestHandler):
    """Express-like LAB app: landing page is only a redirect; real surface behind it."""

    def log_message(self, *a):
        pass

    def _who(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == "sess":   # gr._identity recipe cookie name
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
        self.server.hits.append(self.path)
        who, p = self._who(), self.path
        if p == "/":
            if who is None:
                return self._send(302, b"Found. Redirecting to /login", "text/plain", "/login")
            return self._send(302, b"Found. Redirecting to /learn", "text/plain", "/learn")
        if who is None:
            return self._send(302, b"Found.", "text/plain", "/login")
        if p == "/learn":
            return self._send(200, b'<html><body><a href="/app/admin/users">Users</a>'
                                   b'<a href="/app/products">Products</a></body></html>')
        if p == "/app/admin/users":
            # missing access control: every authenticated user sees the admin list
            return self._send(200, b"<html><table><tr><td>alice</td><td>admin</td></tr>"
                                   b"<tr><td>bob</td><td>user</td></tr></table></html>")
        if p == "/app/products":
            return self._send(200, b"<html><ul><li>widget</li></ul></html>")
        return self._send(404)


@pytest.fixture()
def dvna():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Dvna)
    httpd.hits = []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    yield httpd, f"http://127.0.0.1:{port}", port
    httpd.shutdown()


def _run(origin, port, tmp_path, *, on):
    vault, idents = InMemoryVault(), []
    for label, role, rank, cval in (("alice", "admin", 2, "SESS-A-SDPS"),
                                     ("bob", "user", 1, "SESS-B-SDPS")):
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
    pairs = [(ids["alice"], ids["bob"]), (ids["alice"], PUBLIC_SESSION_REF)]
    target = {"target_type": "URL", "target_value": origin}
    repo = AuthzMatrixRepository(tmp_path / f"authz-{on}.sqlite3")
    run = gw.run_authz_matrix_campaign(
        "orch-sdps0", target, identities=idents, pairs=pairs, provider=provider,
        approval_token=gr._token(broker, target), repository=repo, follow_redirects=on)
    run = dict(run, evaluations=len(repo.candidates_for(run["run_id"])))
    return run, repo


def test_gateway_off_reproduces_live_zero_evaluations(dvna, tmp_path):
    httpd, origin, port = dvna
    run, repo = _run(origin, port, tmp_path, on=False)
    assert run["evaluations"] == 0
    assert "/learn" not in httpd.hits


def test_gateway_on_reaches_surface_behind_redirect(dvna, tmp_path):
    httpd, origin, port = dvna
    run, repo = _run(origin, port, tmp_path, on=True)
    assert "/learn" in httpd.hits and "/app/admin/users" in httpd.hits
    assert "/login" not in httpd.hits            # do_not_call: never sent
    assert run["evaluations"] > 0
    crawls = repo.crawls_for_run(run["run_id"])
    owner = [c for c in crawls.values() if c["identity_id"] != PUBLIC_SESSION_REF]
    assert owner and all({"/learn", "/app/admin/users"} <=
                         {e["url_template"] for e in c["entries"]} for c in owner)


def test_gateway_on_is_deterministic(dvna, tmp_path):
    httpd, origin, port = dvna
    a, _ = _run(origin, port, tmp_path / "a", on=True)
    b, _ = _run(origin, port, tmp_path / "b", on=True)
    assert a["evaluations"] == b["evaluations"]
    assert a.get("summary") == b.get("summary")
