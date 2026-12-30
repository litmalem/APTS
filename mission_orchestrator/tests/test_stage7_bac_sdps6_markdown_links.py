"""SDPS-6 acceptance — target-agnostic BAC Lane: crawl raw Markdown links + per-oid SDPS binding.

Trigger (live, DVNA :9091, paorch-ff3b8e49…): the READ crawl reached only the 14 ``/learn/*``
documentation pages. DVNA writes its exercise links as raw Markdown
(``[SQL Injection: User Search](/app/usersearch)``) rendered to ``<a>`` only in the browser by
showdown.js, so the HTML parser never saw ``/app/*`` -> no forms/params -> 0 synthesized packs
-> WRITE NO_APPLICABLE_PRESET, CSRF/SSRF/FI NO_PACK. Separately, the content-addressed
``synthesis_id`` of an identical re-crawl stayed bound to the FIRST orchestration, so the
panel showed ``available: false`` for the new one.

  * ``markdown_links`` OFF (default) -> byte-identical crawl (Markdown text ignored).
  * ON -> same-origin Markdown targets crawled under the SAME filters (cross-origin,
    do_not_call, static never sent); ``<script>``/``<style>`` content never read as Markdown.
  * Deterministic: same inputs -> same request sequence.
  * Lane passes ``markdown_links=True`` to the READ campaign.
  * SDPS repo: an identical synthesis saved for a second orchestration is ``latest()`` for it,
    sealed records unchanged; legacy rows without a binding remain readable.
"""
from __future__ import annotations

import copy
import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import authz_crawler as crawler
from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import bac_surface_pack_synthesis as sdps
from pentest_subsystem.active_exploitation_execution import ActiveExploitationGateway
from pentest_subsystem.authz_identity_provider import PUBLIC_SESSION_REF
from pentest_subsystem.bac_surface_synthesis_repository import SurfaceSynthesisRepository

STAGE_7_BAC_SDPS_6_ACCEPTANCE = "apts-stage7-bac-sdps-6-markdown-links-acceptance-v1"

ORIGIN = "http://127.0.0.1:9091"
OID_A = "paorch-" + "a" * 48
OID_B = "paorch-" + "b" * 48

_SCENARIO = (
    "<html><body><div class='markdown'>\n"
    "* [SQL Injection: User Search](/app/usersearch)\n"
    "* [Command Injection: Network Connectivity Test](/app/ping \"ping\")\n"
    "* [Edit User](./../app/useredit)\n"
    "* [OWASP](https://www.owasp.org/index.php/Testing)\n"
    "* [Bye](/logout)\n"
    "* [Logo](/assets/logo.png)\n"
    "* [Mail](mailto:a@b.c) [Anchor](#top) [JS](javascript:alert(1))\n"
    "* [Protocol-relative](//evil.example/x)\n"
    "* [Entity](/app/calc&#63;x=1)\n"
    "</div>\n"
    "<script>var a=[0]; a[0](/app/fromscript); x[1](\"/app/fromscript2\")</script>\n"
    "<a href='/learn/vulnerability/a1_injection'>a1</a>\n"
    "</body></html>")

_ROUTES = {
    "/learn": (200, _SCENARIO),
    "/learn/vulnerability/a1_injection": (200, "<html>a1 [Admin](/app/admin)</html>"),
    "/app/usersearch": (200, "<html><form method='post' action='/app/usersearch'>"
                             "<input name='login'></form></html>"),
    "/app/ping": (200, "<html>ping</html>"),
    "/app/useredit": (200, "<html>edit</html>"),
    "/app/admin": (200, "<html>admin</html>"),
    "/app/calc": (200, "<html>calc</html>"),
}


def _fake_site(routes, content_type="text/html"):
    sent = []

    def send(desc):
        url = desc["url"]
        sent.append(url)
        path = url[len(ORIGIN):] or "/"
        code, body = routes.get(path.split("?", 1)[0], (404, ""))
        return {"status_code": code, "headers": {"content_type": content_type}, "body_text": body}
    return send, sent


def _paths(sent):
    return sorted(u[len(ORIGIN):] for u in sent)


# --------------------------------------------------------------------------- pure extractor
def test_markdown_link_targets_pure():
    got = crawler.markdown_link_targets(_SCENARIO)
    assert got[:3] == ["/app/usersearch", "/app/ping", "./../app/useredit"]
    assert "https://www.owasp.org/index.php/Testing" in got        # filtered later (cross-origin)
    assert "/app/calc?x=1" in got                                    # entity unescaped
    assert not any(t.startswith(("mailto:", "#", "javascript:")) for t in got)
    assert not any("fromscript" in t for t in got)                  # <script> ignored
    assert crawler.markdown_link_targets(_SCENARIO) == got          # deterministic
    assert crawler.markdown_link_targets(None) == [] and crawler.markdown_link_targets("x") == []


# --------------------------------------------------------------------------- crawler
def test_off_is_byte_identical():
    send, sent = _fake_site(_ROUTES)
    res = crawler.crawl(send, [ORIGIN + "/learn"], origin=ORIGIN)
    assert _paths(sent) == ["/learn", "/learn/vulnerability/a1_injection"]
    assert sorted(r["url_template"] for r in res.requests) == \
        ["/learn", "/learn/vulnerability/a1_injection"]


def test_on_follows_same_origin_markdown_only():
    send, sent = _fake_site(_ROUTES)
    res = crawler.crawl(send, [ORIGIN + "/learn"], origin=ORIGIN, markdown_links=True)
    paths = _paths(sent)
    assert {"/app/usersearch", "/app/ping", "/app/useredit", "/app/admin",
            "/app/calc?x=1"} <= set(paths)
    assert not any("logout" in p or p.endswith(".png") or "fromscript" in p for p in paths)
    assert all(u.startswith(ORIGIN + "/") for u in sent)            # never cross-origin
    forms = [r for r in res.requests if r.get("is_form")]
    assert [(f["method"], f["url_template"], f["form_fields"]) for f in forms] == \
        [("POST", "/app/usersearch", ["login"])]                    # recorded, never sent POST


def test_on_ignored_for_non_html_and_respects_depth():
    api = {"/learn": (200, '{"readme": "see [Admin](/app/admin)"}'),
           "/app/admin": (200, "{}")}
    send, sent = _fake_site(api, content_type="application/json")
    crawler.crawl(send, [ORIGIN + "/learn"], origin=ORIGIN, markdown_links=True)
    assert _paths(sent) == ["/learn"]                                # JSON body: no Markdown
    send, sent = _fake_site(_ROUTES)
    crawler.crawl(send, [ORIGIN + "/learn"], origin=ORIGIN, markdown_links=True, max_depth=0)
    assert _paths(sent) == ["/learn"]


def test_account_recovery_pages_never_crawled():
    md = ("<html><div class='markdown'>[Forgot](/forgotpw) "
          "[Reset](/resetpw?login=user&token=ee11cbb19052e40b07aac0ca060c23ee) "
          "[Search](/app/usersearch)</div><a href='/ResetPW'>r</a></html>")
    routes = {"/learn": (200, md), "/forgotpw": (200, "<html>f</html>"),
              "/resetpw": (200, "<html>r</html>"), "/app/usersearch": (200, "<html>s</html>")}
    send, sent = _fake_site(routes)
    crawler.crawl(send, [ORIGIN + "/learn", ORIGIN + "/forgotpw"], origin=ORIGIN,
                  markdown_links=True)
    assert _paths(sent) == ["/app/usersearch", "/learn"]           # seeds blocked too
    assert {"forgotpw", "resetpw"} <= set(crawler.DEFAULT_DO_NOT_CALL)


def test_on_deterministic_sequence():
    s1, sent1 = _fake_site(_ROUTES)
    s2, sent2 = _fake_site(_ROUTES)
    r1 = crawler.crawl(s1, [ORIGIN + "/learn"], origin=ORIGIN, markdown_links=True)
    r2 = crawler.crawl(s2, [ORIGIN + "/learn"], origin=ORIGIN, markdown_links=True)
    assert sent1 == sent2 and r1.crawl_record() == r2.crawl_record()


def test_gateway_campaign_accepts_flag():
    import inspect
    params = inspect.signature(ActiveExploitationGateway.run_authz_matrix_campaign).parameters
    assert "markdown_links" in params and params["markdown_links"].default is False


# --------------------------------------------------------------------------- lane wiring
class _Svc:
    def __init__(self, path):
        self.repository = type("R", (), {"sqlite_path": str(path)})()


@pytest.fixture()
def _no_chain(monkeypatch):
    for name in ("maybe_server_auto_write", "maybe_server_auto_csrf", "maybe_server_auto_ssrf",
                 "maybe_server_auto_fi"):
        monkeypatch.setattr(bl, name, lambda *a, **k: None)
    bl._INFLIGHT.clear()
    yield
    bl._INFLIGHT.clear()
    bl._GATEWAYS.clear()


def test_lane_passes_markdown_links(tmp_path, _no_chain):
    seen = {}

    def _campaign(oid, target, **kw):
        seen.update(kw)
        return {"outcome": "COMPLETED", "run_id": "authzrun-1"}

    def _no_sweep(*a, **k):
        raise AssertionError("no axis sweep for an unrecognised target")

    idents = [{"identity_id": f"ident-{i}", "label": f"u{i}", "role_rank": i,
               "auth_recipe": {"login_url": ORIGIN + "/login"}} for i in range(2)]
    inputs = {"mission_id": "m-6", "orchestration_id": OID_A,
              "target": {"target_type": "URL", "target_value": ORIGIN}, "enum_output": {}}
    out = bl.run_lane_worker(_Svc(tmp_path / "pentest_subsystem.db"), OID_A, inputs, idents,
                             vault=object(), run_campaign=_campaign, run_sweep=_no_sweep,
                             approval_token="appr-6")
    assert out.get("error") is None, out
    assert seen["markdown_links"] is True and seen["follow_redirects"] is True


# --------------------------------------------------------------------------- SDPS binding
def _view():
    page = lambda p: {"method": "GET", "url": ORIGIN + p, "status": 200, "location": None,
                      "content_type": "text/html", "is_form": False}
    return sdps.build_surface_view(ORIGIN, {
        "ident-a": {"requests": [page("/learn"), page("/app/show?page=about.html")]},
        PUBLIC_SESSION_REF: {"requests": [page("/learn")]}})


def _save(repo, view, oid):
    repo.save_view(view, orchestration_id=oid)
    return repo.save_synthesis(sdps.synthesize(view), orchestration_id=oid)


def test_identical_synthesis_binds_to_second_orchestration(tmp_path):
    repo = SurfaceSynthesisRepository(tmp_path / "x_bac_sdps.db")
    v = _view()
    assert _save(repo, v, OID_A) is True
    assert repo.latest(OID_B) is None
    assert _save(repo, copy.deepcopy(v), OID_B) is False           # record already exists ...
    got_b = repo.latest(OID_B)                                     # ... but now bound to B
    assert got_b is not None and got_b == repo.latest(OID_A)
    assert got_b[1] == sdps.synthesize(v)                          # sealed record unchanged
    with sqlite3.connect(tmp_path / "x_bac_sdps.db") as conn:
        assert conn.execute("SELECT COUNT(*) FROM bac_surface_syntheses").fetchone()[0] == 1
        _save(repo, v, OID_B)                                      # re-save: no duplicate bind
        rows = conn.execute("SELECT orchestration_id FROM bac_surface_bindings "
                            "ORDER BY seq").fetchall()
    assert [r[0] for r in rows] == [OID_A, OID_B]


def test_overview_available_for_second_orchestration(tmp_path):
    db = tmp_path / "pentest_subsystem.db"
    sink_a, sink_b = bl._sdps_sink(str(db), OID_A), bl._sdps_sink(str(db), OID_B)
    sink_a(_view())
    sink_b(_view())
    ov = bl.synthesized_overview(_Svc(db), OID_B)
    assert ov["available"] is True and ov["verify"] is True and ov["replay"] is True


def test_legacy_row_without_binding_still_readable(tmp_path):
    path = tmp_path / "x_bac_sdps.db"
    repo = SurfaceSynthesisRepository(path)
    _save(repo, _view(), OID_A)
    with sqlite3.connect(path) as conn:
        conn.execute("DELETE FROM bac_surface_bindings")           # pre-SDPS-6 store
    assert repo.latest(OID_A) is not None and repo.latest(OID_B) is None


def test_tampered_bound_synthesis_fails_closed(tmp_path):
    path = tmp_path / "x_bac_sdps.db"
    repo = SurfaceSynthesisRepository(path)
    v = _view()
    _save(repo, v, OID_A)
    _save(repo, v, OID_B)
    with sqlite3.connect(path) as conn:
        sid, body = conn.execute("SELECT synthesis_id, record_json FROM "
                                 "bac_surface_syntheses").fetchone()
        conn.execute("UPDATE bac_surface_syntheses SET record_json = ? WHERE synthesis_id = ?",
                     (body.replace('"sdps-v', '"sdps-x'), sid))
    assert repo.latest(OID_B) is None and repo.latest(OID_A) is None


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q", "--basetemp=.pytest-tmp"]))
