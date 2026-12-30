"""Stage 7 BAC Lane — Open Redirect (ROCG-DR) OR-E acceptance: lane + API + panel wiring.

docs/OPEN_REDIRECT_MODULE_DESIGN.md §7/§10. Proves:
  * GET  /redirect/packs is declarative (variant names, never a canary/payload); /redirect/runs is
    read-only and empty on a fresh mission;
  * POST /redirect/request is in the guarded POST list, 403 without the UI token, routes to
    ``request_redirect``;
  * ``request_redirect`` fails closed before minting (unknown pack, bad / non-loopback origin,
    identity required/mismatch, in-flight) and mints ONE L3 card per level for a sweep;
  * the worker end-to-end against a fake loopback DVWA: each level waits for ITS card, runs through
    the gateway under the origin exec lock, persists sealed runs + the axis record;
    an unapproved card → BLOCKED with zero target requests; lane stop halts the tier;
  * MANUAL ONLY (§10): no auto-trigger exists, and the panel never posts on page load;
  * panel assets carry the section, and bac.js still persists no secret to web storage.
"""
from __future__ import annotations

import json
import os
import sys

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest  # noqa: E402

from pentest_subsystem import bac_lane_api as a  # noqa: E402
from pentest_subsystem import bac_lane_service as bl  # noqa: E402
from pentest_subsystem import redirect_probe_contract as oc  # noqa: E402
from pentest_subsystem import redirect_target_packs as rp  # noqa: E402
from pentest_subsystem.authz_transport import RawLoopbackTransport  # noqa: E402
from pentest_subsystem.l3_approval_repository import L3ApprovalRepository, l3_sidecar_path_for  # noqa: E402
from pentest_subsystem.web_ui import WEB_ROOT  # noqa: E402
from tests.test_stage7_bac_or_gateway import _roe, srv  # noqa: E402,F401  (fixture re-export)

STAGE_7_BAC_OR_E_ACCEPTANCE = "apts-stage7-bac-or-rocg-dr-lane-api-ui-acceptance-v1"
OID = "paorch-" + "e" * 48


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
    def __init__(self, service, path, *, body=None, headers=None):
        self.service, self.path, self._body = service, path, body
        self.headers = _Headers(headers or {"Host": "127.0.0.1:8790"})
        self.sent = None

    def _send_json(self, status, payload):
        self.sent = (status, payload)

    def _read_json(self):
        return self._body


def _good_headers():
    return {"Host": "127.0.0.1:8790", "Origin": "http://127.0.0.1:8790",
            "Content-Type": "application/json", "X-APTS-UI-Token": a._UI_TOKEN}


def _svc(tmp_path):
    return _Service(tmp_path / "pentest_subsystem.db")


# --------------------------------------------------------------------------- #
# API surface
# --------------------------------------------------------------------------- #
def test_redirect_packs_are_declarative(tmp_path):
    hl = _Handler(_svc(tmp_path), a.PREFIX + "/redirect/packs")
    assert a.handle_get(hl) is True
    status, body = hl.sent
    assert status == 200
    assert [p["pack_id"] for p in body["packs"]] == [p["pack_id"] for p in rp.catalog()]
    blob = json.dumps(body).lower()
    assert ".invalid" not in blob and "apts-canary" not in blob and "/apts-or-" not in blob
    one = body["packs"][0]
    assert one["param"] == "redirect" and one["level"] == "low" and one["host_axis"] is False


def test_redirect_runs_readonly_and_empty(tmp_path):
    hl = _Handler(_svc(tmp_path), a.PREFIX + "/redirect/runs?orchestration_id=" + OID)
    assert a.handle_get(hl) is True
    assert hl.sent == (200, {"runs": [], "axis": None})


def test_redirect_paths_registered():
    assert {"/redirect/packs", "/redirect/runs"} <= set(a._GET_PATHS)
    assert "/redirect/request" in a._POST_PATHS
    assert "/redirect/request" in a.API_SEMANTICS["only_target_touching_surface"]


def test_redirect_request_without_token_is_403(tmp_path):
    h = {"Host": "127.0.0.1:8790", "Origin": "http://127.0.0.1:8790", "Content-Type": "application/json"}
    hl = _Handler(_svc(tmp_path), a.PREFIX + "/redirect/request",
                  body={"orchestration_id": OID, "pack_id": "dvwa-open-redirect-low"}, headers=h)
    assert a.handle_post(hl) is True and hl.sent[0] == 403


def test_redirect_request_routes_to_service(tmp_path, monkeypatch):
    captured = {}

    def fake(svc, oid, **kw):
        captured.update(kw, oid=oid)
        return {"bac_lane": "REDIRECT_UNKNOWN_PACK", "pack_id": kw.get("pack_id")}
    monkeypatch.setattr(a._bl, "request_redirect", fake)
    hl = _Handler(_svc(tmp_path), a.PREFIX + "/redirect/request", headers=_good_headers(),
                  body={"orchestration_id": OID, "pack_id": "p", "sweep": True,
                        "target_origin": "http://127.0.0.1", "identity_id": "", "mission_id": None})
    assert a.handle_post(hl) is True
    assert hl.sent[0] == 200 and captured["oid"] == OID
    assert captured["sweep"] is True and captured["target_origin"] == "http://127.0.0.1"
    assert captured["identity_id"] is None                     # empty select -> no identity


# --------------------------------------------------------------------------- #
# request_redirect fail-closed (nothing minted)
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("kw,expect", [
    ({"pack_id": "nope", "target_origin": "http://127.0.0.1"}, "REDIRECT_UNKNOWN_PACK"),
    ({"pack_id": "dvwa-open-redirect-low", "target_origin": "ftp://127.0.0.1"}, "REDIRECT_BAD_ORIGIN"),
    ({"pack_id": "dvwa-open-redirect-low", "target_origin": "http://127.0.0.1/dvwa"}, "REDIRECT_BAD_ORIGIN"),
    ({"pack_id": "dvwa-open-redirect-low"}, "REDIRECT_BAD_ORIGIN"),
    ({"pack_id": "dvwa-open-redirect-low", "target_origin": "http://example.com"}, "BLOCKED"),
    ({"pack_id": "dvwa-open-redirect-low", "target_origin": "http://127.0.0.1",
      "identity_id": "ghost"}, "NEEDS_IDENTITY"),
    ({"sweep": True, "pack_id": "juice-redirect-to", "target_origin": "http://127.0.0.1:3000"},
     "REDIRECT_NO_AXIS"),
])
def test_request_redirect_fails_closed_before_minting(tmp_path, kw, expect):
    launched = []
    out = bl.request_redirect(_svc(tmp_path), OID, launcher=launched.append,
                              identities_getter=lambda: [], **kw)
    assert out["bac_lane"] == expect, out
    assert launched == []


def test_request_redirect_identity_origin_mismatch(tmp_path):
    ident = {"identity_id": "i1", "state": "APPROVED", "target_origin": "http://127.0.0.1:3000"}
    out = bl.request_redirect(_svc(tmp_path), OID, pack_id="dvwa-open-redirect-low",
                              target_origin="http://127.0.0.1", identity_id="i1",
                              launcher=lambda fn: None, identities_getter=lambda: [ident])
    assert out == {"bac_lane": "BLOCKED", "reason": "IDENTITY_ORIGIN_MISMATCH"}


def test_request_redirect_sweep_mints_one_card_per_level_and_is_single_flight(tmp_path):
    launched = []
    svc = _svc(tmp_path)
    out = bl.request_redirect(svc, OID, sweep=True, target_origin="http://127.0.0.1",
                              launcher=launched.append)
    try:
        assert out["bac_lane"] == "AWAITING_L3_REDIRECT"
        assert out["pack_ids"] == [f"dvwa-open-redirect-{lv}" for lv in rp.DVWA_LEVELS]
        assert len(set(out["approval_ids"])) == 4 and len(launched) == 1
        again = bl.request_redirect(svc, OID, sweep=True, target_origin="http://127.0.0.1",
                                    launcher=launched.append)
        assert again["bac_lane"] == "IN_FLIGHT" and len(launched) == 1
    finally:
        with bl._INFLIGHT_LOCK:
            bl._INFLIGHT.discard("or:" + OID)


# --------------------------------------------------------------------------- #
# worker end-to-end (fake loopback DVWA)
# --------------------------------------------------------------------------- #
def _approve_all(broker, aid):
    broker.approve(aid, approver="human")
    return "APPROVED"


def test_lane_sweep_end_to_end(srv, tmp_path, monkeypatch):
    httpd, origin = srv
    monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a_, **k: _roe(origin))
    svc = _svc(tmp_path)
    out = bl.request_redirect(svc, OID, sweep=True, target_origin=origin, launcher=lambda fn: fn(),
                              awaiter=_approve_all, transport=RawLoopbackTransport())
    assert out["bac_lane"] == "AWAITING_L3_REDIRECT", out
    runs = {r["pack_id"]: r for r in bl.redirect_runs(svc, OID)}
    assert len(runs) == 4 and all(oc.verify_run(r) for r in runs.values())
    assert runs["dvwa-open-redirect-low"]["classification"] == oc.CONFIRMED_OPEN_REDIRECT
    assert runs["dvwa-open-redirect-medium"]["bypass_profile"] == [oc.V_PROTO_REL]
    assert runs["dvwa-open-redirect-high"]["bypass_profile"] == [oc.V_TOKEN_QUERY_SEG]
    assert runs["dvwa-open-redirect-impossible"]["classification"] == oc.NOT_APPLICABLE
    assert sum(r["requests_performed"] for r in runs.values()) == len(httpd.log)
    axis = bl.redirect_axis(svc, OID)
    assert axis["classification"] == oc.AXIS_REDIRECT_DIVERGENT and oc.verify_axis(axis)
    with bl._INFLIGHT_LOCK:
        assert ("or:" + OID) not in bl._INFLIGHT                       # worker released the slot
    # the API read surface returns the same sealed runs, re-verified on read
    hl = _Handler(svc, a.PREFIX + "/redirect/runs?orchestration_id=" + OID)
    a.handle_get(hl)
    assert len(hl.sent[1]["runs"]) == 4 and all(r["verify"] for r in hl.sent[1]["runs"])
    assert hl.sent[1]["axis"]["classification"] == oc.AXIS_REDIRECT_DIVERGENT


def test_lane_unapproved_card_is_blocked_zero_io(srv, tmp_path, monkeypatch):
    httpd, origin = srv
    monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a_, **k: _roe(origin))
    svc = _svc(tmp_path)
    bl.request_redirect(svc, OID, pack_id="dvwa-open-redirect-low", target_origin=origin,
                        launcher=lambda fn: fn(), awaiter=lambda b, aid: "DECLINED",
                        transport=RawLoopbackTransport())
    runs = bl.redirect_runs(svc, OID)
    assert len(runs) == 1 and runs[0]["classification"] == oc.BLOCKED
    assert runs[0]["reason"] == "REVIEW_REQUIRED_L3" and httpd.log == []


def test_lane_waits_for_origin_lock(srv, tmp_path, monkeypatch):
    httpd, origin = srv
    monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a_, **k: _roe(origin))
    svc = _svc(tmp_path)
    lock = bl._probe_exec_lock(origin)
    lock.acquire()
    try:
        target = {"target_type": "URL", "target_value": origin}
        from pentest_subsystem.l3_approval_service import PersistentApprovalBroker
        broker = PersistentApprovalBroker(L3ApprovalRepository(l3_sidecar_path_for(svc.repository.sqlite_path)))
        pack = rp.dvwa_pack("low")
        card = broker.request_approval(action_class="ACTIVE_EXPLOITATION",
                                       primitive_id=oc.primitive_id(pack["pack_id"]), target=target,
                                       http_method="GET", orchestration_id=OID, reversible=True, nonce="x")
        res = bl.run_redirect_worker(svc, OID, target, legs=[{"pack": pack, "approval_id": card["approval_id"]}],
                                     awaiter=_approve_all, transport=RawLoopbackTransport(), lock_wait_s=0.05)
        assert res["legs"][0]["bac_lane"] == "REDIRECT_ORIGIN_BUSY" and httpd.log == []
    finally:
        lock.release()


def test_lane_stop_halts_redirect_tier(tmp_path):
    class _GW:
        halted = False

        def halt(self):
            self.halted = True
    gw = _GW()
    bl._GATEWAYS["or:" + OID] = gw
    try:
        with bl._INFLIGHT_LOCK:
            bl._INFLIGHT.add("or:" + OID)
        out = bl.stop(_svc(tmp_path), OID)
        assert gw.halted is True and out["halted"] is True
        assert bl._STOPPED_OR.get(OID) is True
    finally:
        bl._GATEWAYS.pop("or:" + OID, None)
        bl._STOPPED_OR.pop(OID, None)
        with bl._INFLIGHT_LOCK:
            bl._INFLIGHT.discard("or:" + OID)


# --------------------------------------------------------------------------- #
# MANUAL ONLY (§10) + panel assets
# --------------------------------------------------------------------------- #
def test_no_auto_trigger_for_redirect():
    names = [n for n in dir(bl) if "auto" in n.lower() and ("redirect" in n.lower() or "_or" in n.lower())]
    assert names == []
    import inspect
    src = inspect.getsource(bl)
    for fn in ("_chain_after_auto_csrf", "_chain_after_auto_ssrf", "maybe_server_auto_fi"):
        body = inspect.getsource(getattr(bl, fn))
        assert "request_redirect" not in body, fn
    assert src.count("request_redirect(") == 1                         # only its own definition


def test_panel_has_open_redirect_section():
    html = (WEB_ROOT / "bac.html").read_text(encoding="utf-8")
    assert 'id="bac-or-card"' in html and "bac.js?v=ssrf-diag-1" in html
    for el in ("bac-or-pack", "bac-or-origin", "bac-or-identity", "bac-or-run", "bac-or-sweep",
               "bac-or-reload", "bac-or-runs", "bac-or-axis", "bac-or-state"):
        assert 'id="' + el + '"' in html
    js = (WEB_ROOT / "bac.js").read_text(encoding="utf-8")
    for fn in ("loadOrPacks", "loadOrRuns", "loadOrIdentities", "requestOr", "renderOrRun", "renderOrAxis"):
        assert fn in js
    assert '"/redirect/request"' in js and '"/redirect/packs"' in js and '"/redirect/runs"' in js
    assert "localStorage" not in js and "sessionStorage" not in js
    # page load only reads: requestOr is wired to the two buttons and nowhere else
    assert js.count("requestOr(") == 3        # definition + 2 click handlers
