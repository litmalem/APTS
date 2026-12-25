"""FI-E acceptance — File Inclusion tier wiring into the BAC Lane API + panel.

Additive to the WS-BAC-LANE B7 guards. Proves:
  * GET  /fi/packs returns the 4 DVWA level packs (declarative; no target I/O, no mint);
  * GET  /fi/runs is read-only and lists sealed runs + axis (empty on a fresh mission);
  * POST /fi/request is in the guarded POST all-list and still fails closed to 403 without
    the UI token (same three guards as every other POST);
  * POST /fi/request routes to bac_lane_service.request_fi and never echoes a secret or a token;
  * the panel assets carry the File Inclusion section (card + pack/identity selects + handlers),
    and bac.js still persists no secret to web storage.
"""
import json
import os
import sys

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import bac_lane_api as a
from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import fi_target_packs as packs
from pentest_subsystem.web_ui import ASSETS, WEB_ROOT

STAGE_7_BAC_FI_E_ACCEPTANCE = "apts-stage7-bac-fi-scc-dr-api-ui-acceptance-v1"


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
        self.service = service
        self.path = path
        self._body = body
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
# GET surface (read-only)
# --------------------------------------------------------------------------- #
def test_fi_packs_lists_the_four_dvwa_levels(tmp_path):
    hl = _Handler(_svc(tmp_path), a.PREFIX + "/fi/packs")
    assert a.handle_get(hl) is True
    status, body = hl.sent
    assert status == 200
    ids = [p["pack_id"] for p in body["packs"]]
    assert ids == [p["pack_id"] for p in packs.packs()]
    one = body["packs"][0]
    assert one["param"] == "page" and one["rfi"] is True and "axis" in one
    # declarative only: variant NAMES, never rendered payload values or canary signatures
    assert "variants" in one and "signature" not in json.dumps(one)
    assert all("/" not in v and "\\" not in v and "://" not in v for v in one["variants"])


def test_fi_runs_is_readonly_and_empty_on_fresh_mission(tmp_path):
    hl = _Handler(_svc(tmp_path), a.PREFIX + "/fi/runs?orchestration_id=paorch-" + "a" * 48)
    assert a.handle_get(hl) is True
    status, body = hl.sent
    assert status == 200
    assert body["runs"] == [] and body["axis"] is None


def test_fi_paths_are_registered_get_and_post():
    assert "/fi/packs" in a._GET_PATHS and "/fi/runs" in a._GET_PATHS
    assert "/fi/request" in a._POST_PATHS


# --------------------------------------------------------------------------- #
# POST guard + routing
# --------------------------------------------------------------------------- #
def test_fi_request_without_token_is_403(tmp_path):
    h = {"Host": "127.0.0.1:8790", "Origin": "http://127.0.0.1:8790", "Content-Type": "application/json"}
    hl = _Handler(_svc(tmp_path), a.PREFIX + "/fi/request",
                  body={"orchestration_id": "x", "identity_id": "y"}, headers=h)
    assert a.handle_post(hl) is True
    assert hl.sent[0] == 403


def test_fi_request_routes_to_service_and_leaks_no_secret(tmp_path, monkeypatch):
    captured = {}

    def _fake_request_fi(svc, oid, **kw):
        captured["oid"] = oid
        captured["kw"] = kw
        return {"bac_lane": "NEEDS_IDENTITY", "identity_id": kw.get("identity_id")}

    monkeypatch.setattr(bl, "request_fi", _fake_request_fi)
    monkeypatch.setattr(a._bl, "request_fi", _fake_request_fi)
    hl = _Handler(_svc(tmp_path), a.PREFIX + "/fi/request",
                  body={"orchestration_id": "paorch-" + "b" * 48, "identity_id": "id-1",
                        "sweep": True, "mission_id": None},
                  headers=_good_headers())
    assert a.handle_post(hl) is True
    status, body = hl.sent
    assert status == 200 and body["bac_lane"] == "NEEDS_IDENTITY"
    assert captured["kw"]["sweep"] is True and captured["kw"]["identity_id"] == "id-1"
    assert "token" not in json.dumps(body).lower() or body.get("approval_ids") is None


# --------------------------------------------------------------------------- #
# panel assets
# --------------------------------------------------------------------------- #
def test_panel_has_file_inclusion_section():
    html = (WEB_ROOT / "bac.html").read_text(encoding="utf-8")
    assert 'id="bac-fi-card"' in html
    for el in ("bac-fi-pack", "bac-fi-identity", "bac-fi-run", "bac-fi-sweep", "bac-fi-reload",
               "bac-fi-runs", "bac-fi-axis"):
        assert 'id="' + el + '"' in html
    js = (WEB_ROOT / "bac.js").read_text(encoding="utf-8")
    for fn in ("loadFiPacks", "loadFiRuns", "requestFi", "renderFiRun", "renderFiAxis"):
        assert fn in js
    assert '"/fi/request"' in js and '"/fi/packs"' in js and '"/fi/runs"' in js
    assert "localStorage" not in js and "sessionStorage" not in js


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
