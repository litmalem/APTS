"""WS-BAC-LANE acceptance B7 — BAC Lane API guards + UI asset safety.

Proves the three POST guards (loopback Origin/Referer, per-process UI token,
JSON content-type) all fail-closed to 403; that the identity upsert and listing
NEVER echo a secret (grep over every response body); that the ASSETS serve
bac.html/.js/.css; and that bac.js never persists a secret to web storage.

Run: python3 tests/test_stage7_bac_api_ui.py  (or via pytest)
"""
import json
import os
import sys

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import bac_lane_api as a
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.web_ui import ASSETS, WEB_ROOT

STAGE_7_BAC_B7_ACCEPTANCE = "apts-stage7-bac-b7-api-ui-acceptance-v1"

_ORIGIN = "http://127.0.0.1:3000"
_PASSWORD = "PWD-UNIQUE-grep-xyz"
_COOKIE = "COOKIE-UNIQUE-grep-abc"
_USERNAME = "admin-UNIQUE-grep@lab.local"
_JSON_BEARER = {"kind": "JSON_BEARER", "login_url": _ORIGIN + "/rest/user/login", "method": "POST",
                "body_template": {"email": "{username}", "password": "{password}"},
                "token_json_path": "authentication.token", "header": "Authorization: Bearer {token}",
                "success_check": "status_in:200..299"}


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


@pytest.fixture()
def inmem_vault(monkeypatch):
    v = InMemoryVault()
    monkeypatch.setattr(a, "default_vault", lambda: v)
    return v


# --------------------------- POST guards (403) ------------------------------
def test_post_without_token_is_403(tmp_path):
    h = dict(_good_headers()); h.pop("X-APTS-UI-Token")
    hl = _Handler(_svc(tmp_path), a.PREFIX + "/lane/stop", body={"orchestration_id": "x"}, headers=h)
    assert a.handle_post(hl) is True
    assert hl.sent[0] == 403 and "orchestration_id" not in json.dumps(hl.sent[1])


def test_post_wrong_origin_is_403(tmp_path):
    h = dict(_good_headers()); h["Origin"] = "http://evil.example.com"
    hl = _Handler(_svc(tmp_path), a.PREFIX + "/lane/stop", body={"orchestration_id": "x"}, headers=h)
    assert a.handle_post(hl) is True
    assert hl.sent[0] == 403


def test_post_wrong_content_type_is_403(tmp_path):
    h = dict(_good_headers()); h["Content-Type"] = "text/plain"
    hl = _Handler(_svc(tmp_path), a.PREFIX + "/lane/stop", body={"orchestration_id": "x"}, headers=h)
    assert a.handle_post(hl) is True
    assert hl.sent[0] == 403


def test_non_loopback_host_is_403(tmp_path):
    h = dict(_good_headers()); h["Host"] = "10.0.0.5:8790"; h["Origin"] = "http://10.0.0.5:8790"
    hl = _Handler(_svc(tmp_path), a.PREFIX + "/lane/stop", body={"orchestration_id": "x"}, headers=h)
    assert a.handle_post(hl) is True
    assert hl.sent[0] == 403


# --------------------------- session token ----------------------------------
def test_session_returns_ui_token(tmp_path):
    hl = _Handler(_svc(tmp_path), a.PREFIX + "/session")
    assert a.handle_get(hl) is True
    assert hl.sent[0] == 200 and hl.sent[1]["ui_token"] == a._UI_TOKEN


# --------------------------- upsert / list: no secret -----------------------
def _upsert_payload():
    return {"label": "adminu", "target_origin": _ORIGIN, "role_label": "admin", "role_rank": 2,
            "credential_kind": "PASSWORD", "auth_recipe": _JSON_BEARER,
            "username": _USERNAME, "password": _PASSWORD}


def test_upsert_response_has_no_secret(tmp_path, inmem_vault):
    hl = _Handler(_svc(tmp_path), a.PREFIX + "/identities/upsert",
                  body=_upsert_payload(), headers=_good_headers())
    assert a.handle_post(hl) is True
    status, body = hl.sent
    assert status == 200
    blob = json.dumps(body)
    for secret in (_PASSWORD, _COOKIE):
        assert secret not in blob
    # the credential is in the vault, not the record
    assert any(_PASSWORD in v for v in inmem_vault._store.values())


def test_identities_listing_has_no_secret(tmp_path, inmem_vault):
    up = _Handler(_svc(tmp_path), a.PREFIX + "/identities/upsert",
                  body=_upsert_payload(), headers=_good_headers())
    a.handle_post(up)
    hl = _Handler(_svc(tmp_path), a.PREFIX + "/identities?target_origin=" + _ORIGIN)
    assert a.handle_get(hl) is True
    status, body = hl.sent
    assert status == 200
    blob = json.dumps(body)
    assert _PASSWORD not in blob and _COOKIE not in blob and _USERNAME not in blob


def test_semantics_declares_no_secret_no_token(tmp_path):
    hl = _Handler(_svc(tmp_path), a.PREFIX + "/semantics")
    assert a.handle_get(hl) is True
    sem = hl.sent[1]["api_semantics"]
    assert sem["authorization_minted"] is False
    assert sem["token_returned_to_caller"] is False
    assert sem["secrets_returned"] is False


# --------------------------- assets -----------------------------------------
def test_assets_registered_and_present():
    for path, (name, mime) in (("/pentest/bac/", ("bac.html", "text/html")),
                               ("/pentest/bac.js", ("bac.js", "text/javascript")),
                               ("/pentest/bac.css", ("bac.css", "text/css"))):
        assert ASSETS.get(path) == (name, mime)
        assert (WEB_ROOT / name).is_file()


def test_bac_js_does_not_persist_secrets_to_web_storage():
    src = (WEB_ROOT / "bac.js").read_text(encoding="utf-8")
    assert "localStorage" not in src
    assert "sessionStorage" not in src
    # password/session inputs are cleared after submit
    assert 'f.password.value = ""' in src and 'f.session_value.value = ""' in src


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
