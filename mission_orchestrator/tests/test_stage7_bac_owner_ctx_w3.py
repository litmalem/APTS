"""WS-BAC-LANE acceptance W3 — owner context from the login response.

Juice returns the basket id as `bid` in the LOGIN body (`{authentication:{token,bid,umail}}`)
and nowhere a crawled GET reaches. This proves the IdentityProvider captures owner refs from
that body (field-labelled, so `bid` is told apart from the user `id`), exposes them, and that
`derive_owner_ctx` turns them into the per-identity owner context the write plan needs.

Run: python3 tests/test_stage7_bac_owner_ctx_w3.py  (or via pytest)
"""
import json
import os
import sys

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import authz_identity_contract as idc
from pentest_subsystem import bac_write_synthesis as bws
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_identity_provider import IdentityProvider, PUBLIC_SESSION_REF

STAGE_7_BAC_W3_ACCEPTANCE = "apts-stage7-bac-w3-owner-ctx-acceptance-v1"
_ORIGIN = "http://127.0.0.1:3000"
_RECIPE = {"kind": "JSON_BEARER", "login_url": _ORIGIN + "/rest/user/login", "method": "POST",
           "body_template": {"email": "{username}", "password": "{password}"},
           "token_json_path": "authentication.token",
           "header": "Authorization: Bearer {token}", "success_check": "status_in:200..299"}


def _identity(label, bid):
    iid = idc.identity_id(_ORIGIN, label)
    return {"identity_id": iid, "label": label, "target_origin": _ORIGIN,
            "auth_recipe": idc.normalize_auth_recipe(_RECIPE, target_origin=_ORIGIN),
            "credential_ref": "apts-dmi-at/" + iid}, iid


def _provider(login_body):
    vault = InMemoryVault()

    def send(desc):
        body = login_body
        return {"status_code": 200, "body_json": body,
                "body_text": json.dumps(body), "headers": {"set_cookie_names": []},
                "_raw_set_cookies": []}

    return IdentityProvider(vault, send), vault


def test_provider_captures_bid_from_login_body():
    body = {"authentication": {"token": "tok-abc", "bid": 6, "umail": "u@x"}}
    provider, vault = _provider(body)
    ident, iid = _identity("victim", 6)
    vault.put(ident["credential_ref"], {"username": "u@x", "password": "pw"})
    ref = provider.login(ident)
    fields = provider.login_fields(ref)
    assert fields.get("bid") == "6"                      # basket id, field-labelled
    assert ("num", "6") in provider.owner_object_ids(ref)
    assert provider.owner_object_ids(PUBLIC_SESSION_REF) == []   # public owns nothing


def test_token_not_leaked_as_owner_id():
    body = {"authentication": {"token": "tok-abc", "bid": 6}}
    provider, vault = _provider(body)
    ident, _ = _identity("victim", 6)
    vault.put(ident["credential_ref"], {"username": "u@x", "password": "pw"})
    ref = provider.login(ident)
    # the bearer token is not an owner-id field -> never captured as an object ref
    assert "tok-abc" not in dict(provider.login_fields(ref)).values()


def test_derive_owner_ctx_from_login_fields():
    login_fields = {"id-victim": {"bid": "6", "id": "21"}, "id-attacker": {"bid": "7", "id": "22"},
                    "id-nobasket": {"id": "99"}}
    ctx = bws.derive_owner_ctx(_ORIGIN + "/", login_fields, owner_ref_source="bid",
                               extra={"product_id": 1})
    assert ctx["id-victim"] == {"origin": _ORIGIN, "owner_ref": 6, "product_id": 1}
    assert ctx["id-attacker"]["owner_ref"] == 7
    assert "id-nobasket" not in ctx                      # no bid -> no own object to replay


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
