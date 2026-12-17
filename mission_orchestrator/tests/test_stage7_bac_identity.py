"""WS-BAC-LANE acceptance B0 — credential vault + sealed test identities.

Proves: seal/verify round-trip + deterministic ids; strict recipe validation
(cross-origin / non-loopback / foreign placeholder rejected); the DRAFT ->
PENDING_APPROVAL -> APPROVED lifecycle against the real L3 approval plane, with
a recipe change on an APPROVED identity forcing a re-DRAFT; a vault-unavailable
upsert is rejected with nothing written; and — the core safety property — no
secret (password, session cookie value) ever appears in the sealed record, the
SQLite sidecar bytes, or ``repr(service)`` (prompt rule 6).

Run: python3 tests/test_stage7_bac_identity.py  (or via pytest)
"""
import os
import sys

os.environ["APTS_ALLOW_INMEMORY_VAULT"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import authz_identity_contract as idc
from pentest_subsystem.authz_credential_vault import InMemoryVault, CredentialVaultError
from pentest_subsystem.authz_identity_repository import AuthzIdentityRepository
from pentest_subsystem.authz_identity_service import AuthzIdentityService, IdentityServiceError
from pentest_subsystem.l3_approval_repository import L3ApprovalRepository
from pentest_subsystem.l3_approval_service import PersistentApprovalBroker
from pentest_subsystem import l3_approval_contract as lac

STAGE_7_BAC_B0_ACCEPTANCE = "apts-stage7-bac-b0-vault-identity-acceptance-v1"

_ORIGIN = "http://127.0.0.1:3000"
_PASSWORD = "S3cr3t-UNIQUE-xyz"
_COOKIE = "COOKIE-UNIQUE-abc"

_JSON_BEARER = {
    "kind": "JSON_BEARER",
    "login_url": _ORIGIN + "/rest/user/login",
    "method": "POST",
    "body_template": {"email": "{username}", "password": "{password}"},
    "token_json_path": "authentication.token",
    "header": "Authorization: Bearer {token}",
    "success_check": "status_in:200..299",
}
_SESSION_PASTE = {
    "kind": "SESSION_PASTE",
    "cookie_name": "PHPSESSID",
    "success_check": "cookie_present",
}


def _svc(tmp_path):
    repo = AuthzIdentityRepository(tmp_path / "ids.db")
    return AuthzIdentityService(repo), repo


# --------------------------- contract ---------------------------------------
def test_seal_verify_and_deterministic_id():
    recipe = idc.normalize_auth_recipe(_JSON_BEARER, target_origin=_ORIGIN)
    core = {
        "identity_id": idc.identity_id(_ORIGIN, "juice-admin"),
        "label": "juice-admin", "target_origin": _ORIGIN, "role_label": "admin",
        "role_rank": 2, "auth_recipe": recipe, "credential_kind": "PASSWORD",
        "credential_ref": "apts-dmi-at/" + idc.identity_id(_ORIGIN, "juice-admin"),
        "username_hint": idc.mask_username("admin@juice-sh.op"),
        "state": idc.STATE_DRAFT, "approval_id": None,
        "last_login_check": None, "expires_at": None,
    }
    rec = idc.seal_identity(core)
    assert idc.verify_identity(rec)
    tampered = dict(rec)
    tampered["role_rank"] = 9
    assert not idc.verify_identity(tampered)
    assert idc.identity_id(_ORIGIN, "juice-admin") == idc.identity_id(_ORIGIN, "juice-admin")
    assert idc.identity_id(_ORIGIN, "a") != idc.identity_id(_ORIGIN, "b")


def test_mask_username():
    assert idc.mask_username("admin@juice-sh.op").startswith("ad")
    assert idc.mask_username("admin@juice-sh.op").endswith("op")
    assert "*" * 4 in idc.mask_username("abcdefgh")
    assert idc.mask_username("abc") == "a****"


def test_recipe_rejects_cross_origin_nonloopback_and_foreign_placeholder():
    cross = dict(_JSON_BEARER, login_url="http://127.0.0.1:9999/login")
    with pytest.raises(idc.IdentityContractError):
        idc.normalize_auth_recipe(cross, target_origin=_ORIGIN)
    external = dict(_JSON_BEARER, login_url="http://example.com/login")
    with pytest.raises(idc.IdentityContractError):
        idc.normalize_auth_recipe(external, target_origin=_ORIGIN)
    foreign = dict(_JSON_BEARER, body_template={"email": "{evil}"})
    with pytest.raises(idc.IdentityContractError):
        idc.normalize_auth_recipe(foreign, target_origin=_ORIGIN)
    with pytest.raises(idc.IdentityContractError):
        idc.normalize_auth_recipe(dict(_JSON_BEARER, unknown_field=1), target_origin=_ORIGIN)


# --------------------------- secret hygiene ---------------------------------
def test_no_secret_in_record_sqlite_or_repr(tmp_path):
    svc, repo = _svc(tmp_path)
    vault = InMemoryVault()
    pw_rec = svc.upsert({
        "label": "juice-admin", "target_origin": _ORIGIN, "role_label": "admin",
        "role_rank": 2, "credential_kind": "PASSWORD", "auth_recipe": _JSON_BEARER,
        "username": "admin@juice-sh.op", "password": _PASSWORD,
    }, vault=vault)
    sess_rec = svc.upsert({
        "label": "dvwa-session", "target_origin": _ORIGIN, "role_label": "user",
        "role_rank": 1, "credential_kind": "SESSION_PASTE", "auth_recipe": _SESSION_PASTE,
        "session_value": _COOKIE,
    }, vault=vault)

    # record carries only a credential_ref, no secret
    assert pw_rec["credential_ref"] == "apts-dmi-at/" + pw_rec["identity_id"]
    assert pw_rec["username_hint"] == idc.mask_username("admin@juice-sh.op")

    blob = (tmp_path / "ids.db").read_bytes()
    blob += repr(svc).encode("utf-8")
    for r in repo.list():
        blob += idc.__name__.encode()  # harmless
        import json
        blob += json.dumps(r).encode("utf-8")
    assert _PASSWORD.encode() not in blob
    assert _COOKIE.encode() not in blob
    assert b"admin@juice-sh.op" not in blob  # full username never persisted

    # but the vault does hold the secret for the provider to read later
    assert vault.get(pw_rec["credential_ref"])["password"] == _PASSWORD
    assert vault.get(sess_rec["credential_ref"])["session"]["value"] == _COOKIE


def test_vault_unavailable_rejects_upsert_without_writing(tmp_path):
    svc, repo = _svc(tmp_path)

    class _Down:
        def available(self):
            return False

        def put(self, *a, **k):
            raise AssertionError("must not be called when unavailable")

        def get(self, *a, **k):
            raise KeyError

        def delete(self, *a, **k):
            pass

    with pytest.raises(IdentityServiceError):
        svc.upsert({
            "label": "x", "target_origin": _ORIGIN, "role_label": "user", "role_rank": 1,
            "credential_kind": "PASSWORD", "auth_recipe": _JSON_BEARER,
            "username": "u", "password": _PASSWORD,
        }, vault=_Down())
    assert repo.list() == []


# --------------------------- lifecycle --------------------------------------
def test_lifecycle_draft_pending_approved_and_rechange_redrafts(tmp_path):
    svc, repo = _svc(tmp_path)
    vault = InMemoryVault()
    l3_repo = L3ApprovalRepository(tmp_path / "l3.db")
    broker = PersistentApprovalBroker(l3_repo)

    rec = svc.upsert({
        "label": "juice-admin", "target_origin": _ORIGIN, "role_label": "admin",
        "role_rank": 2, "credential_kind": "PASSWORD", "auth_recipe": _JSON_BEARER,
        "username": "admin@juice-sh.op", "password": _PASSWORD,
    }, vault=vault)
    iid = rec["identity_id"]
    assert rec["state"] == idc.STATE_DRAFT

    pending = svc.request_approval(iid, broker=broker, orchestration_id="orch-1", mission_id="m-1")
    assert pending["state"] == idc.STATE_PENDING
    approval_id = pending["approval_id"]
    assert approval_id

    # still pending until a human approves
    assert svc.refresh_state(iid, l3_repo=l3_repo)["state"] == idc.STATE_PENDING

    broker.approve(approval_id, approver="human-approver")
    approved = svc.refresh_state(iid, l3_repo=l3_repo)
    assert approved["state"] == idc.STATE_APPROVED
    assert svc.approved_identities(_ORIGIN)[0]["identity_id"] == iid

    # a recipe/role change on an APPROVED identity re-drafts it
    redraft = svc.upsert({
        "label": "juice-admin", "target_origin": _ORIGIN, "role_label": "admin",
        "role_rank": 3, "credential_kind": "PASSWORD", "auth_recipe": _JSON_BEARER,
        "username": "admin@juice-sh.op", "password": _PASSWORD,
    }, vault=vault)
    assert redraft["state"] == idc.STATE_DRAFT
    assert redraft["approval_id"] is None


def test_reconcile_pending_flips_approved_card_and_persists(tmp_path):
    # The UI never calls refresh_state per-id; reconcile_pending walks PENDING identities,
    # pulls the L3 verdict, and PERSISTS the new state so approved_identities sees it after.
    svc, repo = _svc(tmp_path)
    vault = InMemoryVault()
    l3_repo = L3ApprovalRepository(tmp_path / "l3.db")
    broker = PersistentApprovalBroker(l3_repo)
    rec = svc.upsert({
        "label": "juice-user", "target_origin": _ORIGIN, "role_label": "user",
        "role_rank": 1, "credential_kind": "PASSWORD", "auth_recipe": _JSON_BEARER,
        "username": "user@juice-sh.op", "password": _PASSWORD,
    }, vault=vault)
    iid = rec["identity_id"]
    pending = svc.request_approval(iid, broker=broker, orchestration_id="orch-1", mission_id="m-1")

    # before approval, reconcile leaves it PENDING
    assert [r["state"] for r in svc.reconcile_pending(l3_repo=l3_repo) if r["identity_id"] == iid] == [idc.STATE_PENDING]

    broker.approve(pending["approval_id"], approver="human-approver")
    reconciled = svc.reconcile_pending(l3_repo=l3_repo)
    assert next(r for r in reconciled if r["identity_id"] == iid)["state"] == idc.STATE_APPROVED
    # persisted: a fresh read (no refresh_state call) now sees APPROVED
    assert repo.get(iid)["state"] == idc.STATE_APPROVED
    assert svc.approved_identities(_ORIGIN)[0]["identity_id"] == iid


def test_revoke_deletes_vault_and_marks_revoked(tmp_path):
    svc, repo = _svc(tmp_path)
    vault = InMemoryVault()
    rec = svc.upsert({
        "label": "juice-admin", "target_origin": _ORIGIN, "role_label": "admin",
        "role_rank": 2, "credential_kind": "PASSWORD", "auth_recipe": _JSON_BEARER,
        "username": "admin@juice-sh.op", "password": _PASSWORD,
    }, vault=vault)
    iid = rec["identity_id"]
    revoked = svc.revoke(iid, vault=vault)
    assert revoked["state"] == idc.STATE_REVOKED
    with pytest.raises(CredentialVaultError):
        vault.get(rec["credential_ref"])


def test_delete_purges_vault_and_removes_record(tmp_path):
    svc, repo = _svc(tmp_path)
    vault = InMemoryVault()
    rec = svc.upsert({
        "label": "juice-admin", "target_origin": _ORIGIN, "role_label": "admin",
        "role_rank": 2, "credential_kind": "PASSWORD", "auth_recipe": _JSON_BEARER,
        "username": "admin@juice-sh.op", "password": _PASSWORD,
    }, vault=vault)
    iid = rec["identity_id"]
    out = svc.delete(iid, vault=vault)
    assert out["deleted"] is True and out["identity_id"] == iid
    # unlike revoke, the record is GONE from the sidecar entirely…
    assert not repo.exists(iid)
    with pytest.raises(KeyError):
        repo.get(iid)
    assert svc.list() == []
    # …and the vault secret is purged.
    with pytest.raises(CredentialVaultError):
        vault.get(rec["credential_ref"])


def test_delete_missing_identity_is_idempotent_noop(tmp_path):
    svc, _ = _svc(tmp_path)
    out = svc.delete("ident-" + "0" * 16, vault=InMemoryVault())
    assert out["deleted"] is False and out["reason"] == "not_found"


if __name__ == "__main__":
    import pytest as _pt
    raise SystemExit(_pt.main([__file__, "-q"]))
