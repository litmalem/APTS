"""CB-0 acceptance — crawler mencatat field kosong + surface view v3 (blank_credential_fields).

Rancangan: docs/RANCANGAN_BAC_WRITE_CREDENTIAL_BLANK_GENERIC_GATING.md §4.1, §7 (CB-0).

  * crawler: NAMA input text-like/password yang dirender KOSONG -> ``blank_fields`` (in-memory;
    nilai tak pernah disimpan; record crawl ter-seal tak berubah).
  * surface view v3: FORM membawa ``blank_credential_fields`` = field credential yang kosong.
    Password yang dirender BERISI tidak masuk (form itu tetap di-drop D2 nantinya).
  * id v3 terikat schema -> tak bentrok dengan baris v2 tersimpan (repo append-only).
  * legacy: record v2 yang sudah tersimpan tetap terverifikasi (read-only), tamper -> False.
  * synthesis: sejak CB-1 (sdps-v5) form useredit-like jadi pack WRITE; password berisi tetap di-drop.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pentest_subsystem import authz_crawler as crawler
from pentest_subsystem import bac_surface_pack_synthesis as sdps
from pentest_subsystem import bac_surface_synthesis_contract as c
from pentest_subsystem.authz_identity_provider import PUBLIC_SESSION_REF
from pentest_subsystem.bac_surface_synthesis_repository import SurfaceSynthesisRepository
from pentest_subsystem.boundary_contract import _with_integrity, sha256_hex

STAGE_7_BAC_CB_0_ACCEPTANCE = "apts-stage7-bac-cb-0-blank-credential-view-acceptance-v1"

O = "http://127.0.0.1:9091"
OID = "paorch-" + "c" * 48

# DVNA-like /app/useredit (views/app/useredit.ejs shape)
USEREDIT_HTML = (
    '<html><form id="editUser" action="/app/useredit" method="post">'
    '<input type="hidden" name="id" value="7" />'
    '<input type="text" name="name" value="Alice" />'
    '<input type="text" name="email" value="alice@lab.test" />'
    '<input type="password" name="password" placeholder="Enter new password" />'
    '<input type="password" name="cpassword" value="" />'
    '<input type="submit" value="Submit" />'
    '</form>'
    '<form action="/app/prefilledpw" method="post">'
    '<input type="hidden" name="id" value="7" /><input name="nick" value="al" />'
    '<input type="password" name="password" value="hunter2" />'
    '</form>'
    '<form action="/app/note" method="post"><input name="note"></form></html>')


def _send(html):
    def send(desc):
        return {"status_code": 200, "headers": {"content_type": "text/html"}, "body_text": html}
    return send


def _crawl():
    return crawler.crawl(_send(USEREDIT_HTML), [O + "/app/useredit"], origin=O)


def _forms(res):
    return {r["url"].replace(O, ""): r for r in res.requests if r["is_form"]}


# --------------------------------------------------------------------------- crawler
def test_crawler_records_blank_field_names_only_and_seal_unchanged():
    res = _crawl()
    f = _forms(res)
    ue = f["/app/useredit"]
    assert ue["blank_fields"] == ["password", "cpassword"]     # empty / no value attr
    assert ue["prefilled_fields"] == ["name", "email"]
    assert "id" not in ue["blank_fields"]                      # hidden never "blank"
    pw = f["/app/prefilledpw"]
    assert pw["blank_fields"] == []                            # password rendered WITH value
    assert f["/app/note"]["blank_fields"] == ["note"]
    rec = res.crawl_record()
    blob = sdps.canonical_json(rec)
    assert "hunter2" not in blob and "blank" not in blob
    assert all(set(e) == {"method", "url_template", "status", "location_digest", "te_hashes",
                          "ids_observed_digest", "content_type"} for e in rec["entries"])


# --------------------------------------------------------------------------- view v3
def _view():
    res = _crawl()
    return sdps.build_surface_view(O, {"ident-a": res, "ident-b": res,
                                       PUBLIC_SESSION_REF: {"requests": []}})


def _obs(view, path):
    return next(o for o in view["observations"] if o.get("kind") == c.OBS_FORM
                and o.get("path") == path)


def test_view_v3_carries_blank_credential_fields():
    view = _view()
    assert view["schema_version"] == "apts-bac-surface-view-v3" == c.SURFACE_VIEW_SCHEMA
    assert view["integrity"]["hash_domain"] == "APTS_STAGE7_BAC_SURFACE_VIEW_V3"
    assert c.verify_surface_view(view)
    ue = _obs(view, "/app/useredit")
    assert ue["credential_fields"] == ["cpassword", "password"]
    assert ue["blank_credential_fields"] == ["cpassword", "password"]
    pw = _obs(view, "/app/prefilledpw")
    assert pw["credential_fields"] == ["password"] and pw["blank_credential_fields"] == []
    # non-credential blank fields are NOT projected (only credential names matter)
    assert _obs(view, "/app/note")["blank_credential_fields"] == []
    assert "hunter2" not in sdps.canonical_json(view)


def test_view_v3_deterministic_and_id_bound_to_schema():
    a, b = _view(), _view()
    assert a == b
    obs_sha = sha256_hex(a["observations"])
    assert a["surface_view_id"] == c.surface_view_id(O, obs_sha)
    assert a["surface_view_id"] != c.surface_view_id(O, obs_sha, c.SURFACE_VIEW_SCHEMA_V2)


def test_v3_tamper_fails_closed():
    view = _view()
    bad = dict(view, observations=[dict(o) for o in view["observations"]])
    _obs(bad, "/app/prefilledpw")["blank_credential_fields"] = ["password"]
    assert not c.verify_surface_view(bad)
    assert not c.verify_surface_view(dict(view, schema_version="apts-bac-surface-view-v9"))


# --------------------------------------------------------------------------- legacy v2
def _legacy_v2_view():
    obs = [{"kind": c.OBS_PAGE, "method": "GET", "params": [], "path": "/learn",
            "path_template": "/learn", "seen_by": [{"principal": "ident-a", "status": 200,
                                                     "content_type": "text/html",
                                                     "location": None}]}]
    core = {"surface_view_id": c.surface_view_id(O, sha256_hex(obs), c.SURFACE_VIEW_SCHEMA_V2),
            "target_origin": O, "principals": ["ident-a"], "observations": obs,
            "semantics": dict(c.SEMANTICS)}
    return _with_integrity({"schema_version": c.SURFACE_VIEW_SCHEMA_V2, **core},
                           domain=c.SURFACE_VIEW_DOMAIN_V2)


def test_legacy_v2_record_still_verifies_read_only():
    v2 = _legacy_v2_view()
    assert c.verify_surface_view(v2)
    assert c.seal_surface_view({k: v for k, v in v2.items() if k != "integrity"},
                               schema=c.SURFACE_VIEW_SCHEMA_V2) == v2
    tampered = dict(v2, target_origin="http://127.0.0.1:1")
    assert not c.verify_surface_view(tampered)
    # a v2 body re-labelled v3 does not verify (domain + id both bound to the schema)
    relabel = dict(v2, schema_version=c.SURFACE_VIEW_SCHEMA)
    assert not c.verify_surface_view(relabel)


def test_repo_holds_v2_and_v3_side_by_side(tmp_path):
    repo = SurfaceSynthesisRepository(tmp_path / "x_bac_sdps.db")
    v2 = _legacy_v2_view()
    assert repo.save_view(v2, orchestration_id=OID)
    v3 = _view()
    assert repo.save_view(v3, orchestration_id=OID)
    assert repo.get_view(v2["surface_view_id"]) == v2
    assert repo.get_view(v3["surface_view_id"]) == v3


# --------------------------------------------------------------------------- synthesis (CB-1)
def test_synthesis_keeps_blank_credential_form_drops_prefilled_password():
    # CB-0 alone left both D2-dropped; since CB-1 (sdps-v5) the blank-credential useredit form
    # becomes a WRITE pack, the form whose password is rendered WITH a value is still dropped.
    rec = sdps.synthesize(_view())
    assert c.verify_synthesis(rec, _view())
    w = rec["tiers"][c.TIER_WRITE]
    assert [p["pack"]["write_path"] for p in w["packs"]] == ["/app/useredit"]
    assert [d["reason"] for d in w["dropped"]] == [c.DROP_CREDENTIAL_FIELD]
    assert c.SYNTHESIZER_VERSION == "sdps-v5"
