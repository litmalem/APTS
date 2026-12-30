"""Stage 7 BAC Lane — CSRF-MF fase MF-2: gen-csrf multi-field + credential-blank + alasan drop.

Rancangan: docs/RANCANGAN_BAC_CSRF_MULTIFIELD_CREDENTIAL_BLANK.md §4.3 (D8, D11, D12), sdps-v6.

Kriteria penerimaan:
  S1 Form pola DVNA /app/useredit → 1 pack CSRF v2: value=name (bukan email), carry=email,
     credential_blank=password,cpassword; basis.fields tanpa kredensial; lolos kontrak CSRF.
  S2 Password dirender berisi / kredensial hidden → CREDENTIAL_NOT_BLANK; form credential-flow
     (/account/forgot) → CREDENTIAL_FLOW_PATH; field tak semua prefilled →
     MULTI_FIELD_NOT_ALL_PREFILLED; >8 field → TOO_MANY_FIELDS; >1 hidden id → MULTIPLE_ID_FIELDS.
  S3 D12: single-field didahulukan dari multi-field; aturan single-field lama tak berubah.
  S4 Gate D2 CSRF: pack credential-blank yang dirusak (kredensial di carry / blank tak cocok /
     path credential-flow) → CREDENTIAL_FIELD_EXCLUDED.
  S5 sdps-v6: replay deterministik; record sdps-v5 tersimpan tetap verify, tak replay.
  S6 e2e: pack sintetis dari permukaan fake DVNA dijalankan gateway → CONFIRMED_CSRF, state pulih,
     password utuh.

Run: python tests/test_stage7_bac_csrf_mf2_synthesis.py  (atau via pytest)
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pytest

import test_stage7_bac_csrf_mf1_gateway as mf1
from pentest_subsystem import bac_surface_pack_synthesis as sdps
from pentest_subsystem import bac_surface_synthesis_contract as c
from pentest_subsystem import csrf_probe_contract as cc
from pentest_subsystem.authz_identity_provider import PUBLIC_SESSION_REF
from pentest_subsystem.boundary_contract import _with_integrity

STAGE_7_BAC_CSRF_MF2_ACCEPTANCE = "apts-stage7-bac-csrf-mf2-synthesis-acceptance-v1"
O = "http://127.0.0.1:9091"


def _form(action, fields, *, page=None, hidden=(), prefilled=(), blank=(), nonvalue=(), origin=O):
    return {"method": "POST", "url": origin + action, "is_form": True, "form_fields": list(fields),
            "hidden_fields": {h: "7" for h in hidden}, "form_page": page or action,
            "prefilled_fields": list(prefilled), "nonvalue_fields": list(nonvalue),
            "blank_fields": list(blank)}


def useredit(origin=O, **over):
    kw = dict(hidden=["id"], prefilled=["name", "email"], blank=["password", "cpassword"])
    kw.update(over)
    return _form("/app/useredit", ["id", "name", "email", "password", "cpassword"],
                 origin=origin, **kw)


def _rec(*forms, origin=O):
    crawls = {"ident-a": {"requests": list(forms)}, "ident-b": {"requests": list(forms)},
              PUBLIC_SESSION_REF: {"requests": []}}
    return sdps.synthesize(sdps.build_surface_view(origin, crawls))


def _csrf(rec):
    return rec["tiers"][c.TIER_CSRF]


def _drops(rec):
    return {(d["reason"], d.get("observation", "")) for d in _csrf(rec)["dropped"]}


# --------------------------------------------------------------------------- S1
def test_s1_useredit_multifield_credential_blank_pack():
    rec = _rec(useredit())
    (e,) = _csrf(rec)["packs"]
    a = e["pack"]["action"]
    assert a["value_fields"] == ["name"] and a["carry_fields"] == ["email"]
    assert a["credential_blank_fields"] == ["cpassword", "password"]
    assert e["pack"]["schema_version"] == cc.CSRF_PACK_SCHEMA_VERSION_V2
    assert e["pack"]["state_probe"] == {"kind": "FORM_FIELD", "path": "/app/useredit",
                                        "field": "name"}
    assert e["pack"] == cc.normalize_pack(e["pack"])
    assert e["basis"]["fields"] == ["email", "id", "name"]
    assert e["basis"]["credential_blank"] == ["cpassword", "password"]
    assert e["basis"]["reason"] == ("MULTI_FIELD_CARRY,NO_ANTI_CSRF_TOKEN,CREDENTIAL_BLANK,"
                                    "ACCOUNT_PATH")
    assert e["score"] == 80
    assert rec["synthesizer_version"] == "sdps-v6"


def test_s1_no_credential_multifield_and_token_negative_control():
    rec = _rec(_form("/app/addr", ["street", "city", "_csrf"], hidden=["_csrf"],
                     prefilled=["street", "city"]))
    (e,) = _csrf(rec)["packs"]
    assert e["pack"]["action"]["value_fields"] == ["city"]
    assert e["pack"]["action"]["carry_fields"] == ["street"]
    assert e["pack"]["action"]["token_field_regex"] == "^(_csrf)$"
    assert e["score"] == 25 and "TOKEN_PRESENT_NEGATIVE_CONTROL" in e["basis"]["reason"]


# --------------------------------------------------------------------------- S2
@pytest.mark.parametrize("form,reason", [
    (useredit(blank=["cpassword"]), "CREDENTIAL_NOT_BLANK"),          # password berisi
    (_form("/app/u2", ["name", "email"], hidden=["id", "pwd_hash"], prefilled=["name", "email"]),
     "CREDENTIAL_NOT_BLANK"),
    (_form("/account/forgot", ["name", "email", "password"], prefilled=["name", "email"],
           blank=["password"]), "CREDENTIAL_FLOW_PATH"),
    (_form("/app/modifyproduct", ["code", "id", "name", "tags"], hidden=["id"]),
     "MULTI_FIELD_NOT_ALL_PREFILLED"),
    (_form("/app/ping", ["address"]), "NOT_PREFILLED"),
    (_form("/app/wide", [f"f{i}" for i in range(9)], prefilled=[f"f{i}" for i in range(9)]),
     "TOO_MANY_FIELDS"),
    (_form("/app/two-ids", ["a", "b"], hidden=["id", "org_id"], prefilled=["a", "b"]),
     "MULTIPLE_ID_FIELDS"),
    (_form("/app/bulk", ["products", "submit"], nonvalue=["products", "submit"]),
     "NON_VALUE_FIELDS"),
])
def test_s2_skip_reasons_recorded(form, reason):
    rec = _rec(form)
    assert _csrf(rec)["packs"] == []
    path = form["url"][len(O):]
    assert (reason, f"FORM POST {path}") in _drops(rec)
    assert "7" not in json.dumps(_csrf(rec)["dropped"])  # nama/obs saja, tanpa nilai


# --------------------------------------------------------------------------- S3
def test_s3_single_field_first_and_unchanged():
    rec = _rec(useredit(), _form("/app/nick", ["nick", "save"], prefilled=["nick"],
                                 nonvalue=["save"]))
    order = [e["pack"]["action"]["path"] for e in _csrf(rec)["packs"]]
    assert order == ["/app/nick", "/app/useredit"]
    nick = _csrf(rec)["packs"][0]
    assert "carry_fields" not in nick["pack"]["action"]
    assert nick["pack"]["schema_version"] == cc.CSRF_PACK_SCHEMA_VERSION
    assert nick["basis"]["reason"] == "SINGLE_PREFILLED_FIELD,NO_ANTI_CSRF_TOKEN"


# --------------------------------------------------------------------------- S4
def _tampered(mut):
    def synth(view):
        out = sdps.synth_csrf(view)
        for cand in out:
            if not cand.get("skip"):
                mut(cand)
        return out
    return synth


@pytest.mark.parametrize("mut", [
    lambda k: k["basis"].update(credential_blank=["password"]),
    lambda k: k["pack"]["action"].update(carry_fields=["email", "old_password"]),
    lambda k: k["pack"].update(form_page="/account/reset-password"),
    lambda k: k["pack"].update(value_is_secret=True),
])
def test_s4_d2_gate_drops_tampered_csrf_credential_blank(mut):
    view = sdps.build_surface_view(O, {"ident-a": {"requests": [useredit()]},
                                       PUBLIC_SESSION_REF: {"requests": []}})
    rec = sdps.synthesize(view, synthesizers={c.TIER_CSRF: _tampered(mut)})
    assert _csrf(rec)["packs"] == []
    assert any(d["reason"] in (c.DROP_CREDENTIAL_FIELD, c.DROP_CONTRACT_REJECTED)
               for d in _csrf(rec)["dropped"])


# --------------------------------------------------------------------------- S5
def test_s5_replay_and_legacy_v5_record():
    view = sdps.build_surface_view(O, {"ident-a": {"requests": [useredit()]},
                                       PUBLIC_SESSION_REF: {"requests": []}})
    rec = sdps.synthesize(view)
    assert c.verify_synthesis(rec, view) and sdps.replay(view, rec)
    assert sdps.synthesize(view) == rec
    core = {k: v for k, v in rec.items() if k not in ("integrity", "schema_version")}
    core["synthesizer_version"] = "sdps-v5"
    core["synthesis_id"] = c.synthesis_id(core["parent_reference"], "sdps-v5")
    old = _with_integrity({"schema_version": c.SYNTHESIS_SCHEMA, **core}, domain=c.SYNTHESIS_DOMAIN)
    assert c.verify_synthesis(old, view) and not sdps.replay(view, old)


# --------------------------------------------------------------------------- S6
def test_s6_synthesized_pack_e2e_confirmed(tmp_path):
    httpd, origin = mf1._dvna()
    try:
        rec = _rec(useredit(origin), origin=origin)
        (e,) = _csrf(rec)["packs"]
        run = mf1._go(tmp_path, httpd, origin, e["pack"])
        assert run["classification"] == cc.CONFIRMED_CSRF, run["decision"]
        assert run["restore_verified"] is True
        u = httpd.users[1]
        assert (u["name"], u["email"], u["password"]) == ("Alice", mf1.EMAIL, mf1.PW)
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
