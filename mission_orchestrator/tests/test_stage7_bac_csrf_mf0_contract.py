"""Stage 7 BAC Lane — CSRF-MF fase MF-0: kontrak pack CSRF v2 (carry + credential-blank).

Rancangan: docs/RANCANGAN_BAC_CSRF_MULTIFIELD_CREDENTIAL_BLANK.md (D8–D12 disetujui).

Kriteria penerimaan (murni, tanpa I/O):
  M1 Pack preset Juice/DVWA byte-identical dengan HEAD sebelum CSRF-MF (normalize_pack +
     build_request di-pin lewat sha256) dan tetap schema v1.
  M2 Pack multi-field (pola DVNA /app/useredit) dinormalisasi ke schema v2: carry/blank
     ter-urut, value_fields tepat 1, probe FORM_FIELD pada value_field.
  M3 Validasi fail-closed: >1 value_field, value_is_secret, probe beda field / LOGIN_DIFFERENTIAL,
     grup field tak saling lepas, kredensial di value/carry/static, field non-kredensial di
     credential_blank_fields, current_value_field, nama ganda → CsrfPackError.
  M4 build_request: carry dari form live, kredensial selalu "", canary hanya di value_field,
     urutan isi deterministik; carry hilang → CsrfPackError (tanpa descriptor).
  M5 carry_values: ambil nilai live; form None / field carry hilang → None; pack v1 → {}.
  M6 hidden_static_fields tak pernah memuat carry/credential-blank.
  M7 credential_body_ok: "" dideklarasikan → ok; nilai non-kosong / tak dideklarasikan / GET
     query → CREDENTIAL_VALUE_REFUSED; preset DVWA value_is_secret tetap ok (jalur v1).

Run: python tests/test_stage7_bac_csrf_mf0_contract.py  (atau via pytest)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import csrf_probe_contract as c
from pentest_subsystem import csrf_probe_service as s
from pentest_subsystem import csrf_target_packs as t
from pentest_subsystem.boundary_contract import sha256_hex

# sha256(normalize_pack(p)), sha256(build_request(...)) dihitung dari HEAD (pra CSRF-MF).
PRESET_PINS = {
    "dvwa-csrf-password-high": ("7d563e1e53be8b4a9e9ced673624a41b70e87e3c5ff2918cfed247061b051317",
                                "95dd8be6725ebd129c25b31e5cf5dd0c6444cebf7ff7a56b965c301af24027b9"),
    "dvwa-csrf-password-impossible": ("6d9685a9d0b89e9d6d72b5cf652de5c04037c41a3b504e28de2b6fd8440f78e0",
                                      "95dd8be6725ebd129c25b31e5cf5dd0c6444cebf7ff7a56b965c301af24027b9"),
    "dvwa-csrf-password-low": ("4f0a21d1a8b738b945f11549c7db04d63313c6920470fc8815325d538478f973",
                               "95dd8be6725ebd129c25b31e5cf5dd0c6444cebf7ff7a56b965c301af24027b9"),
    "dvwa-csrf-password-medium": ("3235c6c77cd0c0491510ee7279c7d6a8fd3981b6660791cf8e6ba8317d3702f3",
                                  "95dd8be6725ebd129c25b31e5cf5dd0c6444cebf7ff7a56b965c301af24027b9"),
    "juice-profile-username": ("970f62528f314dc52cb0d1879a421a43bc838cbe117cb36e6881151120f87d90",
                               "f6707eaa868ea5a2102e4148b004ad88622f3c887b35253ffdf0c6e776902276"),
}


def mf_pack(**over):
    action = {"path": "/app/useredit", "method": "POST", "encoding": "form",
              "value_fields": ["name"], "carry_fields": ["email"],
              "credential_blank_fields": ["password", "cpassword"]}
    action.update(over.pop("action", {}))
    pack = {"pack_id": "gen-csrf-0123456789ab", "title": "mf", "form_page": "/app/useredit",
            "action": action,
            "state_probe": {"kind": "FORM_FIELD", "path": "/app/useredit", "field": "name"},
            "canary_prefix": "aptscsrf", "budget": 120}
    pack.update(over)
    return pack


FORM = {"action": "/app/useredit", "method": "POST", "inputs": [
    {"name": "id", "type": "hidden", "value": "7", "id": ""},
    {"name": "name", "type": "text", "value": "Alice", "id": ""},
    {"name": "email", "type": "text", "value": "alice@lab.test", "id": ""},
    {"name": "password", "type": "password", "value": "", "id": ""},
    {"name": "cpassword", "type": "password", "value": "", "id": ""},
    {"name": "submit", "type": "submit", "value": "Submit", "id": ""}]}


# --------------------------------------------------------------------------- M1
def test_m1_presets_byte_identical_and_v1():
    seen = set()
    for p in t.catalog():
        n = c.normalize_pack(p)
        d = s.build_request(n, "http://127.0.0.1:1", value="v", cookies={"a": "b"},
                            extra_headers={"Origin": "x"}, token=("t", "1"), current_value="cv",
                            form_static={"h": "1"})
        assert (sha256_hex(n), sha256_hex(d)) == PRESET_PINS[p["pack_id"]], p["pack_id"]
        assert n["schema_version"] == c.CSRF_PACK_SCHEMA_VERSION
        assert "carry_fields" not in n["action"] and "credential_blank_fields" not in n["action"]
        seen.add(p["pack_id"])
    assert seen == set(PRESET_PINS)


def test_m1_empty_lists_stay_v1():
    p = mf_pack(action={"carry_fields": [], "credential_blank_fields": []})
    n = c.normalize_pack(p)
    assert n["schema_version"] == c.CSRF_PACK_SCHEMA_VERSION
    assert "carry_fields" not in n["action"]


# --------------------------------------------------------------------------- M2
def test_m2_multifield_v2_normalized():
    n = c.normalize_pack(mf_pack())
    assert n["schema_version"] == c.CSRF_PACK_SCHEMA_VERSION_V2
    assert n["action"]["value_fields"] == ["name"]
    assert n["action"]["carry_fields"] == ["email"]
    assert n["action"]["credential_blank_fields"] == ["cpassword", "password"]
    assert n == c.normalize_pack(mf_pack())  # deterministik


def test_m2_blank_only_and_carry_only_are_v2():
    a = c.normalize_pack(mf_pack(action={"carry_fields": None}))
    b = c.normalize_pack(mf_pack(action={"credential_blank_fields": None}))
    assert a["schema_version"] == b["schema_version"] == c.CSRF_PACK_SCHEMA_VERSION_V2
    assert a["action"]["carry_fields"] == [] and b["action"]["credential_blank_fields"] == []


# --------------------------------------------------------------------------- M3
@pytest.mark.parametrize("over", [
    {"action": {"value_fields": ["name", "email"], "carry_fields": ["bio"]}},
    {"value_is_secret": True},
    {"state_probe": {"kind": "FORM_FIELD", "path": "/app/useredit", "field": "email"}},
    {"state_probe": {"kind": "LOGIN_DIFFERENTIAL"}, "value_is_secret": True},
    {"action": {"carry_fields": ["name"]}},                       # value ∩ carry
    {"action": {"carry_fields": ["email"], "static_fields": {"email": "x"}}},
    {"action": {"credential_blank_fields": ["password", "email"]}},  # carry ∩ blank + non-cred
    {"action": {"credential_blank_fields": ["nickname"]}},        # bukan field kredensial
    {"action": {"carry_fields": ["old_password"], "credential_blank_fields": ["password"]}},
    {"action": {"value_fields": ["passcode"]},
     "state_probe": {"kind": "FORM_FIELD", "path": "/app/useredit", "field": "passcode"}},
    {"action": {"static_fields": {"api_key": "k"}}},
    {"action": {"current_value_field": "current"}},
    {"action": {"carry_fields": ["email", "email"]}},
    {"action": {"carry_fields": "email"}},
])
def test_m3_fail_closed(over):
    with pytest.raises(c.CsrfPackError):
        c.normalize_pack(mf_pack(**over))


# --------------------------------------------------------------------------- M4
def test_m4_build_request_carry_blank_canary():
    n = c.normalize_pack(mf_pack())
    carry = s.carry_values(FORM, n)
    static = s.hidden_static_fields(FORM, n, None)
    d = s.build_request(n, "http://127.0.0.1:9091", value="aptscsrfdead", cookies={"connect.sid": "x"},
                        extra_headers={"Origin": "http://attacker.invalid"}, form_static=static,
                        form_carry=carry)
    assert d["method"] == "POST" and d["url"] == "http://127.0.0.1:9091/app/useredit"
    assert d["form"] == {"id": "7", "submit": "Submit", "email": "alice@lab.test",
                         "cpassword": "", "password": "", "name": "aptscsrfdead"}
    assert list(d["form"]) == ["id", "submit", "email", "cpassword", "password", "name"]
    assert d["headers"]["Cookie"] == "connect.sid=x"


def test_m4_value_field_wins_over_static_and_blank_never_valued():
    n = c.normalize_pack(mf_pack())
    d = s.build_request(n, "http://127.0.0.1:9091", value="v", cookies={},
                        form_static={"password": "leak"}, form_carry={"email": "e"})
    assert d["form"]["password"] == ""


def test_m4_missing_carry_raises():
    n = c.normalize_pack(mf_pack())
    with pytest.raises(c.CsrfPackError):
        s.build_request(n, "http://127.0.0.1:9091", value="v", cookies={}, form_carry={})
    with pytest.raises(c.CsrfPackError):
        s.build_request(n, "http://127.0.0.1:9091", value="v", cookies={})


# --------------------------------------------------------------------------- M5
def test_m5_carry_values():
    n = c.normalize_pack(mf_pack())
    assert s.carry_values(FORM, n) == {"email": "alice@lab.test"}
    assert s.carry_values(None, n) is None
    no_email = {**FORM, "inputs": [i for i in FORM["inputs"] if i["name"] != "email"]}
    assert s.carry_values(no_email, n) is None
    empty = {**FORM, "inputs": [dict(i, value="") if i["name"] == "email" else i
                                for i in FORM["inputs"]]}
    assert s.carry_values(empty, n) == {"email": ""}
    assert s.carry_values(FORM, c.normalize_pack(t.get_pack("juice-profile-username"))) == {}


def test_m5_carry_from_parsed_html():
    html = ('<form method="post" action="/app/useredit"><input type="hidden" name="id" value="7">'
            '<input name="name" value="Alice"><input name="email" value="a@lab.test">'
            '<input type="password" name="password"><input type="password" name="cpassword">'
            '<input type="submit" value="Submit"></form>')
    n = c.normalize_pack(mf_pack())
    form = s.find_action_form(s.parse_forms(html), n["action"]["value_fields"])
    assert s.carry_values(form, n) == {"email": "a@lab.test"}


# --------------------------------------------------------------------------- M6
def test_m6_hidden_static_excludes_carry_and_blank():
    n = c.normalize_pack(mf_pack(action={"carry_fields": ["email"]}))
    form = {"inputs": [{"name": "email", "type": "hidden", "value": "x", "id": ""},
                       {"name": "password", "type": "hidden", "value": "p", "id": ""},
                       {"name": "id", "type": "hidden", "value": "7", "id": ""}]}
    assert s.hidden_static_fields(form, n, None) == {"id": "7"}


# --------------------------------------------------------------------------- M7
def _desc(form, method="POST"):
    if method == "GET":
        from urllib.parse import urlencode
        return {"method": "GET", "url": "http://127.0.0.1:1/x?" + urlencode(form)}
    return {"method": "POST", "url": "http://127.0.0.1:1/x", "form": form}


def test_m7_credential_body_ok():
    n = c.normalize_pack(mf_pack())
    good = s.build_request(n, "http://127.0.0.1:9091", value="v", cookies={},
                           form_carry={"email": "e"})
    assert s.credential_body_ok(n, good) == (True, "")
    bad = dict(good, form={**good["form"], "password": "hunter2"})
    assert s.credential_body_ok(n, bad) == (False, "CREDENTIAL_VALUE_REFUSED:password")
    undeclared = dict(good, form={**good["form"], "old_pwd": ""})
    assert s.credential_body_ok(n, undeclared) == (False, "CREDENTIAL_VALUE_REFUSED:old_pwd")
    assert s.credential_body_ok(n, _desc({"name": "v", "password": "x"}, "GET"))[0] is False
    assert s.credential_body_ok(n, _desc({"name": "v", "password": ""}, "GET")) == (True, "")


def test_m7_v1_presets_unaffected():
    for p in t.catalog():
        n = c.normalize_pack(p)
        cv = "orig" if n["action"]["current_value_field"] else None
        d = s.build_request(n, "http://127.0.0.1:1", value="canarypw", cookies={}, current_value=cv)
        assert s.credential_body_ok(n, d) == (True, ""), p["pack_id"]


def test_m7_v1_non_secret_pack_with_credential_field_refused():
    p = {"pack_id": "x-pack-1", "action": {"path": "/p", "method": "POST",
                                           "value_fields": ["nick"]},
         "state_probe": {"kind": "FORM_FIELD", "path": "/p", "field": "nick"}}
    n = c.normalize_pack(p)
    d = s.build_request(n, "http://127.0.0.1:1", value="v", cookies={}, form_static={"pwd": "s"})
    assert s.credential_body_ok(n, d) == (False, "CREDENTIAL_VALUE_REFUSED:pwd")


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
