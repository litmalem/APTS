"""CB-1 acceptance — gen-write varian credential-blank + gate D2 baru + sdps-v5.

Rancangan: docs/RANCANGAN_BAC_WRITE_CREDENTIAL_BLANK_GENERIC_GATING.md §4.2, §7 (CB-1).

  * form WRITE ber-field credential jadi pack HANYA bila semua field credential dirender
    KOSONG (surface view v3 ``blank_credential_fields``), tak tersembunyi, dan bukan form
    tujuan-credential (D7). Field credential dikirim ``""`` di body write DAN rollback; tak
    pernah canary / observe; ``basis.fields`` = field yang diisi nilai, ``basis.credential_blank``
    = field yang dikirim kosong.
  * gate D2 (``_run_tier``): kandidat credential-blank yang tak memenuhi semua syarat
    (nilai != "", credential di canary/observe, tier bukan WRITE, deklarasi tak cocok, path
    flow credential) -> CREDENTIAL_FIELD_EXCLUDED. Form lama tanpa blank -> tetap di-drop.
  * sdps-v5: record sdps-v4 tersimpan tetap terverifikasi (id pakai versinya sendiri), replay
    False (sintesis ulang = v5); versi tak dikenal -> gagal verifikasi.
  * e2e (pola handler DVNA userEditSubmit): cross-owner write CONFIRMED, name/email kedua baris
    pulih, password TIDAK berubah, setiap request write/rollback membawa password "".
"""
from __future__ import annotations

import json
import os
import sys
from urllib.parse import parse_qs

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_stage7_bac_sdps4_write_gcd as s4
from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import bac_surface_pack_synthesis as sdps
from pentest_subsystem import bac_surface_synthesis_contract as c
from pentest_subsystem import bac_write_spec_catalog as wsc
from pentest_subsystem.authz_identity_provider import PUBLIC_SESSION_REF
from pentest_subsystem.boundary_contract import _with_integrity

STAGE_7_BAC_CB_1_ACCEPTANCE = "apts-stage7-bac-cb-1-credential-blank-write-acceptance-v1"

O = "http://127.0.0.1:9091"
OID = "paorch-" + "d" * 48


def _form(action, fields, *, page, hidden=(), prefilled=(), blank=(), nonvalue=()):
    return {"method": "POST", "url": O + action, "is_form": True, "form_fields": list(fields),
            "hidden_fields": {h: "7" for h in hidden}, "form_page": page,
            "prefilled_fields": list(prefilled), "nonvalue_fields": list(nonvalue),
            "blank_fields": list(blank)}


USEREDIT = _form("/app/useredit", ["id", "name", "email", "password", "cpassword"],
                 page="/app/useredit", hidden=["id"], prefilled=["name", "email"],
                 blank=["password", "cpassword"])


def _rec(*forms, origin=O):
    crawls = {"ident-a": {"requests": list(forms)}, "ident-b": {"requests": list(forms)},
              PUBLIC_SESSION_REF: {"requests": []}}
    crawls = json.loads(json.dumps(crawls).replace(O, origin))
    return sdps.synthesize(sdps.build_surface_view(origin, crawls))


def _write(rec):
    return rec["tiers"][c.TIER_WRITE]


# --------------------------------------------------------------------------- synthesis
def test_useredit_becomes_credential_blank_pack():
    rec = _rec(USEREDIT)
    assert rec["synthesizer_version"] == "sdps-v5" == c.SYNTHESIZER_VERSION
    (entry,) = _write(rec)["packs"]
    p = entry["pack"]
    assert p["write_path"] == "/app/useredit" and p["preset"] == "surface_form_write"
    assert p["body_template"] == {"id": "{owner_ref}", "name": "aptscanary",
                                  "email": "aptscanary", "password": "", "cpassword": ""}
    assert p["rollback_body_template"] == {"id": "{owner_ref}", "name": "{prev_name}",
                                           "email": "{prev_email}", "password": "",
                                           "cpassword": ""}
    assert p["canary_fields"] == ["email", "name"] == p["observe_attributes"]
    assert p["credential_blank_fields"] == ["cpassword", "password"]
    assert entry["basis"]["fields"] == ["email", "id", "name"]
    assert entry["basis"]["credential_blank"] == ["cpassword", "password"]
    assert "CREDENTIAL_BLANK" in entry["basis"]["reason"]
    assert _write(rec)["dropped"] == []


def test_spec_carries_credential_blank_only_when_seeded():
    p = _write(_rec(USEREDIT))["packs"][0]["pack"]
    spec = wsc.build_spec(wsc.resolve_params(p))
    assert spec["write"]["credential_blank_fields"] == ["cpassword", "password"]
    assert spec["write"]["body_template"]["password"] == ""
    assert spec["rollback"]["body_template"]["cpassword"] == ""
    for name in wsc.preset_names():                     # every existing preset byte-identical
        assert "credential_blank_fields" not in wsc.build_spec(
            wsc.resolve_params({"preset": name})).get("write", {})


def test_credential_forms_still_dropped_when_not_blank_or_credential_flow():
    cases = [
        # password rendered WITH a value
        _form("/app/a", ["id", "name", "password"], page="/app/a", hidden=["id"],
              prefilled=["name"]),
        # only one of two credential fields blank
        _form("/app/b", ["id", "name", "password", "cpassword"], page="/app/b",
              hidden=["id"], prefilled=["name"], blank=["password"]),
        # D7: credential-purpose form (path / form page)
        _form("/app/change-password", ["id", "name", "password"], page="/app/x",
              hidden=["id"], prefilled=["name"], blank=["password"]),
        _form("/app/c", ["id", "name", "password"], page="/account/forgot", hidden=["id"],
              prefilled=["name"], blank=["password"]),
    ]
    for f in cases:
        w = _write(_rec(f))
        assert w["packs"] == [], f["url"]
        assert [d["reason"] for d in w["dropped"]] == [c.DROP_CREDENTIAL_FIELD], f["url"]


def test_hidden_credential_field_never_blank():
    f = _form("/app/h", ["id", "name", "api_key"], page="/app/h", hidden=["id", "api_key"],
              prefilled=["name"])
    w = _write(_rec(f))
    assert w["packs"] == [] and w["dropped"][0]["reason"] == c.DROP_CREDENTIAL_FIELD


def test_credential_flow_path_regex():
    for p in ("/login", "/user/password", "/account/reset", "/app/change-pwd", "/mfa/setup",
              "/register", "/forgotpw", "/signin"):
        assert c.is_credential_flow_path(p), p
    for p in ("/app/useredit", "/app/footprint", "/app/profile", "/app/products", "/app/admin"):
        assert not c.is_credential_flow_path(p), p


# --------------------------------------------------------------------------- D2 gate
def _gate(tier, mutate):
    base = dict(_write(_rec(USEREDIT))["packs"][0]["pack"])
    pack, basis = mutate(json.loads(json.dumps(base)),
                         {"fields": ["email", "id", "name"],
                          "credential_blank": ["cpassword", "password"]})
    if tier != c.TIER_WRITE:
        pack["pack_id"] = "gen-%s-%s" % (tier.lower(), pack["pack_id"].rsplit("-", 1)[1])
    cand = {"pack": pack, "score": 60, "basis": basis}
    out = sdps._run_tier(tier, {}, lambda _v: [cand], lambda seed: dict(seed))
    return out


def test_gate_accepts_well_formed_candidate():
    out = _gate(c.TIER_WRITE, lambda p, b: (p, b))
    assert len(out["packs"]) == 1 and out["dropped"] == []


def test_gate_drops_every_malformed_credential_blank_candidate():
    def nonempty(p, b):
        p["body_template"]["password"] = "hunter2"
        return p, b

    def rollback_nonempty(p, b):
        p["rollback_body_template"]["password"] = "{prev_password}"
        return p, b

    def canary(p, b):
        p["canary_fields"] = ["name", "password"]
        return p, b

    def observed(p, b):
        p["observe_attributes"] = ["password"]
        return p, b

    def undeclared(p, b):
        p["credential_blank_fields"] = ["password"]
        return p, b

    def extra_cred(p, b):
        p["body_template"]["api_key"] = ""
        return p, b

    def not_cred(p, b):
        b["credential_blank"] = ["name"]
        p["credential_blank_fields"] = ["name"]
        return p, b

    def flow(p, b):
        p["write_path"] = "/app/password"
        return p, b

    for m in (nonempty, rollback_nonempty, canary, observed, undeclared, extra_cred,
              not_cred, flow):
        out = _gate(c.TIER_WRITE, m)
        assert out["packs"] == [], m.__name__
        assert [d["reason"] for d in out["dropped"]] == [c.DROP_CREDENTIAL_FIELD], m.__name__
    for tier in (c.TIER_CSRF, c.TIER_SSRF):             # credential-blank is WRITE-only
        out = _gate(tier, lambda p, b: (p, b))
        assert out["packs"] == [] and out["dropped"][0]["reason"] == c.DROP_CREDENTIAL_FIELD


# --------------------------------------------------------------------------- versioning
def _as_version(rec, version):
    core = {k: v for k, v in rec.items() if k not in ("integrity", "schema_version")}
    core["synthesizer_version"] = version
    core["synthesis_id"] = c.synthesis_id(core["parent_reference"], version)
    return _with_integrity({"schema_version": c.SYNTHESIS_SCHEMA, **core},
                           domain=c.SYNTHESIS_DOMAIN)


def test_stored_sdps_v4_record_still_verifies_but_does_not_replay():
    view = sdps.build_surface_view(O, {"ident-a": {"requests": [USEREDIT]}})
    rec = sdps.synthesize(view)
    assert sdps.replay(view, rec)
    old = _as_version(rec, "sdps-v4")
    assert old["synthesis_id"] != rec["synthesis_id"]
    assert c.verify_synthesis(old, view)
    assert not sdps.replay(view, old)                   # re-synthesis is v5
    assert sdps.packs_for_tier(old, c.TIER_WRITE)       # legacy packs still readable
    assert not c.verify_synthesis(_as_version(rec, "sdps-v9"), view)
    forged = dict(old, synthesizer_version="sdps-v5")   # relabel -> id mismatch
    assert not c.verify_synthesis(forged, view)


# --------------------------------------------------------------------------- gateway e2e
class _DvnaLikeApp(s4._App):
    """DVNA ``userEditSubmit``: id from body (missing AC); password "" -> unchanged; a missing
    password field crashes (500). GET renders the SESSION user's own row, password inputs empty."""

    def do_GET(self):
        if self.path.split("?", 1)[0] != "/app/useredit":
            return super().do_GET()
        uid = self._uid()
        if uid is None:
            return self._send(403)
        r = self.server.users[uid]
        html = ("<form id='editUser' action='/app/useredit' method='post'>"
                f"<input type='hidden' name='id' value='{uid}' />"
                f"<input type='text' name='name' value=\"{r['name']}\" />"
                f"<input type='text' name='email' value=\"{r['email']}\" />"
                "<input type='password' name='password' />"
                "<input type='password' name='cpassword' />"
                "<input type='submit' value='Submit' /></form>")
        return self._send(200, html.encode())

    def do_POST(self):
        if self.path.split("?", 1)[0] != "/app/useredit":
            return super().do_POST()
        if self._uid() is None:
            return self._send(403)
        n = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode() if n else "",
                                             keep_blank_values=True).items()}
        self.server.writes.append(dict(form))
        if "password" not in form:
            return self._send(500, b"TypeError")
        user = self.server.users.get(int(form["id"]))
        if user is None:
            return self._send(404)
        if len(form["password"]) > 0:
            if form["password"] != form.get("cpassword"):
                return self._send(200, b"Passwords dont match")
            user["password"] = form["password"]
        user["name"], user["email"] = form.get("name"), form.get("email")
        return self._send(200, b"Updated successfully")


def _dvna_app():
    import threading
    from http.server import ThreadingHTTPServer
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _DvnaLikeApp)
    httpd.users = {1: {"name": "Alice", "email": "alice@lab.test", "password": "pwA"},
                   2: {"name": "Bob", "email": "bob@lab.test", "password": "pwB"}}
    httpd.writes = []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}", httpd.server_address[1]


def test_gateway_credential_blank_write_confirmed_restored_password_untouched(tmp_path,
                                                                              monkeypatch):
    httpd, origin, port = _dvna_app()
    try:
        seed = dict(sdps.packs_for_tier(_rec(USEREDIT, origin=origin), c.TIER_WRITE)[0])
        monkeypatch.setattr(bl._roe, "resolve_exploitation_roe", lambda *a, **k: s4._roe(port))
        idents, vault = s4._idents_vault(origin)
        monkeypatch.setattr(bl, "default_vault", lambda: vault)
        monkeypatch.setattr(bl, "_online_loop_active", lambda *a, **k: False)
        monkeypatch.setattr(bl, "_resolve_campaign_target",
                            lambda *a, **k: {"target_type": "URL", "target_value": origin})
        monkeypatch.setattr(bl, "_authenticated_identities", lambda *a, **k: list(idents))
        for name in ("maybe_server_auto_csrf", "maybe_server_auto_ssrf", "maybe_server_auto_fi"):
            monkeypatch.setattr(bl, name, lambda *a, **k: None)
        svc = s4._Service(tmp_path / "mission.db")
        held = {}
        out = bl.auto_write(svc, OID, {"target_type": "URL", "target_value": origin},
                            write_seed=seed, launcher=lambda fn, *a: held.update(fn=fn, args=a))
        assert out["bac_lane"] == "RUNNING_WRITE_TIER", out
        assert httpd.writes == []
        s4._approve_all(svc.repository.sqlite_path, out["cards"])
        res = held["fn"](*held["args"])
        assert res.get("status") == "COMPLETED", res
        assert res["summary"]["confirmed"] >= 1, res["summary"]
        assert httpd.writes
        for w in httpd.writes:                           # D2: credentials only ever ""
            assert w["password"] == "" and w["cpassword"] == "", w
        assert httpd.users[1] == {"name": "Alice", "email": "alice@lab.test", "password": "pwA"}
        assert httpd.users[2] == {"name": "Bob", "email": "bob@lab.test", "password": "pwB"}
    finally:
        httpd.shutdown()
