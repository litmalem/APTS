"""CB-2 acceptance — guard gateway CREDENTIAL_VALUE_REFUSED + mutasi tak menyentuh credential.

Rancangan: docs/RANCANGAN_BAC_WRITE_CREDENTIAL_BLANK_GENERIC_GATING.md §4.3, §7 (CB-2).

Seed WRITE adalah DATA operator; gate sintesis (CB-1) bukan satu-satunya pengaman. Gateway
(satu-satunya aktuator) memblokir SEBELUM request terkirim bila:
  * field credential yang dideklarasikan blank membawa nilai != "";
  * ada field credential di body yang TIDAK dideklarasikan credential-blank;
  * field credential-blank juga jadi canary / atribut yang diobservasi.
Run yang sah: setiap request write/rollback (termasuk varian mutasi matrix) membawa field
credential persis "" — tak ada nilai credential yang pernah dikirim.
"""
from __future__ import annotations

import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_stage7_bac_cb1_credential_blank_write as cb1
import test_stage7_bac_sdps4_write_gcd as s4
from pentest_subsystem import bac_lane_api as api
from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import bac_surface_pack_synthesis as sdps
from pentest_subsystem import bac_surface_synthesis_contract as c
from pentest_subsystem import bac_write_spec_catalog as wsc

STAGE_7_BAC_CB_2_ACCEPTANCE = "apts-stage7-bac-cb-2-gateway-credential-guard-acceptance-v1"


def _run(tmp_path, monkeypatch, mutate):
    httpd, origin, port = cb1._dvna_app()
    try:
        seed = json.loads(json.dumps(
            sdps.packs_for_tier(cb1._rec(cb1.USEREDIT, origin=origin), c.TIER_WRITE)[0]))
        mutate(seed)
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
        out = bl.auto_write(svc, cb1.OID, {"target_type": "URL", "target_value": origin},
                            write_seed=seed, launcher=lambda fn, *a: held.update(fn=fn, args=a))
        assert out["bac_lane"] == "RUNNING_WRITE_TIER", out
        s4._approve_all(svc.repository.sqlite_path, out["cards"])
        res = held["fn"](*held["args"])
        repo = api._authz_repo(svc)
        report = json.dumps(api._run_report(svc, repo, repo.get_run(res["run_id"])), default=str)
        return res, report, list(httpd.writes), {k: dict(v) for k, v in httpd.users.items()}
    finally:
        httpd.shutdown()


_ORIGINAL = {1: {"name": "Alice", "email": "alice@lab.test", "password": "pwA"},
             2: {"name": "Bob", "email": "bob@lab.test", "password": "pwB"}}


def _assert_refused(res, report, writes, users):
    assert res["summary"]["confirmed"] == 0 and res["summary"]["blocked"] >= 1, res["summary"]
    assert "CREDENTIAL_VALUE_REFUSED" in report
    assert writes == []                                  # nothing ever sent
    assert users == _ORIGINAL


def test_declared_blank_with_value_refused_zero_send(tmp_path, monkeypatch):
    def m(seed):
        seed["body_template"]["password"] = "hunter2"
        seed["body_template"]["cpassword"] = "hunter2"
    _assert_refused(*_run(tmp_path, monkeypatch, m))


def test_undeclared_credential_field_refused_zero_send(tmp_path, monkeypatch):
    def m(seed):
        seed.pop("credential_blank_fields")              # "" but not declared
    _assert_refused(*_run(tmp_path, monkeypatch, m))


def test_credential_watched_as_canary_refused_zero_send(tmp_path, monkeypatch):
    def m(seed):
        seed["canary_fields"] = ["email", "name", "password"]
        seed["observe_attributes"] = ["email", "name", "password"]
    _assert_refused(*_run(tmp_path, monkeypatch, m))


def test_declared_non_credential_field_refused(tmp_path, monkeypatch):
    def m(seed):
        seed["credential_blank_fields"] = ["cpassword", "password", "name"]
    _assert_refused(*_run(tmp_path, monkeypatch, m))


def test_valid_run_every_request_carries_only_blank_credentials(tmp_path, monkeypatch):
    res, report, writes, users = _run(tmp_path, monkeypatch, lambda seed: None)
    assert res["summary"]["confirmed"] >= 1, res["summary"]
    assert "CREDENTIAL_VALUE_REFUSED" not in report
    assert writes                                         # write + verified rollback(s)
    for w in writes:                                      # incl. every matrix mutation
        creds = {k: v for k, v in w.items() if c.is_credential_field(k)}
        assert creds == {"password": "", "cpassword": ""}, w
    assert users == _ORIGINAL
    assert not re.search(r"pwA|pwB", report)              # no secret leaks into the record


def test_probe_declaration_only_for_seeded_specs():
    seed = sdps.packs_for_tier(cb1._rec(cb1.USEREDIT), c.TIER_WRITE)[0]
    spec = wsc.build_spec(wsc.resolve_params(seed))
    assert spec["observe"]["credential_blank_fields"] == ["cpassword", "password"]
    for name in wsc.preset_names():                       # presets byte-identical
        sp = wsc.build_spec(wsc.resolve_params({"preset": name}))
        assert "credential_blank_fields" not in sp.get("observe", {})
