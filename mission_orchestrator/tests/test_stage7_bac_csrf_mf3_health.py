"""Stage 7 BAC Lane — CSRF-MF fase MF-3: health-check kredensial pasca CSRF + AUTO_STOPPED.

Rancangan: docs/RANCANGAN_BAC_CSRF_MULTIFIELD_CREDENTIAL_BLANK.md §4.5 (D6/D8), memakai CB-3.

Kriteria penerimaan (kolaborator diinjeksi; tak ada target yang disentuh):
  H1 Pack credential-blank yang benar-benar mengirim request → run_csrf_worker memanggil
     credential_health_check untuk identitas korban; hasil + ledger CB-3 tercatat (ok + kode saja).
  H2 Pack v1 (tanpa credential_blank_fields) atau run tanpa request (BLOCKED) → tanpa health-check.
  H3 Health FAILED → _chain_after_auto_csrf menulis baris stop ``*`` AUTO_STOPPED:
     CREDENTIAL_INTEGRITY_FAILED dan TIDAK me-mint kartu CSRF berikutnya.
  H4 Latch CB-3 (gagal dari tier mana pun) → maybe_server_auto_csrf AUTO_STOPPED, tanpa kartu.

Run: python tests/test_stage7_bac_csrf_mf3_health.py  (atau via pytest)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pytest

import test_stage7_bac_csrf_auto as auto
from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import l3_approval_contract as lac

STAGE_7_BAC_CSRF_MF3_ACCEPTANCE = "apts-stage7-bac-csrf-mf3-health-acceptance-v1"
OID, ORIGIN = auto.OID, auto.ORIGIN
VICTIM = {"identity_id": "ident-u1", "label": "user1", "role_rank": 1, "target_origin": ORIGIN,
          "state": "APPROVED"}
MF_PACK = {"pack_id": "gen-csrf-aaaaaaaaaaaa",
           "action": {"path": "/app/useredit", "method": "POST", "value_fields": ["name"],
                      "carry_fields": ["email"], "credential_blank_fields": ["cpassword", "password"]},
           "state_probe": {"kind": "FORM_FIELD", "path": "/app/useredit", "field": "name"}}
V1_PACK = {"pack_id": "juice-profile-username",
           "action": {"path": "/profile", "method": "POST", "value_fields": ["username"]},
           "state_probe": {"kind": "FORM_FIELD", "path": "/profile", "field": "username"}}


@pytest.fixture(autouse=True)
def _clear():
    bl._INFLIGHT.clear()
    yield
    bl._INFLIGHT.clear()


def _fake_gateway(monkeypatch, run):
    class _GW:
        def __init__(self, *a, **k):
            pass

        def run_csrf_campaign(self, *a, **k):
            return dict(run)
    monkeypatch.setattr(bl, "ActiveExploitationGateway", _GW)
    monkeypatch.setattr(bl._roe, "resolve_exploitation_roe",
                        lambda *a, **k: {"allowed_action_classes": []})


RUN_SENT = {"run_id": "csrfrun-x", "classification": "CONFIRMED_CSRF", "requests_performed": 30,
            "events": [{"variant_id": "V0_LEGIT_CONTROL"}]}
RUN_BLOCKED = {"run_id": "csrfrun-b", "classification": "BLOCKED", "requests_performed": 0,
               "events": []}


def _worker(tmp_path, pack, checker):
    return bl.run_csrf_worker(auto._svc(tmp_path), OID, {"target_value": ORIGIN}, pack=pack,
                              identity=VICTIM, approval_id="l3appr-1", provider=object(),
                              vault=object(), transport=lambda d: {},
                              awaiter=lambda broker, aid: lac.S_APPROVED, login_checker=checker)


def test_h1_credential_blank_run_is_health_checked(tmp_path, monkeypatch):
    _fake_gateway(monkeypatch, RUN_SENT)
    seen = []
    out = _worker(tmp_path, MF_PACK, lambda ident: seen.append(ident["identity_id"]) or {"ok": True})
    assert seen == ["ident-u1"]
    assert out["credential_health"]["status"] == bl.CREDENTIAL_HEALTH_OK
    ov = bl.credential_health_overview(auto._svc(tmp_path), OID)
    assert ov["available"] and not ov["integrity_failed"]
    assert ov["checks"][0]["run_id"] == "csrfrun-x"


def test_h1_failed_login_latches(tmp_path, monkeypatch):
    _fake_gateway(monkeypatch, RUN_SENT)
    out = _worker(tmp_path, MF_PACK, lambda ident: {"ok": False, "error_code": "LOGIN_CHECK_FAILED"})
    assert out["credential_health"]["status"] == bl.CREDENTIAL_INTEGRITY_FAILED
    assert bl.credential_health_overview(auto._svc(tmp_path), OID)["integrity_failed"] is True


@pytest.mark.parametrize("pack,run", [(V1_PACK, RUN_SENT), (MF_PACK, RUN_BLOCKED)])
def test_h2_no_health_check_without_credential_blank_or_send(tmp_path, monkeypatch, pack, run):
    _fake_gateway(monkeypatch, run)
    seen = []
    out = _worker(tmp_path, pack, lambda ident: seen.append(1) or {"ok": True})
    assert "credential_health" not in out and seen == []


def test_h3_failed_health_stops_auto_chain(tmp_path, monkeypatch):
    svc = auto._svc(tmp_path)
    fired = []
    monkeypatch.setattr(bl, "maybe_server_auto_csrf", lambda *a, **k: fired.append("csrf"))
    monkeypatch.setattr(bl, "maybe_server_auto_ssrf", lambda *a, **k: None)
    monkeypatch.setattr(bl, "maybe_server_auto_fi", lambda *a, **k: None)
    bl._chain_after_auto_csrf(svc, OID, {"bac_lane": "CSRF_COMPLETED", "l3_state": lac.S_APPROVED,
                                         "credential_health": {"status":
                                                               bl.CREDENTIAL_INTEGRITY_FAILED}})
    assert fired == []
    st = bl.csrf_auto_status(svc, OID)
    assert st["stopped"]["outcome"] == "AUTO_STOPPED:CREDENTIAL_INTEGRITY_FAILED"
    # healthy run still chains the next pack
    bl._chain_after_auto_csrf(svc, OID, {"bac_lane": "CSRF_COMPLETED", "l3_state": lac.S_APPROVED,
                                         "credential_health": {"status": bl.CREDENTIAL_HEALTH_OK}})
    assert fired == ["csrf"]


def test_h4_integrity_latch_blocks_new_cards(tmp_path, monkeypatch):
    calls = auto._patch(monkeypatch)
    svc = auto._svc(tmp_path)
    auto._repo(tmp_path).record_credential_health(orchestration_id=OID, run_id="authzrun-w",
                                                  identity_id="ident-u1", ok=False,
                                                  error_code="LOGIN_CHECK_FAILED")
    out = auto._run(svc)
    assert out == {"bac_lane": "AUTO_STOPPED", "reason": bl.CREDENTIAL_INTEGRITY_FAILED}
    assert calls == []


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
