"""WS-BAC-LANE acceptance B6 — BAC Lane service, hook, status, origin lock.

Pure applicability (§7.1) + fail-closed status machine (§7.2) + the daemon-launch
gate (envelope / idempotent) + the per-origin WRITE lock (§7.4). The launcher is a
recorder so no worker ever touches a target: every no-launch status record MUST
carry target_io_performed=False, and a Lane error MUST NOT break the caller.

Run: python3 tests/test_stage7_bac_lane.py  (or via pytest)
"""
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import bac_lane_contract as blc
from pentest_subsystem.bac_lane_repository import BacLaneRepository, bac_lane_sidecar_path_for
from pentest_subsystem.orchestration.autonomy_envelope import build_autonomy_envelope

STAGE_7_BAC_B6_ACCEPTANCE = "apts-stage7-bac-b6-lane-acceptance-v1"

OID = "paorch-" + "b" * 48
NOW = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
ORIGIN = "http://127.0.0.1:3000"

_AC_VH = {"vulnerability_hypotheses": [{"hypothesis_id": "h1", "knowledge": {"cwe": "CWE-639"}}]}
_ENUM_OREF = {"object_reference_params": [{"name": "id", "principal_differential": True}]}


class _Repo:
    def __init__(self, path):
        self.sqlite_path = str(path)


class _Service:
    def __init__(self, path):
        self.repository = _Repo(path)


class _Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, fn, *args):
        self.calls.append((fn, args))      # record the launch; DO NOT run the worker


def _envelope(level=3):
    return build_autonomy_envelope(
        envelope_id="env-b6", mission_id="mission-b6", orchestration_id=OID,
        scope_contract_id="scope-1", authorized_level=level, approver="litmalem",
        authorization_reference="AL-025-ref", valid_from=NOW - timedelta(hours=1),
        valid_until=NOW + timedelta(hours=1))


def _inputs(enum=None):
    return {"mission_id": "mission-b6", "target": {"target_type": "URL", "target_value": ORIGIN},
            "enum_output": enum or {}, "orchestration_id": OID}


def _idents(n):
    return [{"identity_id": f"ident-{i}", "label": f"u{i}", "role_rank": i} for i in range(n)]


@pytest.fixture(autouse=True)
def _clear():
    for s in (bl._INFLIGHT, bl._ORIGIN_LOCKS, bl._SERVER_AUTO_WRITE_FIRED):
        s.clear()
    bl._GATEWAYS.clear()
    yield
    for s in (bl._INFLIGHT, bl._ORIGIN_LOCKS, bl._SERVER_AUTO_WRITE_FIRED):
        s.clear()
    bl._GATEWAYS.clear()


def _svc(tmp_path):
    return _Service(tmp_path / "pentest_subsystem.db")


def _latest(tmp_path):
    return BacLaneRepository(bac_lane_sidecar_path_for(str(tmp_path / "pentest_subsystem.db"))).latest(OID)


# --------------------------- applicability (pure) ---------------------------
def test_applicability_signals():
    assert bl.evaluate_applicability({}, {})["applicable"] is False
    out = bl.evaluate_applicability(_AC_VH, _ENUM_OREF)
    kinds = {s["kind"] for s in out["signals"]}
    assert out["applicable"] and {"ac_hypothesis", "object_reference_params",
                                  "principal_differential"} <= kinds


# --------------------------- login-recipe synthesis (pure) ------------------
_DVNA_LOGIN_HTML = """
<html><body>
<form id="login" name="login" action="/login" method="post">
  <input type="text" name="username" value="" id="login_login" placeholder="Enter login" />
  <input type="password" name="password" id="login_password" placeholder="Enter password" />
  <input type="submit" value="Submit" id="login_0" />
</form>
</body></html>
"""


def test_synthesize_login_recipe_from_dvna_form():
    r = bl.synthesize_login_recipe(_DVNA_LOGIN_HTML, base="http://127.0.0.1:9091",
                                   login_path="/login", cookie_names=["connect.sid"])
    assert r["kind"] == "FORM_COOKIE"
    assert r["username_field"] == "username" and r["password_field"] == "password"
    assert r["session_cookie_names"] == ["connect.sid"]
    assert r["login_post_url"] == "http://127.0.0.1:9091/login"
    assert r["success_check"] == "not_redirect_to:http://127.0.0.1:9091/login"
    assert "csrf_field_regex" not in r  # DVNA has no CSRF field
    # and the synthesized recipe is a valid, normalizable recipe
    from pentest_subsystem import authz_identity_contract as idc
    norm = idc.normalize_auth_recipe(r, target_origin="http://127.0.0.1:9091")
    assert norm["username_field"] == "username"


def test_synthesize_captures_csrf_hidden_field():
    html = ('<form action="/users/sign_in" method="post">'
            '<input name="email" type="email">'
            '<input name="password" type="password">'
            '<input name="authenticity_token" type="hidden" value="x">'
            '<input type="submit"></form>')
    r = bl.synthesize_login_recipe(html, base="http://127.0.0.1:8080", login_path="/login",
                                   cookie_names=["_session_id"])
    assert r["username_field"] == "email"
    assert r["csrf_field_regex"] == "authenticity_token"
    assert r["login_post_url"] == "http://127.0.0.1:8080/users/sign_in"


def test_synthesize_returns_none_without_password_form():
    assert bl.synthesize_login_recipe("<html><body>no form here</body></html>",
                                      base="http://127.0.0.1:3000", login_path="/login",
                                      cookie_names=[]) is None


def test_probe_login_recipe_uses_injected_transport_loopback():
    # A fake loopback transport returns DVNA's login page for GET /login.
    def fake(desc):
        url = desc["url"]
        if url.endswith("/login"):
            return {"status_code": 200, "headers": {"location": None,
                    "set_cookie_names": ["connect.sid"]}, "body_text": _DVNA_LOGIN_HTML}
        return {"status_code": 302, "headers": {"location": "/login", "set_cookie_names": []},
                "body_text": ""}
    r = bl.probe_login_recipe("http://127.0.0.1:9091", transport=fake)
    assert r and r["kind"] == "FORM_COOKIE" and r["password_field"] == "password"


# --------------------------- lab-preset persistence -------------------------
def test_suggest_stores_preset_then_reuses_it(tmp_path):
    svc = _svc(tmp_path)
    calls = {"n": 0}

    def fake(desc):
        calls["n"] += 1
        if desc["url"].endswith("/login"):
            return {"status_code": 200, "headers": {"location": None,
                    "set_cookie_names": ["connect.sid"]}, "body_text": _DVNA_LOGIN_HTML}
        return {"status_code": 404, "headers": {"location": None, "set_cookie_names": []},
                "body_text": ""}

    out = bl.suggest_and_store_lab_preset(svc, "http://127.0.0.1:9091", transport=fake)
    assert out["saved"] is True and out["source"] == "auto_probe"
    assert out["recipe"]["username_field"] == "username"
    probed_once = calls["n"]
    # second call for the same origin returns the STORED preset without probing again
    out2 = bl.suggest_and_store_lab_preset(svc, "http://127.0.0.1:9091", transport=fake)
    assert out2["saved"] is True and out2["source"] == "auto_probe"
    assert calls["n"] == probed_once  # no re-probe
    assert bl.lab_preset_repo(svc).get("http://127.0.0.1:9091")["recipe"]["password_field"] == "password"


def test_save_and_list_lab_preset(tmp_path):
    svc = _svc(tmp_path)
    recipe = {"kind": "FORM_COOKIE", "login_page_url": "http://127.0.0.1:9091/login",
              "login_post_url": "http://127.0.0.1:9091/login", "username_field": "username",
              "password_field": "password", "session_cookie_names": ["connect.sid"],
              "success_check": "not_redirect_to:http://127.0.0.1:9091/login"}
    bl.save_lab_preset(svc, "http://127.0.0.1:9091", label="DVNA", kind="FORM_COOKIE", recipe=recipe)
    rows = bl.lab_preset_repo(svc).list()
    assert len(rows) == 1 and rows[0]["label"] == "DVNA" and rows[0]["source"] == "operator"


# --------------------------- preset identify (pure) -------------------------
def test_identify_preset_juice_on_nonstandard_port():
    # A Juice Shop served on :9091 (not the default :3000) is recognised by its surface, not its
    # port — here an endpoint discovery carrying /rest/user/login — with NO new target I/O.
    enum = {"endpoint_discoveries": [{"path": "/rest/user/login", "method": "POST"}]}
    inp = {"target": {"target_type": "URL", "target_value": "http://127.0.0.1:9091"},
           "enum_output": enum, "orchestration_id": OID}
    assert bl.identify_preset(None, OID, load_inputs=lambda s, o: inp) == "juice"


def test_identify_preset_juice_from_form_action():
    enum = {"forms": [{"action": "/rest/user/login", "fields": ["email", "password"]}]}
    inp = {"target": {"target_type": "URL", "target_value": "http://127.0.0.1:9091"},
           "enum_output": enum, "orchestration_id": OID}
    assert bl.identify_preset(None, OID, load_inputs=lambda s, o: inp) == "juice"


def test_identify_preset_dvwa_from_target_path():
    # DVWA is mounted under a /dvwa path; the mission target itself carries the signature.
    inp = {"target": {"target_type": "URL", "target_value": "http://127.0.0.1:8080/dvwa/"},
           "enum_output": {}, "orchestration_id": OID}
    assert bl.identify_preset(None, OID, load_inputs=lambda s, o: inp) == "dvwa"


def test_identify_preset_unknown_target_is_none():
    enum = {"endpoint_discoveries": [{"path": "/api/widgets", "method": "GET"}]}
    inp = {"target": {"target_type": "URL", "target_value": "http://127.0.0.1:7000"},
           "enum_output": enum, "orchestration_id": OID}
    assert bl.identify_preset(None, OID, load_inputs=lambda s, o: inp) is None


def test_identify_preset_swallows_inputs_error():
    # A failure to load inputs must degrade to None (generic template stands), never propagate.
    def _boom(s, o):
        raise RuntimeError("inputs down")
    assert bl.identify_preset(None, OID, load_inputs=_boom) is None


# --------------------------- status machine ---------------------------------
def _inputs_origin(origin, enum=None):
    return {"mission_id": "mission-b6", "target": {"target_type": "URL", "target_value": origin},
            "enum_output": enum or {}, "orchestration_id": OID}


def test_non_loopback_no_signal_not_applicable(tmp_path):
    # No §7.1 signal, no identities, and a NON-loopback target -> truly nothing to test.
    rec = _Recorder()
    out = bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=True, launcher=rec,
                                load_inputs=lambda s, o: _inputs_origin("http://example.test"),
                                vh_getter=lambda o: {"output": {}},
                                identities_getter=lambda origin: _idents(0), envelope=_envelope())
    assert out["bac_lane"] == "NOT_APPLICABLE"
    assert rec.calls == []
    assert _latest(tmp_path)["target_io_performed"] is False


def test_loopback_web_target_activates_needs_identities(tmp_path):
    # A loopback LAB web target is itself a DMI-AT candidate once the main exploit path has
    # run against it: the Lane activates and, with no identities yet, rests at NEEDS_IDENTITIES
    # (active, awaiting identities) — never NOT_APPLICABLE, and still zero target I/O.
    rec = _Recorder()
    out = bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=True, launcher=rec,
                                load_inputs=lambda s, o: _inputs(), vh_getter=lambda o: {"output": {}},
                                identities_getter=lambda origin: _idents(0), envelope=_envelope())
    assert out["bac_lane"] == "NEEDS_IDENTITIES"
    assert rec.calls == []
    rec_latest = _latest(tmp_path)
    assert rec_latest["target_io_performed"] is False
    assert any(s["kind"] == "loopback_web_target" for s in rec_latest["signals"])


def test_operator_identities_activate_without_surface_signal(tmp_path):
    # No recon/VH access-control signal, but the operator provisioned >=2 identities ->
    # the Lane activates (operator-intent) and (no envelope) rests at DRY_RUN_MATRIX.
    rec = _Recorder()
    out = bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=True, launcher=rec,
                                load_inputs=lambda s, o: _inputs(), vh_getter=lambda o: {"output": {}},
                                identities_getter=lambda origin: _idents(2), envelope=None, now=NOW)
    assert out["bac_lane"] == "DRY_RUN_MATRIX"
    rec_latest = _latest(tmp_path)
    assert {"kind": "operator_identities", "ref": "2"} in rec_latest["signals"]
    assert rec.calls == []


def test_signal_without_identities_needs_identities(tmp_path):
    rec = _Recorder()
    out = bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=True, launcher=rec,
                                load_inputs=lambda s, o: _inputs(_ENUM_OREF),
                                vh_getter=lambda o: {"output": _AC_VH},
                                identities_getter=lambda origin: _idents(1), envelope=_envelope())
    assert out["bac_lane"] == "NEEDS_IDENTITIES"
    assert rec.calls == []
    assert _latest(tmp_path)["target_io_performed"] is False


def test_identities_without_permission_dry_run_no_io(tmp_path):
    rec = _Recorder()
    out = bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=True, launcher=rec,
                                load_inputs=lambda s, o: _inputs(_ENUM_OREF),
                                vh_getter=lambda o: {"output": _AC_VH},
                                identities_getter=lambda origin: _idents(2),
                                envelope=None, now=NOW)       # no envelope -> no actuation
    assert out["bac_lane"] == "DRY_RUN_MATRIX"
    assert rec.calls == []                                    # launcher NOT called
    assert _latest(tmp_path)["target_io_performed"] is False


# --------------------------- launch + idempotency ---------------------------
def test_envelope_in_launches_once_then_idempotent(tmp_path):
    rec = _Recorder()
    kw = dict(enabled=True, launcher=rec, load_inputs=lambda s, o: _inputs(_ENUM_OREF),
              vh_getter=lambda o: {"output": _AC_VH}, identities_getter=lambda origin: _idents(2),
              envelope=_envelope(), now=NOW)
    out1 = bl.maybe_run_bac_lane(_svc(tmp_path), OID, **kw)
    assert out1["bac_lane"] == "LAUNCHED" and len(rec.calls) == 1
    out2 = bl.maybe_run_bac_lane(_svc(tmp_path), OID, **kw)
    assert out2["bac_lane"] == "IN_FLIGHT" and len(rec.calls) == 1   # not launched twice


def test_low_envelope_below_l3_dry_run(tmp_path):
    rec = _Recorder()
    out = bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=True, launcher=rec,
                                load_inputs=lambda s, o: _inputs(_ENUM_OREF),
                                vh_getter=lambda o: {"output": _AC_VH},
                                identities_getter=lambda origin: _idents(2),
                                envelope=_envelope(level=2), now=NOW)
    assert out["bac_lane"] == "DRY_RUN_MATRIX"
    assert rec.calls == []


# --------------------------- flag + robustness ------------------------------
def test_flag_off_is_noop(tmp_path):
    rec = _Recorder()
    out = bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=False, launcher=rec,
                                load_inputs=lambda s, o: _inputs(_ENUM_OREF),
                                vh_getter=lambda o: {"output": _AC_VH},
                                identities_getter=lambda origin: _idents(2), envelope=_envelope())
    assert out["bac_lane"] == "DISABLED_FLAG"
    assert rec.calls == []


def test_lane_exception_does_not_break_caller(tmp_path):
    # load_inputs raising must be swallowed into an INPUTS_UNAVAILABLE status, never propagate.
    out = bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=True, launcher=_Recorder(),
                                load_inputs=lambda s, o: (_ for _ in ()).throw(RuntimeError("boom")))
    assert out["bac_lane"] == "INPUTS_UNAVAILABLE"


# --------------------------- origin lock (§7.4) -----------------------------
def test_write_tier_blocked_when_online_loop_active(tmp_path):
    svc = _svc(tmp_path)
    target = {"target_type": "URL", "target_value": ORIGIN}
    out = bl.request_write(svc, OID, target, ["cand-xyz"], online_active=lambda: True)
    assert out["bac_lane"] == "BLOCKED" and out["reason"] == "ONLINE_LOOP_ACTIVE"
    assert out["cards"] == []
    assert _latest(tmp_path)["failed_rule_ids"] == ["ONLINE_LOOP_ACTIVE"]


def test_write_tier_allowed_when_origin_free(tmp_path):
    svc = _svc(tmp_path)
    target = {"target_type": "URL", "target_value": ORIGIN}
    out = bl.request_write(svc, OID, target, ["cand-xyz", "cand-abc"], online_active=lambda: False)
    assert out["bac_lane"] == "AWAITING_L3_WRITE"
    assert [c["candidate_id"] for c in out["cards"]] == ["cand-xyz", "cand-abc"]


# --------------------------- UI request-run wiring --------------------------
def test_request_run_creates_card_and_launches_worker(tmp_path):
    rec = _Recorder()
    target = {"target_type": "URL", "target_value": ORIGIN}
    out = bl.request_run(_svc(tmp_path), OID, target, launcher=rec)
    assert out["bac_lane"] == "AWAITING_L3" and out["worker"] == "AWAITING"
    assert out["approval_id"]
    assert len(rec.calls) == 1
    fn, args = rec.calls[0]
    assert fn is bl._run_campaign_after_approval and out["approval_id"] in args


def test_after_approval_worker_denied_does_not_run(tmp_path):
    target = {"target_type": "URL", "target_value": ORIGIN}
    res = bl._run_campaign_after_approval(_svc(tmp_path), OID, target, "appr-x",
                                          lambda broker, aid: "DENIED")
    assert res["status"] == "NOT_APPROVED:DENIED"
    assert _latest(tmp_path)["status"] == "DRY_RUN_MATRIX"
    assert _latest(tmp_path)["target_io_performed"] is False


# --------------------------- recent() (panel auto-bind) ---------------------
def test_recent_returns_latest_per_orchestration_newest_first(tmp_path):
    # Two orchestrations each written twice; recent() returns one row each, the LAST status,
    # most-recently-written first (so the panel binds to the mission whose Lane just fired).
    svc = _svc(tmp_path)
    db = svc.repository.sqlite_path
    bl._save_status(db, "orch-A", "m", ORIGIN, blc.STATUS_NEEDS_IDENTITIES,
                    {"applicable": True, "signals": []}, approved_count=0, envelope_in=False, target_io=False)
    bl._save_status(db, "orch-A", "m", ORIGIN, blc.STATUS_DRY_RUN_MATRIX,
                    {"applicable": True, "signals": []}, approved_count=2, envelope_in=False, target_io=False)
    bl._save_status(db, "orch-B", "m", ORIGIN, blc.STATUS_NEEDS_IDENTITIES,
                    {"applicable": True, "signals": []}, approved_count=0, envelope_in=False, target_io=False)
    repo = BacLaneRepository(bac_lane_sidecar_path_for(db))
    rows = repo.recent(limit=10)
    assert [r["orchestration_id"] for r in rows] == ["orch-B", "orch-A"]
    by_oid = {r["orchestration_id"]: r for r in rows}
    assert by_oid["orch-A"]["status"] == blc.STATUS_DRY_RUN_MATRIX   # latest, not the first
    assert by_oid["orch-A"]["identities_approved"] == 2


# --------------------------- contract integrity -----------------------------
def test_lane_status_record_seals_and_verifies(tmp_path):
    bl.maybe_run_bac_lane(_svc(tmp_path), OID, enabled=True, launcher=_Recorder(),
                          load_inputs=lambda s, o: _inputs(_ENUM_OREF),
                          vh_getter=lambda o: {"output": _AC_VH},
                          identities_getter=lambda origin: _idents(2), envelope=None, now=NOW)
    rec = _latest(tmp_path)
    assert blc.verify_lane_status(rec)
    tampered = dict(rec)
    tampered["target_io_performed"] = True
    assert not blc.verify_lane_status(tampered)


# --------------------------- B5: operator LAB seed endpoints ----------------
def test_clean_seed_path_sanitizes():
    assert bl._clean_seed_path("/rest/user/1", ORIGIN) == "/rest/user/1"
    assert bl._clean_seed_path("rest/user/1", ORIGIN) == "/rest/user/1"          # leading slash added
    assert bl._clean_seed_path(ORIGIN + "/api/Feedbacks/1", ORIGIN) == "/api/Feedbacks/1"
    assert bl._clean_seed_path("http://evil.example/x", ORIGIN) is None          # cross-origin
    assert bl._clean_seed_path("  ", ORIGIN) is None
    assert bl._clean_seed_path("# a comment", ORIGIN) is None
    assert bl._clean_seed_path("/has space", ORIGIN) is None


def test_merge_seed_endpoints_unions_additively():
    enum = {"object_reference_params": [{"name": "id"}],
            "endpoint_discoveries": [{"path": "/rest/products", "method": "GET"}]}
    merged = bl._merge_seed_endpoints(enum, ["/rest/user/1", "/rest/products", "http://evil/x"], ORIGIN)
    paths = [d["path"] for d in merged["endpoint_discoveries"]]
    assert paths == ["/rest/products", "/rest/user/1"]          # existing kept, new added, dup/cross-origin dropped
    assert merged["object_reference_params"] == [{"name": "id"}]  # other surface fields preserved


def test_request_run_forwards_seed_endpoints_to_worker(tmp_path):
    rec = _Recorder()
    target = {"target_type": "URL", "target_value": ORIGIN}
    out = bl.request_run(_svc(tmp_path), OID, target, launcher=rec,
                         seed_endpoints=["/rest/user/1", "/api/Feedbacks/1"])
    assert out["bac_lane"] == "AWAITING_L3"
    fn, args = rec.calls[0]
    assert fn is bl._run_campaign_after_approval
    assert ["/rest/user/1", "/api/Feedbacks/1"] in args          # threaded to the after-approval worker


# ---------- server-side (panel-independent) WRITE-tier auto-write trigger ----------
# The panel fires plan -> request-L3 -> launch on mission-bind when >=MIN_IDENTITIES identities
# are APPROVED, but only with the page open. maybe_server_auto_write runs the SAME thing from the
# L3 decision seam / exploitation-finalize so it works with NO page open. Fail-closed glue over
# auto_write; mints nothing. These tests isolate the new gating by injecting its collaborators.
def _patch_auto_write(monkeypatch, *, approved, pending=(), auto_out=None, app="juice"):
    """Make maybe_server_auto_write's dependencies deterministic. Returns the recorded
    auto_write call list so a test can assert whether (and with what) it fired.
    ``app`` = what identify_preset reports (the Juice-basket auto preset needs "juice")."""
    calls = []
    monkeypatch.setattr(bl, "_write_app", lambda s, o, i: app)
    monkeypatch.setattr(bl, "_resolve_campaign_target",
                        lambda s, o, f: {"target_type": "URL", "target_value": ORIGIN})
    monkeypatch.setattr(bl, "_authenticated_identities",
                        lambda db, origin, *a, **k: _idents(approved))
    monkeypatch.setattr(bl, "_pending_write_cards", lambda db, oid: list(pending))

    class _IdSvc:
        def reconcile_pending(self, *, l3_repo):
            return []
    monkeypatch.setattr(bl, "_identity_service", lambda db: _IdSvc())

    def _fake_auto(service, oid, target, **kw):
        calls.append({"oid": oid, "target": dict(target), "write_seed": kw.get("write_seed")})
        return dict(auto_out or {"bac_lane": "RUNNING_WRITE_TIER", "candidates": 1, "cards": []})
    monkeypatch.setattr(bl, "auto_write", _fake_auto)
    return calls


def test_server_auto_write_fires_when_identities_ready(tmp_path, monkeypatch):
    calls = _patch_auto_write(monkeypatch, approved=2)
    out = bl.maybe_server_auto_write(_svc(tmp_path), OID)
    assert out["bac_lane"] == "RUNNING_WRITE_TIER"
    assert len(calls) == 1 and calls[0]["oid"] == OID
    assert calls[0]["target"]["target_value"] == ORIGIN   # bare origin = panel target_origin


def test_server_auto_write_needs_two_identities_no_fire(tmp_path, monkeypatch):
    calls = _patch_auto_write(monkeypatch, approved=1)     # < MIN_IDENTITIES
    out = bl.maybe_server_auto_write(_svc(tmp_path), OID)
    assert out["bac_lane"] == "NEEDS_IDENTITIES" and out["identities_approved"] == 1
    assert calls == []                                     # auto_write NOT called — fail-closed


def test_server_auto_write_one_shot_after_launch(tmp_path, monkeypatch):
    calls = _patch_auto_write(monkeypatch, approved=2)
    svc = _svc(tmp_path)
    assert bl.maybe_server_auto_write(svc, OID)["bac_lane"] == "RUNNING_WRITE_TIER"
    out2 = bl.maybe_server_auto_write(svc, OID)            # a later identity approval re-enters
    assert out2["bac_lane"] == "ALREADY_FIRED"
    assert len(calls) == 1                                 # launched once, never re-planned


def test_server_auto_write_dedupes_pending_cards(tmp_path, monkeypatch):
    calls = _patch_auto_write(monkeypatch, approved=2,
                              pending=[{"approval_id": "a1", "action_class": bl.ACTION_CLASS_STATE_MUTATION}])
    out = bl.maybe_server_auto_write(_svc(tmp_path), OID)
    assert out["bac_lane"] == "ALREADY_PENDING"
    assert calls == []                                     # cards already await approval — none re-created


def test_server_auto_write_retries_after_blocked_not_armed(tmp_path, monkeypatch):
    # auto_write returns BLOCKED when the WRITE class is not ARMED: the one-shot must NOT latch,
    # so a later approval (after a human arms + approves) can still fire it.
    calls = _patch_auto_write(monkeypatch, approved=2, auto_out={"bac_lane": "BLOCKED", "reason": "not armed"})
    svc = _svc(tmp_path)
    assert bl.maybe_server_auto_write(svc, OID)["bac_lane"] == "BLOCKED"
    assert OID not in bl._SERVER_AUTO_WRITE_FIRED
    assert bl.maybe_server_auto_write(svc, OID)["bac_lane"] == "BLOCKED"
    assert len(calls) == 2                                 # retried (guard not latched on BLOCKED)


def test_server_auto_write_disabled_flag_is_noop(tmp_path, monkeypatch):
    calls = _patch_auto_write(monkeypatch, approved=2)
    monkeypatch.setattr(bl, "bac_lane_enabled", lambda explicit=None: False)
    out = bl.maybe_server_auto_write(_svc(tmp_path), OID)
    assert out["bac_lane"] == "DISABLED_FLAG" and calls == []


def test_identity_card_hook_routes_identity_card(tmp_path, monkeypatch):
    seen = {}

    def _fake(service, oid, **k):
        seen["oid"] = oid
        seen["source"] = k.get("source")
        return {"bac_lane": "RUNNING_WRITE_TIER"}
    monkeypatch.setattr(bl, "maybe_server_auto_write", _fake)
    card = {"binding": {"primitive_id": "authz-identity:ident-7"}, "orchestration_id": OID}
    out = bl.maybe_server_auto_write_on_identity_card(_svc(tmp_path), card)
    assert out["bac_lane"] == "RUNNING_WRITE_TIER" and seen["oid"] == OID
    assert seen["source"] == bl.SRC_IDENTITY_APPROVAL


def test_identity_card_hook_ignores_non_identity_card(tmp_path, monkeypatch):
    monkeypatch.setattr(bl, "maybe_server_auto_write",
                        lambda *a, **k: pytest.fail("must not fire for a non-identity card"))
    # a WRITE card (or any other class) must leave the generic approval plane untouched
    for pid in ("authz-write:cand-1", "authz-campaign", ""):
        card = {"binding": {"primitive_id": pid}, "orchestration_id": OID}
        assert bl.maybe_server_auto_write_on_identity_card(_svc(tmp_path), card) is None


def test_identity_card_hook_ignores_empty_orchestration(tmp_path, monkeypatch):
    monkeypatch.setattr(bl, "maybe_server_auto_write",
                        lambda *a, **k: pytest.fail("must not fire without a bound orchestration"))
    card = {"binding": {"primitive_id": "authz-identity:ident-7"}, "orchestration_id": ""}
    assert bl.maybe_server_auto_write_on_identity_card(_svc(tmp_path), card) is None


# ---------- durable auto-trigger ledger (survives restart) ----------
def test_autowrite_ledger_latches_only_on_launch(tmp_path):
    repo = BacLaneRepository(bac_lane_sidecar_path_for(str(tmp_path / "pentest_subsystem.db")))
    # a not-ready attempt is recorded but does NOT latch (retries stay possible)
    repo.mark_autowrite_trigger(orchestration_id=OID, mission_id="m", target_origin=ORIGIN,
                                outcome="NEEDS_IDENTITIES", candidates=0, source="running_sweep")
    assert repo.autowrite_launched(OID) is False
    # a launch latches
    repo.mark_autowrite_trigger(orchestration_id=OID, mission_id="m", target_origin=ORIGIN,
                                outcome="RUNNING_WRITE_TIER", candidates=2, source="running_sweep")
    assert repo.autowrite_launched(OID) is True
    rec = repo.get_autowrite_trigger(OID)
    assert rec["outcome"] == "RUNNING_WRITE_TIER" and rec["candidates"] == 2 and rec["launched"] == 1
    # a later not-ready attempt must NOT un-latch the launched row
    repo.mark_autowrite_trigger(orchestration_id=OID, mission_id="m", target_origin=ORIGIN,
                                outcome="BLOCKED", candidates=0, source="identity_approval")
    assert repo.autowrite_launched(OID) is True
    assert repo.get_autowrite_trigger(OID)["outcome"] == "RUNNING_WRITE_TIER"


def test_server_auto_write_records_and_persists_across_restart(tmp_path, monkeypatch):
    calls = _patch_auto_write(monkeypatch, approved=2)
    svc = _svc(tmp_path)
    out = bl.maybe_server_auto_write(svc, OID, source="running_sweep")
    assert out["bac_lane"] == "RUNNING_WRITE_TIER" and len(calls) == 1
    # durable ledger row written
    repo = BacLaneRepository(bac_lane_sidecar_path_for(str(tmp_path / "pentest_subsystem.db")))
    assert repo.autowrite_launched(OID) is True
    assert repo.get_autowrite_trigger(OID)["source"] == "running_sweep"
    # simulate a RESTART: in-process cache gone, but the DB latch still blocks a re-trigger
    bl._SERVER_AUTO_WRITE_FIRED.clear()
    out2 = bl.maybe_server_auto_write(svc, OID, source="running_sweep")
    assert out2["bac_lane"] == "ALREADY_FIRED" and len(calls) == 1   # never re-planned


# ---------- running-mission sweep (startup / tick) ----------
class _SweepService(_Service):
    def __init__(self, path, orchestrations):
        super().__init__(path)
        self._orchestrations = orchestrations

    def list_agentic_orchestrations(self, *, orchestration_status=None, limit=100):
        assert orchestration_status == "ACTIVE"
        return list(self._orchestrations)


def test_sweep_fires_only_in_module_running_missions(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(bl, "maybe_server_auto_write",
                        lambda service, oid, **k: seen.append(oid) or {"bac_lane": "RUNNING_WRITE_TIER"})

    class _Repo2:
        def latest(self, oid):                       # oid-A is in the module, oid-B is not
            return {"status": "COMPLETED"} if oid == "oid-A" else None
    monkeypatch.setattr(bl, "_lane_repo", lambda db: _Repo2())
    svc = _SweepService(tmp_path / "pentest_subsystem.db",
                        [{"orchestration_id": "oid-A"}, {"orchestration_id": "oid-B"}, {}])
    out = bl.sweep_bac_autowrite(svc)
    assert seen == ["oid-A"]                          # only the in-module running mission fired
    assert out["swept"] == 1 and out["launched"] == 1
    assert out["by_outcome"]["RUNNING_WRITE_TIER"] == 1


def test_sweep_no_orchestration_source_is_safe(tmp_path):
    out = bl.sweep_bac_autowrite(_svc(tmp_path))      # _Service has no list_agentic_orchestrations
    assert out["bac_lane"] == "NO_ORCHESTRATIONS" and out["swept"] == 0


def test_read_sweep_fires_only_in_module_running_missions(tmp_path, monkeypatch):
    seen = []
    # READ sweep delegates to maybe_run_bac_lane (keeps every gate); stub it to observe dispatch.
    monkeypatch.setattr(bl, "maybe_run_bac_lane",
                        lambda service, oid, **k: seen.append(oid) or {"bac_lane": "LAUNCHED"})

    class _Repo2:
        def latest(self, oid):                       # oid-A is in the module, oid-B is not
            return {"status": "DRY_RUN_MATRIX"} if oid == "oid-A" else None
    monkeypatch.setattr(bl, "_lane_repo", lambda db: _Repo2())
    svc = _SweepService(tmp_path / "pentest_subsystem.db",
                        [{"orchestration_id": "oid-A"}, {"orchestration_id": "oid-B"}, {}])
    out = bl.sweep_bac_read_tier(svc)
    assert seen == ["oid-A"]                          # only the in-module running mission fired
    assert out["swept"] == 1 and out["launched"] == 1
    assert out["by_outcome"]["LAUNCHED"] == 1


def test_read_sweep_counts_non_launched_without_minting(tmp_path, monkeypatch):
    # A swept mission with no authorization stays DRY_RUN: swept, but never counted as launched.
    monkeypatch.setattr(bl, "maybe_run_bac_lane",
                        lambda service, oid, **k: {"bac_lane": "DRY_RUN_MATRIX"})

    class _Repo2:
        def latest(self, oid):
            return {"status": "DRY_RUN_MATRIX"}
    monkeypatch.setattr(bl, "_lane_repo", lambda db: _Repo2())
    svc = _SweepService(tmp_path / "pentest_subsystem.db", [{"orchestration_id": "oid-A"}])
    out = bl.sweep_bac_read_tier(svc)
    assert out["swept"] == 1 and out["launched"] == 0
    assert out["by_outcome"]["DRY_RUN_MATRIX"] == 1


def test_read_sweep_no_orchestration_source_is_safe(tmp_path):
    out = bl.sweep_bac_read_tier(_svc(tmp_path))      # _Service has no list_agentic_orchestrations
    assert out["bac_lane"] == "NO_ORCHESTRATIONS" and out["swept"] == 0


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))


# --------------------- worker exception leaves a sealed trace ---------------------
# Live DVWA regression: the READ campaign died on a raw TimeoutError right after the L3
# token was consumed; the worker swallowed it and the panel stayed at AWAITING_L3 with no
# record. A dying worker must now save HALTED naming the exception, log it, free the lock,
# and NOT chain the WRITE tier.
def test_read_worker_exception_saves_halted_status_and_logs(tmp_path, capsys):
    def _boom(*a, **k):
        raise TimeoutError("timed out")
    bl._INFLIGHT.add(OID)
    out = bl.run_lane_worker(_svc(tmp_path), OID, _inputs(), _idents(2),
                             vault=object(), run_campaign=_boom, approval_token="appr-x")
    assert out["error"] == "timed out"
    latest = _latest(tmp_path)
    assert latest["status"] == blc.STATUS_HALTED
    assert latest["failed_rule_ids"] == ["WORKER_EXCEPTION:READ:TimeoutError"]
    assert latest["mission_id"] == "mission-b6"
    assert blc.verify_lane_status(latest)
    assert OID not in bl._INFLIGHT
    err = capsys.readouterr().err
    assert "[bac-lane] READ worker exception" in err and "TimeoutError" in err


def test_after_approval_exception_before_worker_saves_halted(tmp_path, capsys):
    def _awaiter(broker, aid):
        raise RuntimeError("broker down")
    target = {"target_type": "URL", "target_value": ORIGIN}
    res = bl._run_campaign_after_approval(_svc(tmp_path), OID, target, "appr-x", _awaiter)
    assert res == {"error": "broker down"}
    latest = _latest(tmp_path)
    assert latest["status"] == blc.STATUS_HALTED
    assert latest["failed_rule_ids"] == ["WORKER_EXCEPTION:READ:RuntimeError"]
    assert latest["target_io_performed"] is False
    assert "broker down" in capsys.readouterr().err



# ------------- WRITE preset gating: never put inapplicable L3 cards to a human -------------
# Live DVWA: the auto WRITE tier ran the Juice basket preset, minted 2 authz-write L3 cards a
# human approved, and could synthesize zero requests. Now an UNRECOGNISED target (no preset is
# written for it) yields NO_APPLICABLE_PRESET, no plan, no card. (Juice and DVWA each have a
# preset and run — see the per-app selection test below.)
@pytest.mark.parametrize("app", ["wordpress", None])
def test_server_auto_write_skips_inapplicable_preset(tmp_path, monkeypatch, app):
    calls = _patch_auto_write(monkeypatch, approved=2, app=app)
    out = bl.maybe_server_auto_write(_svc(tmp_path), OID, source="t")
    assert out["bac_lane"] == bl.NO_APPLICABLE_PRESET and out["app"] == app
    assert calls == []
    assert OID not in bl._SERVER_AUTO_WRITE_FIRED        # not latched: recorded, retryable
    repo = BacLaneRepository(bac_lane_sidecar_path_for(str(tmp_path / "pentest_subsystem.db")))
    assert not repo.autowrite_launched(OID)


# The server auto-write picks the preset written for the IDENTIFIED app: Juice -> the two-step
# Manipulate-Basket reassign, DVWA -> the missing-authorization authbypass write.
@pytest.mark.parametrize("app,preset", [("juice", "basket_item_reassign"),
                                        ("dvwa", "dvwa_authbypass_details")])
def test_server_auto_write_selects_preset_per_app(tmp_path, monkeypatch, app, preset):
    calls = _patch_auto_write(monkeypatch, approved=2, app=app)
    out = bl.maybe_server_auto_write(_svc(tmp_path), OID, source="t")
    assert out["bac_lane"] == "RUNNING_WRITE_TIER"
    assert len(calls) == 1 and calls[0]["write_seed"] == {"preset": preset}


def test_auto_write_refuses_preset_for_other_identified_app(tmp_path, monkeypatch):
    monkeypatch.setattr(bl, "_write_app", lambda s, o, i: "dvwa")
    def _no_plan(*a, **k):
        raise AssertionError("plan_write must not run for an inapplicable preset")
    monkeypatch.setattr(bl, "plan_write", _no_plan)
    monkeypatch.setattr(bl, "request_write", _no_plan)
    out = bl.auto_write(_svc(tmp_path), OID, {"target_type": "URL", "target_value": ORIGIN},
                        write_seed={"preset": "basket_item_reassign"})
    assert out == {"bac_lane": bl.NO_APPLICABLE_PRESET, "cards": [],
                   "preset": "basket_item_reassign", "app": "dvwa"}


def test_preset_applicable_matrix():
    from pentest_subsystem import bac_write_spec_catalog as wsc
    assert wsc.preset_applicable("basket_item_reassign", "juice")
    assert not wsc.preset_applicable("basket_item_reassign", "dvwa")
    assert not wsc.preset_applicable("basket_item_reassign", None)
    assert wsc.preset_applicable("basket_item", None, allow_unknown_app=True)
    assert not wsc.preset_applicable("no-such-preset", "juice")


# ------------- WRITE target: card binding == run target == campaign target -------------
# Live DVWA: the WRITE tier ran against the bare origin and crawled "/" (302 to the XAMPP
# dashboard). Cards and run now use the canonical campaign target (app path kept).
def test_request_and_run_write_use_campaign_target(tmp_path, monkeypatch):
    camp = {"target_type": "URL", "target_value": "http://127.0.0.1:80/dvwa"}
    monkeypatch.setattr(bl, "_resolve_campaign_target", lambda s, o, f: dict(camp))
    seen = {}

    class _Broker:
        def __init__(self, *a, **k):
            pass

        def request_approval(self, **kw):
            seen.setdefault("card_targets", []).append(dict(kw["target"]))
            return {"approval_id": "appr-" + kw["nonce"]}
    monkeypatch.setattr(bl, "PersistentApprovalBroker", _Broker)
    bare = {"target_type": "URL", "target_value": "http://127.0.0.1:80"}
    req = bl.request_write(_svc(tmp_path), OID, bare, ["cand-1"], online_active=lambda: False)
    assert req["bac_lane"] == "AWAITING_L3_WRITE"
    assert seen["card_targets"] == [camp]

    launched = []
    out = bl.run_write(_svc(tmp_path), OID, bare, card_map={"cand-1": "appr-cand-1"},
                       launcher=lambda fn, *args: launched.append(args))
    assert out["bac_lane"] == "RUNNING_WRITE_TIER"
    assert launched and launched[0][2] == camp           # (service, oid, target, ...)


def test_write_app_falls_back_to_identity_login_recipes(tmp_path, monkeypatch):
    # Juice's SPA enumeration surface is often too thin for identify_preset (live: null for
    # every Juice mission); the approved identities' JSON login URL still names the app.
    monkeypatch.setattr(bl, "identify_preset", lambda s, o, **k: None)
    juice = [{"auth_recipe": {"login_url": "http://127.0.0.1:3000/rest/user/login"}}]
    dvwa = [{"auth_recipe": {"login_page_url": "http://127.0.0.1:80/dvwa/login.php",
                             "login_post_url": "http://127.0.0.1:80/dvwa/login.php"}}]
    other = [{"auth_recipe": {"login_page_url": "http://127.0.0.1:9091/signin"}}]
    assert bl._write_app(_svc(tmp_path), OID, juice) == "juice"
    assert bl._write_app(_svc(tmp_path), OID, dvwa) == "dvwa"
    assert bl._write_app(_svc(tmp_path), OID, other) is None
    assert bl._write_app(_svc(tmp_path), OID, []) is None
    # the enumeration surface wins when it does identify the app
    monkeypatch.setattr(bl, "identify_preset", lambda s, o, **k: "dvwa")
    assert bl._write_app(_svc(tmp_path), OID, juice) == "dvwa"
