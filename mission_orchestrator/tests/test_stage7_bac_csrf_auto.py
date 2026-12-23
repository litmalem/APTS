"""WS-BAC-LANE — server-side CSRF-tier auto-trigger (panel-independent).

Counterpart of the READ (campaign-L3) and WRITE auto-triggers: maybe_server_auto_csrf picks the
pack from the recognised lab preset and the victim identity deterministically, then fires the
panel's request_csrf (ONE L3 CONTROLLED_STATE_MUTATION card + awaiting worker) WITHOUT the page
open. Fail-closed glue: a human must still approve each card, the WRITE tier must be ARMED, and
READ/WRITE run first. Collaborators are injected — no worker ever touches a target.

Run: python3 tests/test_stage7_bac_csrf_auto.py  (or via pytest)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import l3_approval_contract as lac
from pentest_subsystem.bac_lane_repository import BacLaneRepository, bac_lane_sidecar_path_for

STAGE_7_BAC_CSRF_AUTO_ACCEPTANCE = "apts-stage7-bac-csrf-auto-acceptance-v1"

OID = "paorch-" + "d" * 48
ORIGIN = "http://127.0.0.1:3000"


class _Repo:
    def __init__(self, path):
        self.sqlite_path = str(path)


class _Service:
    def __init__(self, path, orchestrations=()):
        self.repository = _Repo(path)
        self._orch = list(orchestrations)

    def list_agentic_orchestrations(self, orchestration_status=None, limit=100):
        return list(self._orch)


def _svc(tmp_path, **kw):
    return _Service(tmp_path / "pentest_subsystem.db", **kw)


def _repo(tmp_path):
    return BacLaneRepository(bac_lane_sidecar_path_for(str(tmp_path / "pentest_subsystem.db")))


def _idents():
    return [{"identity_id": "ident-admin", "label": "admin", "role_rank": 3, "target_origin": ORIGIN,
             "state": "APPROVED"},
            {"identity_id": "ident-u1", "label": "user1", "role_rank": 1, "target_origin": ORIGIN,
             "state": "APPROVED"}]


@pytest.fixture(autouse=True)
def _clear():
    bl._INFLIGHT.clear()
    yield
    bl._INFLIGHT.clear()


def _patch(monkeypatch, *, idents=None, pending=(), out=None):
    calls = []
    monkeypatch.setattr(bl, "_resolve_campaign_target",
                        lambda s, o, f: {"target_type": "URL", "target_value": ORIGIN})
    monkeypatch.setattr(bl, "_authenticated_identities",
                        lambda db, origin, *a, **k: list(_idents() if idents is None else idents))
    monkeypatch.setattr(bl, "_pending_csrf_cards", lambda db, oid: list(pending))

    class _IdSvc:
        def reconcile_pending(self, *, l3_repo):
            return []
    monkeypatch.setattr(bl, "_identity_service", lambda db: _IdSvc())

    def _fake_request(service, oid, **kw):
        calls.append(dict(kw, oid=oid))
        return dict(out or {"bac_lane": "AWAITING_L3_CSRF", "approval_id": f"l3appr-{len(calls)}",
                            "pack_id": kw["pack_id"], "target_origin": ORIGIN})
    monkeypatch.setattr(bl, "request_csrf", _fake_request)
    return calls


def _run(svc, preset="juice", armed=True, **kw):
    return bl.maybe_server_auto_csrf(svc, OID, source="t", preset_getter=lambda s, o: preset,
                                     armed_check=lambda db, o, origin: armed, **kw)


def test_auto_csrf_fires_juice_pack_with_lowest_role_victim(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    out = _run(_svc(tmp_path))
    assert out["bac_lane"] == "AWAITING_L3_CSRF" and out["pack_id"] == "juice-profile-username"
    assert len(calls) == 1
    assert calls[0]["identity_id"] == "ident-u1"          # lowest role_rank = victim (deterministic)
    assert calls[0]["auto_source"] == "t"
    assert _repo(tmp_path).autocsrf_launched_packs(OID) == {"juice-profile-username"}


def test_auto_csrf_one_shot_per_pack(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    svc = _svc(tmp_path)
    assert _run(svc)["bac_lane"] == "AWAITING_L3_CSRF"
    assert _run(svc)["bac_lane"] == "ALL_PACKS_DONE"
    assert len(calls) == 1


def test_auto_csrf_dvwa_levels_in_order(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    svc = _svc(tmp_path)
    seen = [_run(svc, preset="dvwa")["pack_id"] for _ in range(4)]
    assert seen == ["dvwa-csrf-password-low", "dvwa-csrf-password-medium",
                    "dvwa-csrf-password-high", "dvwa-csrf-password-impossible"]
    assert _run(svc, preset="dvwa")["bac_lane"] == "ALL_PACKS_DONE"
    assert len(calls) == 4


def test_auto_csrf_unknown_target_no_pack(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    assert _run(_svc(tmp_path), preset=None)["bac_lane"] == "NO_PACK"
    assert calls == []


def test_auto_csrf_not_armed_mints_nothing_and_retries(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    svc = _svc(tmp_path)
    assert _run(svc, armed=False)["bac_lane"] == "WRITE_NOT_ARMED"
    assert calls == []
    assert _repo(tmp_path).autocsrf_launched_packs(OID) == set()   # not latched
    assert _run(svc, armed=True)["bac_lane"] == "AWAITING_L3_CSRF"  # retried once armed


def test_auto_csrf_needs_identity(tmp_path, monkeypatch):
    calls = _patch(monkeypatch, idents=[])
    assert _run(_svc(tmp_path))["bac_lane"] == "NEEDS_IDENTITY"
    assert calls == []


def test_auto_csrf_defers_while_read_or_write_in_flight(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    bl._INFLIGHT.add(OID)                                   # READ/WRITE worker holds the lane
    assert _run(_svc(tmp_path))["bac_lane"] == "IN_FLIGHT_OTHER_TIER"
    assert calls == []


def test_auto_csrf_pending_card_dedupes(tmp_path, monkeypatch):
    calls = _patch(monkeypatch, pending=[{"approval_id": "x"}])
    assert _run(_svc(tmp_path))["bac_lane"] == "ALREADY_PENDING"
    assert calls == []


def test_declined_card_stops_auto_sequence(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    svc = _svc(tmp_path)
    monkeypatch.setattr(bl, "identify_preset", lambda s, o: "dvwa")
    monkeypatch.setattr("pentest_subsystem.write_tier_arming_service.is_write_tier_armed",
                        lambda *a: True)
    assert bl.maybe_server_auto_csrf(svc, OID, source="t")["bac_lane"] == "AWAITING_L3_CSRF"
    bl._chain_after_auto_csrf(svc, OID, {"bac_lane": "CSRF_COMPLETED", "l3_state": lac.S_DENIED})
    assert bl.maybe_server_auto_csrf(svc, OID, source="t")["bac_lane"] == "AUTO_STOPPED"
    assert len(calls) == 1                                  # the 'no' is never routed around
    assert bl.csrf_auto_status(svc, OID)["stopped"] is not None


def test_approved_run_chains_next_pack(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    svc = _svc(tmp_path)
    monkeypatch.setattr(bl, "identify_preset", lambda s, o: "dvwa")
    monkeypatch.setattr("pentest_subsystem.write_tier_arming_service.is_write_tier_armed",
                        lambda *a: True)
    bl.maybe_server_auto_csrf(svc, OID, source="t")
    bl._chain_after_auto_csrf(svc, OID, {"bac_lane": "CSRF_COMPLETED", "l3_state": lac.S_APPROVED})
    assert [c["pack_id"] for c in calls] == ["dvwa-csrf-password-low", "dvwa-csrf-password-medium"]


def test_identity_card_seam_ignores_other_cards(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    out = bl.maybe_server_auto_csrf_on_identity_card(
        _svc(tmp_path), {"binding": {"primitive_id": "authz-write:x"}, "orchestration_id": OID})
    assert out is None and calls == []


def test_sweep_only_in_module_orchestrations(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    monkeypatch.setattr(bl, "identify_preset", lambda s, o: "juice")
    monkeypatch.setattr("pentest_subsystem.write_tier_arming_service.is_write_tier_armed",
                        lambda *a: True)
    other = "paorch-" + "e" * 48
    svc = _svc(tmp_path, orchestrations=[{"orchestration_id": OID}, {"orchestration_id": other}])
    repo = _repo(tmp_path)
    monkeypatch.setattr(BacLaneRepository, "latest",
                        lambda self, oid: {"x": 1} if oid == OID else None)
    summary = bl.sweep_bac_csrf_tier(svc)
    assert summary["swept"] == 1 and summary["launched"] == 1
    assert [c["oid"] for c in calls] == [OID]
    assert repo.autocsrf_launched_packs(other) == set()


def test_pending_write_cards_ignore_csrf_cards(monkeypatch):
    class _B:
        def __init__(self, *_):
            pass

        def pending(self, orchestration_id=None):
            return [{"action_class": bl.ACTION_CLASS_STATE_MUTATION, "primitive_id": "csrf-probe:p"},
                    {"action_class": bl.ACTION_CLASS_STATE_MUTATION, "primitive_id": "authz-write:c"}]
    monkeypatch.setattr(bl, "PersistentApprovalBroker", _B)
    monkeypatch.setattr(bl, "L3ApprovalRepository", lambda p: None)
    assert [c["primitive_id"] for c in bl._pending_write_cards("x.db", OID)] == ["authz-write:c"]
    assert [c["primitive_id"] for c in bl._pending_csrf_cards("x.db", OID)] == ["csrf-probe:p"]


def test_preset_falls_back_to_identity_recipe_when_enum_empty(tmp_path, monkeypatch):
    # Live finding: a mission with an EMPTY enumeration surface -> identify_preset None -> NO_PACK.
    # The approved identities' stored auth recipe (login URL, no secret) still names the app.
    _patch(monkeypatch, idents=[dict(_idents()[1], auth_recipe={
        "kind": "JSON_BEARER", "login_url": ORIGIN + "/rest/user/login"})])
    monkeypatch.setattr(bl, "identify_preset", lambda s, o: None)
    plan = bl.csrf_auto_plan(_svc(tmp_path), OID)
    assert plan["preset"] == "juice" and plan["preset_basis"] == "identity_recipe"
    assert plan["packs"] == ["juice-profile-username"]


def test_preset_none_when_no_signal(tmp_path, monkeypatch):
    _patch(monkeypatch, idents=[dict(_idents()[1], auth_recipe={"login_url": ORIGIN + "/login"})])
    monkeypatch.setattr(bl, "identify_preset", lambda s, o: None)
    assert bl.csrf_auto_plan(_svc(tmp_path), OID)["packs"] == []


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
