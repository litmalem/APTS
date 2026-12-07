"""Stage 7-OL (#2) acceptance — pentest-side GSS autonomy-envelope client.

Gate STAGE_7_OL_GSS_CLIENT_ACCEPTANCE: a fetched AL-025 grant maps to a sealed
autonomy envelope bound to the current orchestration; every failure mode (no base
URL seam, network error, 404/no grant, missing id, tampered shape) is fail-closed
(None). HTTP is mocked, so no GSS/DB is needed.
"""
import json
import types

import pytest

from pentest_subsystem import gss_autonomy_client as gac
from pentest_subsystem.orchestration.autonomy_envelope import verify_autonomy_envelope

_OID = "paorch-" + "f" * 49
_MID = "mission-gmo-gss"
_SCOPE = "scope-gss-1"


def _grant(level=3, mission=_MID, scope=_SCOPE):
    return {"grant_id": "glevel-1", "mission_id": mission, "scope_contract_id": scope,
            "authorized_level": level, "approver": "alice", "authorization_reference": "AL-025-ref",
            "valid_from": "2026-01-01T00:00:00Z", "valid_until": "2030-01-01T00:00:00Z", "status": "ACTIVE"}


class _Resp:
    def __init__(self, payload): self._p = payload
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def read(self): return json.dumps(self._p).encode("utf-8")


def _patch(monkeypatch, payload=None, exc=None):
    def fake(req, timeout=None):
        if exc:
            raise exc
        return _Resp(payload)
    monkeypatch.setattr(gac.urllib.request, "urlopen", fake)


def test_STAGE_7_OL_GSS_CLIENT_ACCEPTANCE_grant_maps_to_bound_sealed_envelope(monkeypatch):
    _patch(monkeypatch, {"status": "completed", "authorization_level_grant": _grant(3)})
    env = gac.fetch_active_autonomy_envelope(_OID, mission_id=_MID, scope_contract_id=_SCOPE, base_url="http://gss")
    assert env is not None and verify_autonomy_envelope(env)
    assert env["orchestration_id"] == _OID and env["mission_id"] == _MID
    assert env["authorized_level"] == 3 and env["status"] == "ACTIVE"


def test_no_grant_in_body_is_none(monkeypatch):
    _patch(monkeypatch, {"status": "completed"})          # 404-shaped / no grant key
    assert gac.fetch_active_autonomy_envelope(_OID, mission_id=_MID, scope_contract_id=_SCOPE) is None


def test_network_error_is_none(monkeypatch):
    _patch(monkeypatch, exc=OSError("gss unreachable"))
    assert gac.fetch_active_autonomy_envelope(_OID, mission_id=_MID, scope_contract_id=_SCOPE) is None


def test_requires_mission_id_scope_optional(monkeypatch):
    # mission_id is required; scope_contract_id is optional (GSS resolves it from mission).
    assert gac.fetch_active_autonomy_envelope(_OID, mission_id="", scope_contract_id=_SCOPE) is None
    _patch(monkeypatch, {"authorization_level_grant": _grant(3)})
    env = gac.fetch_active_autonomy_envelope(_OID, mission_id=_MID)   # no scope passed
    assert env is not None and env["scope_contract_id"] == _SCOPE     # taken from the returned grant


def test_autonomy_envelope_for_needs_only_mission_id(monkeypatch):
    import pentest_subsystem.online_exploitation_runtime as rt
    monkeypatch.setattr(rt, "load_mission_loop_inputs", lambda s, o: {"mission_id": _MID})
    _patch(monkeypatch, {"authorization_level_grant": _grant(3)})
    # No scope accessor: GSS resolves the mission's active scope -> envelope still returned.
    env = gac.autonomy_envelope_for(types.SimpleNamespace(), _OID, base_url="http://gss")
    assert env is not None and env["orchestration_id"] == _OID and env["scope_contract_id"] == _SCOPE
    # No mission_id resolvable -> None (fail-closed).
    monkeypatch.setattr(rt, "load_mission_loop_inputs", lambda s, o: {"mission_id": None})
    assert gac.autonomy_envelope_for(types.SimpleNamespace(), _OID, base_url="http://gss") is None
