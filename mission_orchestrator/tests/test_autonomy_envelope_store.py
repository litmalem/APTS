"""Acceptance gate — Opsi A sealed-envelope handoff store (STAGE_AL025_HANDOFF_ACCEPTANCE).

Proves the local autonomy-envelope seam is additive and fail-closed:
  * a human-approved, sealed, orchestration-bound envelope round-trips and resolves;
  * resolve_mission_envelope picks it up with NO in-process seam and NO GSS HTTP;
  * evaluate_dispatch_envelope then says IN_ENVELOPE for exploitation at L3;
  * tampering, mis-binding, wrong schema, or a missing file all fail closed to None;
  * the store refuses to persist an unverifiable envelope (never seals/mints here).
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from pentest_subsystem import autonomy_envelope_store as store
from pentest_subsystem.exploitation_online_first import resolve_mission_envelope
from pentest_subsystem.orchestration.autonomy_envelope import (
    build_autonomy_envelope, evaluate_dispatch_envelope, verify_autonomy_envelope,
    DISPOSITION_IN_ENVELOPE)

OID = "paorch-abc123def456"
MISSION = "mission-gmo-test-0001"


class _Svc:
    def __init__(self, db: Path):
        self.repository = type("R", (), {"sqlite_path": db})()


def _mk_db(tmp_path: Path) -> Path:
    db = tmp_path / "pentest_subsystem.db"
    db.write_text("", encoding="utf-8")
    return db


def _sealed(orchestration_id: str = OID, level: int = 3,
            valid_from=None, valid_until=None, status: str = "ACTIVE") -> dict:
    now = datetime.now(timezone.utc)
    return build_autonomy_envelope(
        envelope_id="glevel-test", mission_id=MISSION, orchestration_id=orchestration_id,
        scope_contract_id="scope-test", authorized_level=level, approver="operator-human",
        authorization_reference="AUTHZ-REF-TEST",
        valid_from=valid_from or (now - timedelta(minutes=1)),
        valid_until=valid_until or (now + timedelta(hours=1)), status=status)


def test_roundtrip_and_resolve_in_envelope(tmp_path):
    svc = _Svc(_mk_db(tmp_path))
    env = _sealed()
    path = store.write_sealed_envelope(svc, env)
    assert path.exists()

    got = store.read_active_envelope(svc, OID)
    assert got is not None and got["envelope_id"] == "glevel-test"

    # resolve_mission_envelope has NO in-process seam here and no APTS_GSS_BASE_URL set.
    resolved = resolve_mission_envelope(svc, OID)
    assert resolved is not None and verify_autonomy_envelope(resolved)

    dec = evaluate_dispatch_envelope(resolved, capability_id="exploitation",
                                     now=datetime.now(timezone.utc))
    assert dec["disposition"] == DISPOSITION_IN_ENVELOPE
    assert dec["in_envelope"] is True


def test_missing_file_fails_closed(tmp_path):
    svc = _Svc(_mk_db(tmp_path))
    assert store.read_active_envelope(svc, OID) is None
    assert resolve_mission_envelope(svc, OID) is None


def test_tampered_envelope_fails_closed(tmp_path):
    svc = _Svc(_mk_db(tmp_path))
    store.write_sealed_envelope(svc, _sealed())
    f = store.store_dir(svc) / f"{OID}.json"
    data = json.loads(f.read_text(encoding="utf-8"))
    data["authorized_level"] = 4  # raise the ceiling without re-sealing
    f.write_text(json.dumps(data), encoding="utf-8")
    assert store.read_active_envelope(svc, OID) is None
    assert resolve_mission_envelope(svc, OID) is None


def test_mis_bound_envelope_fails_closed(tmp_path):
    svc = _Svc(_mk_db(tmp_path))
    # Seal for a DIFFERENT orchestration, then drop it under OID's filename.
    other = _sealed(orchestration_id="paorch-someoneelse")
    (store.store_dir(svc)).mkdir(parents=True, exist_ok=True)
    (store.store_dir(svc) / f"{OID}.json").write_text(json.dumps(other), encoding="utf-8")
    assert store.read_active_envelope(svc, OID) is None


def test_wrong_schema_fails_closed(tmp_path):
    svc = _Svc(_mk_db(tmp_path))
    (store.store_dir(svc)).mkdir(parents=True, exist_ok=True)
    (store.store_dir(svc) / f"{OID}.json").write_text(
        json.dumps({"schema_version": "something-else", "orchestration_id": OID}), encoding="utf-8")
    assert store.read_active_envelope(svc, OID) is None


def test_write_refuses_unverifiable(tmp_path):
    svc = _Svc(_mk_db(tmp_path))
    env = _sealed()
    env["record_sha256"] = "0" * 64  # break the seal
    with pytest.raises(ValueError):
        store.write_sealed_envelope(svc, env)


def test_expired_envelope_resolves_but_not_in_envelope(tmp_path):
    # Fail-closed at EVALUATION, transparently (not silently dropped at read).
    svc = _Svc(_mk_db(tmp_path))
    now = datetime.now(timezone.utc)
    env = _sealed(valid_from=now - timedelta(hours=2), valid_until=now - timedelta(hours=1))
    store.write_sealed_envelope(svc, env)
    resolved = resolve_mission_envelope(svc, OID)
    assert resolved is not None  # surfaced
    dec = evaluate_dispatch_envelope(resolved, capability_id="exploitation", now=now)
    assert dec["in_envelope"] is False
    assert "ENVELOPE-WINDOW" in dec["failed_rule_ids"]


def test_env_override_store_dir(tmp_path, monkeypatch):
    custom = tmp_path / "custom_store"
    monkeypatch.setenv(store.STORE_DIR_ENV, str(custom))
    svc = _Svc(tmp_path / "unused.db")
    store.write_sealed_envelope(svc, _sealed())
    assert (custom / f"{OID}.json").exists()
    assert store.read_active_envelope(svc, OID) is not None
