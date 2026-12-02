"""Stage F2.4 acceptance — append-only, hash-only fuzz-campaign persistence.

The gateway stays pure (it returns a sealed run; it does not persist). A caller records the
sealed run in the sidecar store: round-trips with integrity, is append-only/idempotent, rejects
a tampered record, stores ONLY hashes (no raw bodies), and its migration is idempotent and never
touches the shared pentest_repository_meta level.
"""
from __future__ import annotations

import sqlite3

import pytest

from pentest_subsystem import active_exploitation_execution as ae
from pentest_subsystem.fuzzing_payload_engine import build_campaign_plan
from pentest_subsystem.approval_broker import ApprovalBroker
from pentest_subsystem.cae_success_oracle import SuccessOracle
from pentest_subsystem.fuzz_campaign_repository import (
    FuzzCampaignRepository, FuzzCampaignConflict, FuzzCampaignIntegrityError,
)

_TARGET = {"target_type": "URL", "target_value": "http://127.0.0.1:3000"}
_POINT = {"route_template": "/rest/products/search", "param": "q"}
_FAMILY = "reflected-injection"


class _Reflector:
    def __init__(self):
        self.calls = 0
    def transport(self, d):
        self.calls += 1
        return {"status_code": 200, "body": d["url"]}


def _roe():
    return {
        "active_exploitation_allowed": True,
        "allowed_action_classes": [ae.ACTION_CLASS_FUZZING],
        "allowed_http_methods": ["GET"],
        "payload_catalog_allowlist": [_FAMILY],
        "human_approval_required_for": [ae.ACTION_CLASS_FUZZING],
        "target_allowlist": ["127.0.0.1:3000"],
        "environment": "LAB",
        "blast_radius": {"max_mutations": 5, "max_requests": 50, "max_duration_s": 900, "max_payloads": 3},
    }


def _run_campaign():
    tr = _Reflector()
    broker = ApprovalBroker()
    card = broker.request_approval(action_class=ae.ACTION_CLASS_FUZZING,
                                   primitive_id=ae.FUZZ_CAMPAIGN_PRIMITIVE_ID, target=_TARGET,
                                   http_method="GET", orchestration_id="orch-1")
    token = broker.approve(card["approval_id"], approver="sec")
    gw = ae.ActiveExploitationGateway(_roe(), transport=tr.transport, oracle_fetcher=lambda: {"data": []},
                                      approval_broker=broker, success_oracle=SuccessOracle())
    plan = build_campaign_plan(_POINT, _FAMILY, {"max_payloads": 3, "max_requests": 50})
    return gw.run_fuzzing_campaign("orch-1", _TARGET, plan, approval_token=token)


def _repo(tmp_path):
    return FuzzCampaignRepository(sqlite_path=tmp_path / "fuzz.db")


def test_STAGE_F2_ACCEPTANCE_persist_and_round_trip(tmp_path):
    run = _run_campaign()
    repo = _repo(tmp_path)
    res = repo.record_campaign(run)
    assert res["created"] is True
    loaded = repo.get_campaign(run["run_id"])
    assert loaded == run and ae.verify_ae_fuzz_run(loaded)
    rows = repo.list_campaigns(orchestration_id="orch-1")
    assert len(rows) == 1 and rows[0]["fuzz_run_id"] == run["run_id"]
    payloads = repo.list_payloads(run["run_id"])
    assert len(payloads) == run["payloads_sent"]


def test_STAGE_F2_ACCEPTANCE_append_only_idempotent_and_conflict(tmp_path):
    run = _run_campaign()
    repo = _repo(tmp_path)
    repo.record_campaign(run)
    assert repo.record_campaign(run)["created"] is False  # idempotent re-record
    tampered = {**run, "outcome": "TAMPERED"}  # same id, different content (and broken seal)
    with pytest.raises((FuzzCampaignConflict, FuzzCampaignIntegrityError)):
        repo.record_campaign(tampered)


def test_STAGE_F2_ACCEPTANCE_rejects_unsealed_record(tmp_path):
    run = _run_campaign()
    repo = _repo(tmp_path)
    broken = {**run}
    broken["integrity"] = {**run["integrity"], "canonical_sha256": "0" * 64}
    with pytest.raises(FuzzCampaignIntegrityError):
        repo.record_campaign(broken)


def test_STAGE_F2_ACCEPTANCE_storage_is_hash_only(tmp_path):
    run = _run_campaign()
    repo = _repo(tmp_path)
    repo.record_campaign(run)
    # The payload table columns are hashes only — assert the schema exposes no body column.
    with sqlite3.connect(tmp_path / "fuzz.db") as conn:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(pentest_fuzz_payloads)").fetchall()}
    assert cols == {"fuzz_run_id", "payload_id", "request_sha256", "response_sha256",
                    "verdict", "injection_point_confirmed"}
    assert "request_body" not in cols and "response_body" not in cols


def test_STAGE_F2_ACCEPTANCE_migration_is_idempotent_and_meta_untouched(tmp_path):
    repo = _repo(tmp_path)
    repo.initialize()
    repo._initialized = False
    repo.initialize()  # second apply must not raise (CREATE IF NOT EXISTS)
    # The sidecar never creates/touches the shared pentest_repository_meta level row.
    with sqlite3.connect(tmp_path / "fuzz.db") as conn:
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert {"pentest_fuzz_campaigns", "pentest_fuzz_payloads"} <= names
    assert "pentest_repository_meta" not in names
