"""Stage 5.4 — sealed NO_APPLICABLE_KNOWLEDGE terminal record.

Acceptance gate: STAGE_5_4_KNOWLEDGE_ABSENCE_ACCEPTANCE
  * record is deterministic, sealed (boundary_contract), projection-only; any tamper
    -> verify False; empty query basis is refused (that is NO_OBSERVABLE_SURFACE);
  * sidecar is append-only, refuses unsealed records, drops tampered rows on read and
    binds to the exact orchestration + enumeration run;
  * autonomous correlation records it on ``no_knowledge`` (never in draft mode,
    idempotent on re-sweep, non-fatal on store failure);
  * workspace: hypothesis -> NO_APPLICABLE_KNOWLEDGE, plan + exploitation terminal
    (no planning, no execution); a hypothesis run always takes precedence.
"""
from __future__ import annotations

import copy
import json
import sqlite3

import pytest

from pentest_subsystem import knowledge_absence_contract as kc
from pentest_subsystem.knowledge_absence_repository import (KnowledgeAbsenceRepository,
                                                             knowledge_absence_sidecar_path_for)

STAGE_5_4_KNOWLEDGE_ABSENCE_ACCEPTANCE = "STAGE_5_4_KNOWLEDGE_ABSENCE_ACCEPTANCE"
OID, EID, MID = "paorch-abc", "enumrun-xyz", "mission-gmo-1"
SHA = "e" * 64
RUN = {"enumeration_run_id": EID, "output": {
    "integrity": {"canonical_sha256": SHA},
    "enumerated_assets": [{"technologies": [{"technology": "Angular"}, {"technology": "OWASP Juice Shop"}],
                           "versions": [{"product": "Angular", "version": "22.1.1"}],
                           "cpe_candidates": [{"cpe23_uri": "cpe:2.3:a:angular:angular:22.1.1:*:*:*:*:*:*:*"}]}]}}


def _rec():
    return kc.build_absence(orchestration_id=OID, mission_id=MID, enumeration_run_id=EID,
                            output_sha256=SHA, basis=kc.basis_from_run(RUN))


class TestContract:
    def test_deterministic_sealed_projection_only(self):
        a, b = _rec(), _rec()
        assert a == b and kc.verify_absence(a)
        assert a["status"] == "NO_APPLICABLE_KNOWLEDGE" and a["knowledge_item_count"] == 0
        assert a["integrity"]["hash_domain"] == kc.HASH_DOMAIN
        assert a["semantics"] == {"terminal": True, "target_io_performed": False, "authorization_minted": False,
                                  "exploited": False, "influences_authorization": False}
        assert a["query_basis"]["versions"] == [{"product": "Angular", "version": "22.1.1"}]

    def test_basis_change_changes_id(self):
        run = copy.deepcopy(RUN)
        run["output"]["enumerated_assets"][0]["versions"][0]["version"] = "22.1.2"
        other = kc.build_absence(orchestration_id=OID, mission_id=MID, enumeration_run_id=EID,
                                 output_sha256=SHA, basis=kc.basis_from_run(run))
        assert other["absence_id"] != _rec()["absence_id"]

    @pytest.mark.parametrize("mutate", [
        lambda r: r.update(status="COMPLETED"),
        lambda r: r["semantics"].update(exploited=True),
        lambda r: r["semantics"].update(authorization_minted=True),
        lambda r: r.update(knowledge_item_count=1),
        lambda r: r["query_basis"]["technologies"].append("React"),
        lambda r: r.update(absence_id="kabs-" + "0" * 40),
        lambda r: r["parent_reference"].update(enumeration_run_id="enumrun-other"),
        lambda r: r["integrity"].update(canonical_sha256="0" * 64),
        lambda r: r.update(extra=1),
    ])
    def test_tamper_rejected(self, mutate):
        bad = _rec()
        mutate(bad)
        assert kc.verify_absence(bad) is False

    def test_empty_basis_and_bad_ids_refused(self):
        with pytest.raises(ValueError):
            kc.build_absence(orchestration_id=OID, mission_id=MID, enumeration_run_id=EID,
                             output_sha256=SHA, basis={})
        with pytest.raises(ValueError):
            kc.build_absence(orchestration_id="bad id", mission_id=MID, enumeration_run_id=EID,
                             output_sha256=SHA, basis=kc.basis_from_run(RUN))
        assert kc.verify_absence(None) is False and kc.verify_absence({}) is False


class TestRepository:
    def test_append_only_bound_and_tamper_dropped(self, tmp_path):
        repo = KnowledgeAbsenceRepository(tmp_path / "x.db")
        assert repo.latest(OID, EID) is None                        # no file -> nothing
        rec = _rec()
        assert repo.save(rec) is True and repo.save(rec) is False   # idempotent
        assert repo.latest(OID, EID) == rec
        assert repo.latest(OID, "enumrun-other") is None and repo.latest("paorch-other", EID) is None
        bad = copy.deepcopy(rec); bad["status"] = "COMPLETED"
        with pytest.raises(ValueError):
            repo.save(bad)
        with sqlite3.connect(tmp_path / "x.db") as conn:            # on-disk tamper
            tampered = json.loads(conn.execute("SELECT record_json FROM knowledge_absences").fetchone()[0])
            tampered["semantics"]["exploited"] = True
            conn.execute("UPDATE knowledge_absences SET record_json=?", (json.dumps(tampered),))
        assert repo.latest(OID, EID) is None

    def test_sidecar_path(self, tmp_path):
        assert knowledge_absence_sidecar_path_for(tmp_path / "p.db").name == "p_knowledge_absence.db"


# --------------------------------------------------------------------------- correlation wiring
class _Repo:
    def __init__(self, path):
        self.sqlite_path = str(path)


class _Pentest:
    def __init__(self, path):
        self.repository = _Repo(path)
        self.ran = []

    def list_enumeration_runs(self, **kw):
        return [{"run_status": "COMPLETED", "enumeration_run_id": EID, "orchestration_id": OID}]

    def get_orchestration_vulnerability_hypothesis_run(self, oid):
        return None

    def get_enumeration_run(self, eid):
        return copy.deepcopy(RUN)

    def run_vulnerability_hypothesis(self, *a):
        self.ran.append(a)
        raise AssertionError("must not run a hypothesis without knowledge")


class _Mission:
    def get_mission_state(self, mid):
        return {"mission_state": {"state": "RUNNING"}}


@pytest.fixture
def correlation(monkeypatch):
    from mission_orchestrator import mission_cti_hypothesis_correlation as corr
    from pentest_subsystem import cti_hypothesis_adapter as cti
    monkeypatch.setattr(cti, "build_knowledge_items", lambda run: [])
    monkeypatch.delenv("APTS_CTI_HYPOTHESIS_CORRELATION_MODE", raising=False)
    return corr


def _deliver(corr, pentest):
    return corr.deliver(_Mission(), MID, pentest=pentest, discovery_readiness=lambda s, m: "READY",
                        enrich=lambda run: run)


def test_correlation_records_absence_idempotently(tmp_path, correlation):
    p = _Pentest(tmp_path / "pentest.db")
    out1, out2 = _deliver(correlation, p), _deliver(correlation, p)
    assert out1[0]["status"] == "no_knowledge" and out1[0]["absence_id"] == _rec()["absence_id"]
    assert out2 == out1 and p.ran == []
    repo = KnowledgeAbsenceRepository(knowledge_absence_sidecar_path_for(tmp_path / "pentest.db"))
    assert repo.latest(OID, EID) == _rec()


def test_draft_mode_records_nothing(tmp_path, correlation, monkeypatch):
    monkeypatch.setenv("APTS_CTI_HYPOTHESIS_CORRELATION_MODE", "draft")
    p = _Pentest(tmp_path / "pentest.db")
    assert "absence_id" not in _deliver(correlation, p)[0]
    assert not knowledge_absence_sidecar_path_for(tmp_path / "pentest.db").exists()


def test_store_failure_is_non_fatal(tmp_path, correlation, monkeypatch):
    p = _Pentest(tmp_path / "pentest.db")
    monkeypatch.setattr(KnowledgeAbsenceRepository, "save", lambda self, r: (_ for _ in ()).throw(OSError("disk")))
    out = _deliver(correlation, p)
    assert out[0]["status"] == "no_knowledge" and out[0]["absence_id"] is None


# --------------------------------------------------------------------------- workspace projection
def _current():
    return {"orchestration_id": OID, "enumeration_run_id": EID, "mission_id": MID, "task_id": "t",
            "in_scope": True, "target": {"target_type": "URL", "target_value": "http://127.0.0.1:3000"},
            "result": {"result": {"observation": {"observations": []}}}, "technologies": []}


def test_hypothesis_context_status():
    from pentest_subsystem import vulnerability_hypothesis_workspace as vhw
    ctx = vhw._context(_current(), None, _rec())
    assert ctx["correlation"]["status"] == "NO_APPLICABLE_KNOWLEDGE"
    assert ctx["knowledge_absence"]["absence_id"] == _rec()["absence_id"] and ctx["hypotheses"] == []
    assert vhw._context(_current(), None)["correlation"]["status"] == "AWAITING_CORRELATION"


def test_load_absence_binds_and_fails_closed(tmp_path):
    from pentest_subsystem import vulnerability_hypothesis_workspace as vhw

    class Svc:
        repository = _Repo(tmp_path / "pentest.db")
    KnowledgeAbsenceRepository(knowledge_absence_sidecar_path_for(tmp_path / "pentest.db")).save(_rec())
    assert vhw._load_absence(Svc(), OID, _current()) == _rec()
    assert vhw._load_absence(Svc(), OID, dict(_current(), enumeration_run_id="enumrun-z")) is None
    assert vhw._load_absence(object(), OID, _current()) is None


def test_plan_and_exploitation_are_terminal(monkeypatch):
    from pentest_subsystem import attack_path_workspace as apw
    from pentest_subsystem import exploitation_execution as ee
    from pentest_subsystem import vulnerability_hypothesis_workspace as vhw
    item = {"orchestration_id": OID, "context_id": EID, "hypothesis_run": None, "hypotheses": [],
            "correlation": {"status": "NO_APPLICABLE_KNOWLEDGE"},
            "knowledge_absence": {"absence_id": "kabs-1"}}
    monkeypatch.setattr(vhw, "workspace", lambda service, limit=100: {"contexts": [item]})
    monkeypatch.setattr(apw, "history", lambda repo, oid: [])
    monkeypatch.setattr(apw, "ensure_plan", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no plan")))

    class Svc:
        repository = None
    plan = apw.workspace(Svc())["contexts"][0]
    assert plan["plan_status"] == "NO_APPLICABLE_KNOWLEDGE" and plan["can_plan"] is False
    assert plan["knowledge_absence"] == {"absence_id": "kabs-1"}
    ex = ee.workspace(Svc())["contexts"][0]
    assert ex["execution_status"] == "NO_APPLICABLE_KNOWLEDGE" and ex["can_execute"] is False
    assert ex["execution_run"] is None and ex["tool_dispatch"] is None
