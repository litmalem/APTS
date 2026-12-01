"""Fase 2 increment 2b: the test-selection policy is TRAINED and PERSISTED at the
learning/train step, so inference loads a frozen, version-pinned, proven model.

Only a LOMO-promoted model is stored (append-only); non-promotable or empty data store
nothing and inference stays on the honest bandit baseline (the prior).
"""
import itertools
import sqlite3

import pytest

from pentest_subsystem.cross_agent_feedback import CrossAgentFeedbackService
from pentest_subsystem.learning import arm_key
from pentest_subsystem.orchestration.runtime_learning import LearningRuntime
from pentest_subsystem import test_selection_policy as T
from tests.test_stage5_8_cross_agent_feedback_shared_state_replanning import _pipeline


def _contextual_episodes():
    episodes, counter = [], itertools.count()

    def ep(mission, src, tech, outcome):
        return {"episode_id": f"tsel-{mission}-{next(counter)}", "mission_id": mission,
                "arms": {"knowledge_source": arm_key("knowledge_source", src),
                         "match_dims": arm_key("match_dims", "cpe"),
                         "validation_technique": arm_key("validation_technique", tech)},
                "outcome": outcome, "grade": T.OUTCOME_GRADE[outcome]}

    for mission in ("m1", "m2", "m3"):
        for _ in range(6):
            for tech in ("t1", "t2"):
                episodes.append(ep(mission, "good", tech, "CONFIRMED"))
                episodes.append(ep(mission, "bad", tech, "REFUTED"))
    return episodes


def _lr(tmp_path, suffix):
    repo, _, _, oid, _ = _pipeline(tmp_path, suffix)
    return LearningRuntime(CrossAgentFeedbackService(repo)), repo


def test_train_persists_promoted_model_and_is_idempotent(tmp_path, monkeypatch):
    lr, _repo = _lr(tmp_path, "p2tsA")
    monkeypatch.setattr(lr, "_all_selection_episodes", lambda: _contextual_episodes())
    out = lr.train_test_selection()
    assert out["status"] == "TRAINED" and out["created"] is True and out["promotable"] is True
    assert out["learned_ndcg"] > out["baseline_ndcg"]  # proven better than the bandit baseline
    # Inference loads the pinned, verified model (not a retrain).
    model = lr.latest_test_selection_model()
    assert T.model_is_usable(model) and model["weights_sha256"] == out["weights_sha256"]
    # Append-only + content-addressed: training the same data again stores nothing new.
    again = lr.train_test_selection()
    assert again["status"] == "TRAINED" and again["created"] is False
    assert again["weights_sha256"] == out["weights_sha256"]


def test_single_mission_is_not_promotable_and_persists_nothing(tmp_path, monkeypatch):
    lr, _repo = _lr(tmp_path, "p2tsB")
    one_mission = [e for e in _contextual_episodes() if e["mission_id"] == "m1"]
    monkeypatch.setattr(lr, "_all_selection_episodes", lambda: one_mission)
    out = lr.train_test_selection()
    assert out["status"] == "NOT_PROMOTABLE" and out["created"] is False
    assert any(r.startswith("insufficient_missions") for r in out["not_promotable_reasons"])
    # Nothing persisted -> inference stays on the honest prior (baseline ordering).
    assert lr.latest_test_selection_model()["status"] == "PRIOR_UNTRAINED"
    assert out["active_model"] == T.prior_model()["model_version"]


def test_no_episodes_is_insufficient_data(tmp_path, monkeypatch):
    lr, _repo = _lr(tmp_path, "p2tsC")
    monkeypatch.setattr(lr, "_all_selection_episodes", lambda: [])
    out = lr.train_test_selection()
    assert out["status"] == "INSUFFICIENT_DATA" and out["created"] is False
    assert lr.latest_test_selection_model()["status"] == "PRIOR_UNTRAINED"


def test_coverage_reports_readiness_and_active_model(tmp_path, monkeypatch):
    lr, _repo = _lr(tmp_path, "p2tsE")
    monkeypatch.setattr(lr, "_all_selection_episodes", lambda: _contextual_episodes())
    cov = lr.test_selection_coverage()
    assert cov["mission_count"] == 3 and cov["episode_count"] == 72
    assert cov["lomo_ready"] is True
    # Nothing trained yet -> the active model is the honest prior.
    assert cov["active_model"]["promoted"] is False and cov["active_model"]["status"] == "PRIOR_UNTRAINED"
    lr.train_test_selection()
    after = lr.test_selection_coverage()
    assert after["active_model"]["promoted"] is True and after["active_model"]["status"] == "TRAINED"


def test_coverage_not_ready_with_a_single_mission(tmp_path, monkeypatch):
    lr, _repo = _lr(tmp_path, "p2tsF")
    one_mission = [e for e in _contextual_episodes() if e["mission_id"] == "m1"]
    monkeypatch.setattr(lr, "_all_selection_episodes", lambda: one_mission)
    cov = lr.test_selection_coverage()
    assert cov["mission_count"] == 1 and cov["lomo_ready"] is False


def test_ingest_auto_trains_and_persists_when_data_is_ready(tmp_path, monkeypatch):
    repo, _, _, oid, _ = _pipeline(tmp_path, "p2tsG")
    lr = LearningRuntime(CrossAgentFeedbackService(repo))
    monkeypatch.setattr(lr, "_verified_execution_runs", lambda o: [])
    monkeypatch.setattr(lr, "_all_selection_episodes", lambda: _contextual_episodes())
    out = lr.ingest(oid)
    assert out["test_selection"]["status"] == "TRAINED" and out["test_selection"]["created"] is True
    # The promoted model is now the active, pinned policy at runtime.
    assert lr.latest_test_selection_model()["status"] == "TRAINED"


def test_ingest_auto_train_is_insufficient_data_without_episodes(tmp_path, monkeypatch):
    repo, _, _, oid, _ = _pipeline(tmp_path, "p2tsH")
    lr = LearningRuntime(CrossAgentFeedbackService(repo))
    monkeypatch.setattr(lr, "_verified_execution_runs", lambda o: [])
    monkeypatch.setattr(lr, "_all_selection_episodes", lambda: [])
    out = lr.ingest(oid)
    assert out["test_selection"]["status"] == "INSUFFICIENT_DATA"  # ingest still succeeds


def test_persisted_model_table_is_append_only(tmp_path, monkeypatch):
    lr, _repo = _lr(tmp_path, "p2tsD")
    monkeypatch.setattr(lr, "_all_selection_episodes", lambda: _contextual_episodes())
    lr.train_test_selection()
    with sqlite3.connect(tmp_path / "pentest.db") as conn:
        assert conn.execute("SELECT COUNT(*) FROM pentest_test_selection_models").fetchone()[0] == 1
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("UPDATE pentest_test_selection_models SET status='X'")
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("DELETE FROM pentest_test_selection_models")
