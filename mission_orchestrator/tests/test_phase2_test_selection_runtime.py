"""Fase 2 increment 2: advisory test-selection wired into the Phase-4 runtime.

LearningRuntime.test_selection prioritises which PENDING controlled validation to run
next, using a LOMO-promoted contextual policy when one is proven (cross-mission data)
and the Thompson/bandit baseline ordering otherwise. It stays read-only and advisory:
candidates come only from this orchestration's hypotheses, nothing executes, nothing
widens the RoE-allowed set, no authorization is minted.
"""
import itertools

import pytest

from pentest_subsystem.learning import arm_key
from pentest_subsystem import test_selection_policy as T
from pentest_subsystem.orchestration import runtime_learning as RL
from pentest_subsystem.runtime_autonomy_api import _route


# ---- lightweight fakes (no DB / full pipeline needed for the wiring) --------------------------

class _FakeRepo:
    def __init__(self, hypotheses):
        self._h = hypotheses

    def get_orchestration(self, oid):
        return {"orchestration_id": oid}

    def get_orchestration_vulnerability_hypothesis_run(self, oid):
        return {"output": {"vulnerability_hypotheses": self._h}}

    def get_orchestration_enumeration_run(self, oid):
        return {"output": {"enumerated_assets": []}}


class _FakeService:
    def __init__(self, repo):
        self.repository = repo


def _hyp(hid, source, technique="probe"):
    return {"hypothesis_id": hid, "mission_id": "m", "knowledge": {"source": {"source_id": source}},
            "correlation": {"matched_dimensions": ["cpe"]}, "required_validation": {"technique": technique}}


def _contextual_episodes():
    """knowledge_source carries the signal; techniques balanced (bandit can't separate)."""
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


def _runtime(monkeypatch, episodes):
    hyps = [_hyp("hgood", "good"), _hyp("hbad", "bad"), _hyp("hdone", "good")]
    lr = RL.LearningRuntime(_FakeService(_FakeRepo(hyps)))
    monkeypatch.setattr(RL, "ensure_learning_store", lambda repo: None)
    # Policy folded from the contextual episodes so "good"/"bad" sources have real stats.
    policy = T._policy_from_episodes(_contextual_episodes())
    monkeypatch.setattr(lr, "current_policy", lambda: policy)
    monkeypatch.setattr(lr, "_all_selection_episodes", lambda: episodes)
    # "hdone" is already validated -> dropped from the pending candidate set.
    done_run = {"execution_run_id": "x1", "path_results": [
        {"outcome": "CONFIRMED", "technique": "probe", "finding": {"hypothesis_ids": ["hdone"]}}]}
    monkeypatch.setattr(lr, "_verified_execution_runs", lambda oid: [done_run])
    return lr


# ---- wiring behaviour -------------------------------------------------------------------------

def test_promoted_policy_prioritises_pending_validations_by_context(monkeypatch):
    lr = _runtime(monkeypatch, _contextual_episodes())
    out = lr.test_selection("oid-1")
    assert out["model_promoted"] is True
    assert out["ordering"] == "LEARNED_LINEAR_CONTEXTUAL_TEST_SELECTION_POLICY_V1"
    assert out["promotion_decision"]["promotable"] is True
    # Pending only (validated "hdone" excluded) and never invents a candidate.
    ids = [r["hypothesis_id"] for r in out["advisory_prioritization"]]
    assert ids == ["hgood", "hbad"]  # good-source hypothesis prioritised over bad-source
    assert out["next_validation"] == "hgood"
    assert out["pending_count"] == 2
    assert all(r["pending"] for r in out["advisory_prioritization"])


def test_advisory_is_read_only_and_never_executes_or_widens(monkeypatch):
    out = _runtime(monkeypatch, _contextual_episodes()).test_selection("oid-1")
    assert out["advisory_only"] and out["read_only"]
    assert out["executes"] is False and out["widens_allowlist"] is False
    assert out["runtime_sampling"] is False and out["authorization_minted"] is False


def test_is_deterministic(monkeypatch):
    a = _runtime(monkeypatch, _contextual_episodes()).test_selection("oid-1")
    b = _runtime(monkeypatch, _contextual_episodes()).test_selection("oid-1")
    assert a == b


def test_falls_back_to_bandit_baseline_without_promotable_data(monkeypatch):
    lr = _runtime(monkeypatch, [])  # no episodes -> no model
    out = lr.test_selection("oid-1")
    assert out["model_promoted"] is False
    assert out["ordering"] == "BANDIT_VALIDATION_TECHNIQUE_POSTERIOR_MEAN_GREEDY"
    assert out["promotion_decision"] is None
    assert {r["hypothesis_id"] for r in out["advisory_prioritization"]} == {"hgood", "hbad"}


def test_single_mission_data_is_not_promotable_and_uses_baseline(monkeypatch):
    # All episodes in one mission -> LOMO cannot run -> honest fallback to baseline.
    one_mission = [e for e in _contextual_episodes() if e["mission_id"] == "m1"]
    out = _runtime(monkeypatch, one_mission).test_selection("oid-1")
    assert out["model_promoted"] is False
    assert out["ordering"] == "BANDIT_VALIDATION_TECHNIQUE_POSTERIOR_MEAN_GREEDY"
    assert any(r.startswith("insufficient_missions") for r in out["promotion_decision"]["not_promotable_reasons"])


# ---- route wiring -----------------------------------------------------------------------------

def test_route_parses_test_selection_endpoint():
    path = "/api/pentest/agentic-orchestrations/orch-9/autonomy/learning/test-selection"
    assert _route(path) == ("orch-9", "learning/test-selection")
    # The shorter learning route must not swallow it.
    assert _route("/api/pentest/agentic-orchestrations/orch-9/autonomy/learning") == ("orch-9", "learning")
