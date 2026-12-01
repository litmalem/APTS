"""Fase 2 acceptance: offline-trained, version-pinned, frozen RL for test-selection.

Gates the invariants from CLAUDE.md: the untrained prior reproduces the Thompson/bandit
baseline ordering byte-identically; a TRAINED policy is promoted ONLY after beating that
baseline on a leave-one-mission-out NDCG gate; inference is deterministic/sealed with no
runtime sampling; and the policy stays strictly advisory (never executes, never widens
the RoE-allowed candidate set).
"""
import itertools

import pytest

from pentest_subsystem.learning import arm_key
from pentest_subsystem import test_selection_policy as T


def _episode(mission, eid, src, tech, dims, outcome):
    return {"episode_id": f"tsel-{mission}-{eid}", "mission_id": mission,
            "arms": {"knowledge_source": arm_key("knowledge_source", src),
                     "match_dims": arm_key("match_dims", dims),
                     "validation_technique": arm_key("validation_technique", tech)},
            "outcome": outcome, "grade": T.OUTCOME_GRADE[outcome]}


def _contextual_episodes():
    """Outcome is driven by knowledge_source, not the technique. Techniques are balanced
    across both sources, so each technique's posterior mean is ~0.5 and the context-free
    bandit cannot separate them -- but the contextual policy reads knowledge_source and can."""
    episodes, counter = [], itertools.count()
    for mission in ("m1", "m2", "m3"):
        for _ in range(6):
            for tech in ("t1", "t2"):
                episodes.append(_episode(mission, next(counter), "good", tech, "cpe", "CONFIRMED"))
                episodes.append(_episode(mission, next(counter), "bad", tech, "cpe", "REFUTED"))
    return episodes


# ---- prior == bandit baseline -----------------------------------------------------------------

def test_prior_reproduces_the_bandit_baseline_ordering():
    episodes = _contextual_episodes()
    policy = T._policy_from_episodes(episodes)
    prior = T.prior_model()
    assert prior["status"] == "PRIOR_UNTRAINED"
    assert not T.model_is_usable(prior)  # an untrained prior is never a usable TRAINED policy
    for ep in episodes[:10]:
        features = T.selection_features(policy, ep["arms"])
        # The prior score is exactly the validation-technique posterior mean (the bandit's
        # greedy exploitation target) -- byte-identical, so an unproven policy changes nothing.
        assert T.score(prior, features) == features["rel_validation_technique"]


# ---- promotion gate: prove-before-claim -------------------------------------------------------

def test_contextual_policy_beats_bandit_and_is_promoted():
    result = T.evaluate_selection_policy(_contextual_episodes())
    ev = result["evaluation"]
    assert ev["promotable"] is True and ev["not_promotable_reasons"] == []
    assert ev["learned"]["ndcg_at_k"] > ev["bandit_baseline"]["ndcg_at_k"]
    assert ev["semantics"]["evaluation_method"] == "LEAVE_ONE_MISSION_OUT"
    assert T.verify_evaluation(ev)
    model = result["model"]
    assert T.model_is_usable(model)
    assert T.build_promoted_model(_contextual_episodes())["weights_sha256"] == model["weights_sha256"]


def test_single_grade_or_too_few_missions_is_not_promotable():
    one_grade = [_episode("m1", i, "good", "t1", "cpe", "CONFIRMED") for i in range(25)] + \
                [_episode("m2", i, "good", "t1", "cpe", "CONFIRMED") for i in range(25)]
    ev = T.evaluate_selection_policy(one_grade)["evaluation"]
    assert ev["promotable"] is False and "single_grade" in ev["not_promotable_reasons"]

    single_mission = [_episode("m1", i, "good" if i % 2 else "bad", "t1", "cpe",
                               "CONFIRMED" if i % 2 else "REFUTED") for i in range(30)]
    ev2 = T.evaluate_selection_policy(single_mission)["evaluation"]
    assert ev2["promotable"] is False
    assert any(r.startswith("insufficient_missions") for r in ev2["not_promotable_reasons"])
    assert T.build_promoted_model(single_mission) is None


def test_insufficient_episodes_is_not_promotable():
    tiny = [_episode("m1", 0, "good", "t1", "cpe", "CONFIRMED"),
            _episode("m2", 1, "bad", "t2", "cpe", "REFUTED")]
    ev = T.evaluate_selection_policy(tiny)["evaluation"]
    assert ev["promotable"] is False
    assert any(r.startswith("insufficient_episodes") for r in ev["not_promotable_reasons"])
    assert ev["model"] is None


# ---- determinism + integrity ------------------------------------------------------------------

def test_training_and_evaluation_are_deterministic_and_sealed():
    episodes = _contextual_episodes()
    a = T.evaluate_selection_policy(episodes)
    b = T.evaluate_selection_policy(episodes)
    assert a["evaluation"] == b["evaluation"]
    assert a["model"]["weights_sha256"] == b["model"]["weights_sha256"]
    assert T.verify_model(a["model"])


def test_tampered_model_fails_verification_and_scoring():
    model = T.build_promoted_model(_contextual_episodes())
    tampered = {**model, "weights": {**model["weights"], "rel_knowledge_source": 9.9}}
    assert not T.verify_model(tampered)
    with pytest.raises(T.TestSelectionPolicyError):
        T.score(tampered, {f: 0.5 for f in T.SELECTION_FEATURES})


# ---- advisory-only serve ----------------------------------------------------------------------

def _candidates():
    def cand(tech, src):
        return {"technique": tech, "arms": {
            "knowledge_source": arm_key("knowledge_source", src),
            "match_dims": arm_key("match_dims", "cpe"),
            "validation_technique": arm_key("validation_technique", tech)}}
    return [cand("t1", "good"), cand("t2", "bad")]


def test_serve_is_advisory_and_never_widens_or_executes():
    episodes = _contextual_episodes()
    policy = T._policy_from_episodes(episodes)
    model = T.build_promoted_model(episodes)
    ranked = T.rank_candidates(policy, model, _candidates())
    assert ranked["ordering"] == "LEARNED_LINEAR_CONTEXTUAL_TEST_SELECTION_POLICY_V1"
    assert ranked["chosen"] == "t1"  # the good-source candidate is prioritised
    assert {r["technique"] for r in ranked["ranked"]} == {"t1", "t2"}  # no invented candidate
    assert ranked["semantics"] == {"executes": False, "widens_allowlist": False,
                                    "runtime_sampling": False, "candidates_are_roe_allowed": True}
    # Deterministic.
    assert T.rank_candidates(policy, model, _candidates()) == ranked


def test_serve_falls_back_to_baseline_without_a_usable_model():
    episodes = _contextual_episodes()
    policy = T._policy_from_episodes(episodes)
    ranked = T.rank_candidates(policy, None, _candidates())
    assert ranked["ordering"] == "BANDIT_VALIDATION_TECHNIQUE_POSTERIOR_MEAN_GREEDY"
    assert ranked["model_version"] == T.prior_model()["model_version"]


# ---- episode extraction -----------------------------------------------------------------------

def test_selection_episodes_keep_only_informative_outcomes():
    hypotheses = [{"hypothesis_id": "h1", "mission_id": "m9",
                   "knowledge": {"source": {"source_id": "nvd"}},
                   "correlation": {"matched_dimensions": ["cpe", "version"]}}]
    run = {"execution_run_id": "exec-1", "path_results": [
        {"technique": "probe-a", "outcome": "CONFIRMED", "finding": {"hypothesis_ids": ["h1"]}},
        {"technique": "probe-b", "outcome": "INCONCLUSIVE", "finding": {"hypothesis_ids": ["h1"]}},
        {"technique": "probe-c", "outcome": "BLOCKED", "finding": {"hypothesis_ids": ["h1"]}},
        {"technique": "probe-d", "outcome": "REFUTED", "finding": {"hypothesis_ids": ["h1"]}},
    ]}
    episodes = T.selection_episodes(run, hypotheses)
    assert sorted(e["outcome"] for e in episodes) == ["CONFIRMED", "REFUTED"]  # INCONCLUSIVE/BLOCKED dropped
    assert all(e["mission_id"] == "m9" for e in episodes)
    assert {e["grade"] for e in episodes} == {0, 2}
