"""Stage E3 acceptance -- PPO reward grounded in real Stage-6-AE CAE labels (proposal-only).

Covers design section 8 E3 / E3.1-E3.4:
  * `train(reward_fn=None)` is byte-identical to the synthetic reward (regression);
  * a custom `reward_fn` is used every step and training is deterministic (same seed -> same weights/export);
  * `observations_from_run` labels EXPLOITED->CONFIRMED, FAILED/ACTUATED->REFUTED, and drops
    governance/precondition outcomes (never a label);
  * the empirical reward map is a pure fold of the Beta posteriors (neutral 0 for unknown/absent arm);
  * the cae-labels trainer mode refuses below the label floor (INSUFFICIENT_CAE_LABELS) unless --allow-sparse;
  * the v2 checkpoint carries sealed reward provenance; restore succeeds and behaviour is weight-only;
  * HER (E3.2) is deterministic and additive; warm-start (E3.3) maps to documented v2 slots;
  * the E3.4 reward-source gate only claims CAE superiority on a strict win.
"""
from __future__ import annotations

import json

import pytest

from pentest_subsystem.masked_ppo import MaskedPPO
from pentest_subsystem import cae_learning
from pentest_subsystem import train_attack_policy as tap
from pentest_subsystem import exploitation_reward_eval as rev
from pentest_subsystem.exploitation_ordering_eval import (
    ORDERER_RANKED, ORDERER_THOMPSON,
)


# ---- fixtures ----------------------------------------------------------------------------------

def _solvable_problem():
    return {"initial_facts": ["observed:a"], "goal_predicates": ["validated:h1"],
            "actions": [{"action_id": "validate:h1", "confidence": 0.7, "cost": 1.0, "impact": 2,
                         "preconditions": ["observed:a"], "effects": ["validated:h1"],
                         "belief": "UNKNOWN", "primitive_id": "prim-a"}]}


def _failing_problem():
    # Two selectable actions, but the goal set includes an unproduced fact -> every rollout fails
    # -> HER relabels toward the achieved goal subset. Two actions give a non-zero policy gradient.
    return {"initial_facts": ["observed:a"], "goal_predicates": ["unreachable:x", "validated:h1"],
            "actions": [{"action_id": "validate:h1", "confidence": 0.7, "cost": 1.0, "impact": 2,
                         "preconditions": ["observed:a"], "effects": ["validated:h1"],
                         "belief": "UNKNOWN", "primitive_id": "prim-a"},
                        {"action_id": "validate:h2", "confidence": 0.4, "cost": 1.0, "impact": 1,
                         "preconditions": ["observed:a"], "effects": ["validated:h2"],
                         "belief": "UNKNOWN", "primitive_id": "prim-b"}]}


def _cae_run(run_id, confirmed, refuted):
    steps = []
    for n in range(confirmed):
        steps.append({"primitive_id": "prim-a", "outcome": "EXPLOITED", "challenge_key": f"c{n}"})
    for n in range(refuted):
        steps.append({"primitive_id": "prim-b", "outcome": "FAILED", "challenge_key": f"f{n}"})
    return {"run_id": run_id, "integrity": {"canonical_sha256": "0" * 64}, "steps": steps}


# ---- E3.1.1 reward_fn routing / determinism ----------------------------------------------------

def test_STAGE_E3_ACCEPTANCE_reward_fn_none_equals_synthetic():
    prob = _solvable_problem()
    a = MaskedPPO(feature_schema="v2"); a.train([prob], episodes=40, seed=5)
    b = MaskedPPO(feature_schema="v2"); b.train([prob], episodes=40, seed=5,
                                                reward_fn=MaskedPPO._synthetic_reward)
    assert a.weights == b.weights  # reward_fn=None is exactly the synthetic reward


def test_STAGE_E3_ACCEPTANCE_custom_reward_fn_is_used_and_deterministic():
    prob = _solvable_problem()
    calls = {"n": 0}

    def reward_fn(action, reached_goal):
        calls["n"] += 1
        return 0.9 if reached_goal else -0.1

    p1 = MaskedPPO(feature_schema="v2"); p1.train([prob], episodes=25, seed=3, reward_fn=reward_fn)
    assert calls["n"] > 0
    p2 = MaskedPPO(feature_schema="v2"); p2.train([prob], episodes=25, seed=3, reward_fn=reward_fn)
    assert p1.weights == p2.weights
    assert p1.export() == p2.export()


# ---- E3 invariant: labels only from oracle outcomes --------------------------------------------

def test_STAGE_E3_ACCEPTANCE_observations_label_only_real_outcomes():
    run = {"run_id": "r1", "steps": [
        {"primitive_id": "prim-a", "outcome": "EXPLOITED"},
        {"primitive_id": "prim-b", "outcome": "FAILED"},
        {"primitive_id": "prim-c", "outcome": "ACTUATED"},
        {"primitive_id": "prim-d", "outcome": "BLOCKED"},
        {"primitive_id": "prim-e", "outcome": "DEFERRED"},
        {"primitive_id": "prim-f", "outcome": "SESSION_ESTABLISHED"},
    ]}
    obs = cae_learning.observations_from_run(run)
    labels = {o["arm"]: o["label"] for o in obs}
    assert labels == {"prim-a": "CONFIRMED", "prim-b": "REFUTED", "prim-c": "REFUTED"}
    # Governance/precondition/enabler outcomes produced no observations.
    assert len(obs) == 3


# ---- E3.1.2 empirical reward map (pure, neutral on unknown) ------------------------------------

def test_STAGE_E3_ACCEPTANCE_empirical_reward_is_pure_and_neutral_on_unknown():
    store = cae_learning.CaeLearningStore()
    store.ingest(cae_learning.observations_from_run(_cae_run("r", confirmed=6, refuted=0)))  # prim-a all good
    store.ingest(cae_learning.observations_from_run(_cae_run("r2", confirmed=0, refuted=6)))  # prim-b all bad
    reward_fn = tap.build_cae_reward_fn(store, scale=1.0, goal_weight=1.0)
    hi = reward_fn({"primitive_id": "prim-a", "cost": 1.0, "impact": 2}, False)
    lo = reward_fn({"primitive_id": "prim-b", "cost": 1.0, "impact": 2}, False)
    neutral = reward_fn({"primitive_id": "prim-unknown", "cost": 1.0, "impact": 2}, False)
    absent = reward_fn({"cost": 1.0, "impact": 2}, False)  # no primitive linkage
    penalty = (1.0 + 2 * 0.25) * 0.1
    assert hi > lo
    assert neutral == pytest.approx(0.0 - penalty)   # unknown arm -> prior mean 0.5 -> r_emp 0
    assert absent == pytest.approx(0.0 - penalty)


# ---- E3.1.4 sparsity guard + E3.1.3 provenance (via the trainer CLI) ----------------------------

def _write(tmp_path, name, obj):
    p = tmp_path / name
    p.write_text(json.dumps(obj), encoding="utf-8")
    return p


def test_STAGE_E3_ACCEPTANCE_cae_labels_refuses_sparse_then_allows(tmp_path):
    problems = _write(tmp_path, "plans.json", [{"plan": {"problem": _solvable_problem()}}])
    sparse = _write(tmp_path, "cae_sparse.json", [_cae_run("r", confirmed=1, refuted=1)])
    out = tmp_path / "ppo.json"
    base = ["--input", str(problems), "--output", str(out), "--episodes", "10",
            "--feature-schema", "v2", "--reward-source", "cae-labels", "--cae-runs", str(sparse)]
    with pytest.raises(SystemExit) as ei:
        tap.main(base)
    assert "INSUFFICIENT_CAE_LABELS" in str(ei.value)
    # --allow-sparse lets the experiment proceed and seals reward provenance.
    assert tap.main(base + ["--allow-sparse"]) == 0
    record = json.loads(out.read_text(encoding="utf-8"))
    prov = record["reward_provenance"]
    assert prov["reward_source"] == "cae-labels"
    assert prov["cae_snapshot_sha256"] and len(prov["cae_snapshot_sha256"]) == 64


def test_STAGE_E3_ACCEPTANCE_sufficient_labels_train_and_provenance_restores(tmp_path):
    problems = _write(tmp_path, "plans.json", [{"plan": {"problem": _solvable_problem()}}])
    runs = _write(tmp_path, "cae.json", [_cae_run("r", confirmed=5, refuted=5)])
    out = tmp_path / "ppo.json"
    assert tap.main(["--input", str(problems), "--output", str(out), "--episodes", "10",
                     "--feature-schema", "v2", "--reward-source", "cae-labels",
                     "--cae-runs", str(runs)]) == 0
    record = json.loads(out.read_text(encoding="utf-8"))
    restored = MaskedPPO.restore(record)
    assert restored.feature_schema == "v2"
    assert restored.reward_provenance["reward_source"] == "cae-labels"
    # Behaviour is weight-only: a restore equals a fresh policy on the same weights.
    twin = MaskedPPO(restored.weights, feature_schema="v2")
    prob = _solvable_problem()
    from pentest_subsystem.symbolic_planner import action_mask
    mask = action_mask(prob["actions"], prob["initial_facts"])
    assert restored.probabilities(prob["actions"], prob["initial_facts"], prob["goal_predicates"], mask) == \
        twin.probabilities(prob["actions"], prob["initial_facts"], prob["goal_predicates"], mask)


# ---- E3.2 HER (deterministic, additive) --------------------------------------------------------

def test_STAGE_E3_ACCEPTANCE_her_is_deterministic_and_changes_weights():
    prob = _failing_problem()
    h1 = MaskedPPO(feature_schema="v2"); s1 = h1.train([prob], episodes=20, seed=4, her=True)
    h2 = MaskedPPO(feature_schema="v2"); h2.train([prob], episodes=20, seed=4, her=True)
    assert h1.weights == h2.weights          # deterministic relabel
    assert s1["successes"] == 0              # the problem is genuinely unsolved
    no_her = MaskedPPO(feature_schema="v2"); no_her.train([prob], episodes=20, seed=4, her=False)
    assert h1.weights != no_her.weights      # HER added a learning signal


# ---- E3.3 warm-start (documented v2 slot mapping) ----------------------------------------------

def test_STAGE_E3_ACCEPTANCE_warm_start_maps_documented_slots():
    store = cae_learning.CaeLearningStore()
    store.ingest(cae_learning.observations_from_run(_cae_run("r", confirmed=5, refuted=5)))
    w = tap.warm_start_weights("cae-logreg", store, "v2")
    assert len(w) == 10
    # Only bias/neg_impact/needs_session/method_rank slots are populated by CAE logreg.
    assert w[1] == 0.0 and w[2] == 0.0 and w[4] == 0.0 and w[5] == 0.0 and w[6] == 0.0 and w[7] == 0.0

    r = tap.warm_start_weights("ranker", None, "v2")
    assert r[1] == 0.8 and r[6] == 0.0          # confidence + chain columns from the prior ranker
    assert all(r[j] == 0.0 for j in (0, 2, 3, 4, 5, 7, 8, 9))

    with pytest.raises(SystemExit):
        tap.warm_start_weights("ranker", None, "v1")   # warm-start requires v2


# ---- E3.4 reward-source gate (honest claim) ----------------------------------------------------

def _path(ap_id, *, score, confidence, level):
    techniques = [{"mapping_level": level}] if level else []
    return {"attack_path_id": ap_id,
            "planning_score": {"score": score, "hypothesis_confidence": confidence, "impact_factor": 0.5},
            "provenance": {"supporting_evidence_refs": ["e0"],
                           "knowledge": {"attack_chain": {"attack_techniques": techniques,
                                         "completeness": {"reached_attack": bool(techniques), "tail_truncated": False}}}}}


def _dataset():
    def group(mid, pfx):
        return {"mission_id": mid, "candidates": [
            {"arm": "idor-read", "validated": True, "path": _path(pfx + "-hit", score=0.2, confidence=0.95, level="authoritative")},
            {"arm": "forced-browse", "validated": False, "path": _path(pfx + "-m1", score=0.9, confidence=0.1, level=None)},
            {"arm": "param-tamper", "validated": False, "path": _path(pfx + "-m2", score=0.8, confidence=0.2, level=None)},
        ]}
    return {"k": 1, "family": "validation_technique", "groups": [group("mA", "a"), group("mB", "b")]}


def test_STAGE_E3_ACCEPTANCE_reward_source_gate_is_faithful():
    dataset = _dataset()
    w_cae = [0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0]   # confidence+chain surfaces the hit
    w_synth = [0.0] * 10                                          # neutral -> tie-break order only
    record = rev.evaluate_reward_sources(dataset, w_synth, w_cae, k=1)
    assert rev.verify_reward_evaluation(record)
    cae = record["orderers"][rev.ORDERER_PPO_CAE]
    synth = record["orderers"][rev.ORDERER_PPO_SYNTHETIC]
    ranked = record["orderers"][ORDERER_RANKED]
    thompson = record["orderers"][ORDERER_THOMPSON]
    expected = all(cae[m] > c[m] for m in ("ndcg_at_k", "validated_hit_rate_at_k")
                   for c in (synth, thompson, ranked))
    assert record["superiority"]["cae_superior"] is expected
    assert record["semantics"]["planning_score_used_as_reward"] is False


def test_STAGE_E3_ACCEPTANCE_reward_gate_absent_cae_policy_claims_nothing():
    record = rev.evaluate_reward_sources(_dataset(), [0.0] * 10, None, k=1)
    assert record["superiority"]["cae_superior"] is False
    assert "cae_policy_absent" in record["superiority"]["not_superior_reasons"]
