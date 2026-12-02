"""Stage E2 acceptance -- frozen masked-PPO v2 proposal ORDERING (proposal-only) + comparison harness.

Covers design section 8 E2 / E2.4 / E2.5:
  * fail-closed checkpoint load (absent / corrupt / wrong-schema -> deterministic order);
  * `policy_priority` is pure, deterministic, uses the v2 weights by feature name;
  * `_ordered_candidate_paths` falls back byte-identically without weights and reorders
    deterministically (reproducible across runs) with weights;
  * the proposal gains a NON-authoritative `ordering_provenance` only under a policy, and
    `authorization_minted` stays False either way;
  * the LOMO comparison harness computes precision@k / NDCG@k / validated-hit-rate@k and
    only reports `ppo_superior` when the v2 ranker STRICTLY beats BOTH baselines.
"""
from __future__ import annotations

import json

import pytest

from pentest_subsystem import exploitation as xpl
from pentest_subsystem import exploitation_ordering_eval as ev
from pentest_subsystem.masked_ppo import MaskedPPO


# ---- fixtures ----------------------------------------------------------------------------------

def _path(ap_id, *, score, confidence, impact_factor, level, refs=1):
    techniques = [{"mapping_level": level}] if level else []
    return {
        "attack_path_id": ap_id,
        "planning_score": {"score": score, "hypothesis_confidence": confidence, "impact_factor": impact_factor},
        "provenance": {
            "supporting_evidence_refs": [f"ev-{i}" for i in range(refs)],
            "knowledge": {"attack_chain": {
                "attack_techniques": techniques,
                "completeness": {"reached_attack": bool(techniques), "tail_truncated": False},
            }},
        },
    }


def _v2_checkpoint(weights):
    policy = MaskedPPO(list(weights), feature_schema="v2")
    policy.episodes = 11
    return policy.export()


def _attack_path_run(paths):
    # ranked_paths order = descending planning_score (the deterministic Stage 5.5 head).
    ranked = sorted(paths, key=lambda p: (-p["planning_score"]["score"], p["attack_path_id"]))
    return {"output": {
        "candidate_paths": paths,
        "candidate_path_ranking": {"ranked_paths": [{"attack_path_id": p["attack_path_id"]} for p in ranked]},
    }}


# ---- metrics -----------------------------------------------------------------------------------

def test_STAGE_E2_ACCEPTANCE_metrics_are_correct():
    assert ev.precision_at_k([1, 0, 1, 0], 2) == 0.5
    assert ev.validated_hit_rate_at_k([1, 0, 1, 0], 2) == 0.5   # 1 of 2 validated captured
    assert ev.validated_hit_rate_at_k([0, 0, 0], 2) == 0.0      # no validated -> 0
    assert ev.ndcg_at_k([1, 0, 0], 3) == 1.0                    # best item first -> ideal
    assert ev.ndcg_at_k([0, 0, 1], 3) < 1.0


# ---- fail-closed checkpoint load ---------------------------------------------------------------

def test_STAGE_E2_ACCEPTANCE_checkpoint_load_is_fail_closed(tmp_path, monkeypatch):
    monkeypatch.delenv(xpl.EXPLOITATION_PPO_CHECKPOINT_ENV, raising=False)
    assert xpl._load_exploitation_policy() == (None, None)

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{ not json", encoding="utf-8")
    monkeypatch.setenv(xpl.EXPLOITATION_PPO_CHECKPOINT_ENV, str(corrupt))
    assert xpl._load_exploitation_policy() == (None, None)

    # A v1 (attack-path) checkpoint is NOT a valid exploitation ranker -> refused.
    v1 = tmp_path / "v1.json"
    p1 = MaskedPPO([0.1] * 6, feature_schema="v1"); p1.episodes = 3
    v1.write_text(json.dumps(p1.export()), encoding="utf-8")
    monkeypatch.setenv(xpl.EXPLOITATION_PPO_CHECKPOINT_ENV, str(v1))
    assert xpl._load_exploitation_policy() == (None, None)

    # A valid v2 checkpoint loads its weights + sha.
    v2 = tmp_path / "v2.json"
    record = _v2_checkpoint([0.2] * 10)
    v2.write_text(json.dumps(record), encoding="utf-8")
    monkeypatch.setenv(xpl.EXPLOITATION_PPO_CHECKPOINT_ENV, str(v2))
    weights, sha = xpl._load_exploitation_policy()
    assert weights == [0.2] * 10
    assert sha == record["integrity"]["canonical_sha256"]


# ---- policy_priority purity / determinism ------------------------------------------------------

def test_STAGE_E2_ACCEPTANCE_policy_priority_is_pure_and_uses_v2_weights():
    path = _path("ap1", score=0.5, confidence=0.8, impact_factor=0.4, level="authoritative")
    # Only slot1 (confidence) and slot6 (chain) weighted here.
    weights = [0.0, 2.0, 0.0, 0.0, 0.0, 0.0, 3.0, 0.0, 0.0, 0.0]
    first = xpl.policy_priority(path, weights)
    assert xpl.policy_priority(path, weights) == first                 # deterministic
    assert path == _path("ap1", score=0.5, confidence=0.8, impact_factor=0.4, level="authoritative")  # pure
    # bias(0)*? + 2*0.8 + 3*chain(authoritative,reached,untruncated=1.0) = 1.6 + 3.0
    assert first == pytest.approx(1.6 + 3.0)


# ---- ordering fallback + deterministic reorder -------------------------------------------------

def test_STAGE_E2_ACCEPTANCE_ordering_fallback_is_byte_identical_without_weights():
    paths = [_path("apC", score=0.9, confidence=0.1, impact_factor=0.1, level=None),
             _path("apA", score=0.5, confidence=0.9, impact_factor=0.9, level="authoritative"),
             _path("apB", score=0.7, confidence=0.5, impact_factor=0.5, level="related")]
    run = _attack_path_run(paths)
    fallback = xpl._ordered_candidate_paths(run, 3, weights=None)
    # Exactly the deterministic ranked_paths head (descending planning_score).
    assert [p["attack_path_id"] for p in fallback] == ["apC", "apB", "apA"]


def test_STAGE_E2_ACCEPTANCE_ordering_with_weights_is_deterministic_and_reorders():
    paths = [_path("apC", score=0.9, confidence=0.1, impact_factor=0.1, level=None),
             _path("apA", score=0.5, confidence=0.9, impact_factor=0.9, level="authoritative"),
             _path("apB", score=0.7, confidence=0.5, impact_factor=0.5, level="related")]
    run = _attack_path_run(paths)
    weights = [0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0]  # confidence + chain
    order1 = [p["attack_path_id"] for p in xpl._ordered_candidate_paths(run, 3, weights=weights)]
    order2 = [p["attack_path_id"] for p in xpl._ordered_candidate_paths(run, 3, weights=weights)]
    assert order1 == order2                       # reproducible across runs
    assert order1[0] == "apA"                     # highest confidence+chain, not highest planning_score
    assert order1 != ["apC", "apB", "apA"]        # genuinely reordered vs the deterministic head


# ---- proposal audit field (non-authoritative) --------------------------------------------------

def test_STAGE_E2_ACCEPTANCE_ordering_provenance_param_defaults_to_none():
    # The deterministic fallback MUST omit the ordering audit field entirely (byte-identical
    # proposal). The optional parameter defaulting to None is that contract's regression guard;
    # the full sealed-proposal end-to-end behaviour is covered by the Stage 5.6 agent suite.
    import inspect
    from pentest_subsystem.exploitation import build_exploit_action_proposal
    sig = inspect.signature(build_exploit_action_proposal)
    assert sig.parameters["ordering_provenance"].default is None


# ---- comparison harness (LOMO) -----------------------------------------------------------------

def _dataset():
    # Two missions; in each, the validated candidate has HIGH confidence+chain but LOW
    # planning_score, so the deterministic ranked order buries it while a confidence/chain
    # weighted policy surfaces it.
    def group(mid, prefix):
        return {"mission_id": mid, "candidates": [
            {"arm": "idor-read", "validated": True,
             "path": _path(prefix + "-hit", score=0.2, confidence=0.95, impact_factor=0.9, level="authoritative")},
            {"arm": "forced-browse", "validated": False,
             "path": _path(prefix + "-miss1", score=0.9, confidence=0.1, impact_factor=0.1, level=None)},
            {"arm": "param-tamper", "validated": False,
             "path": _path(prefix + "-miss2", score=0.8, confidence=0.2, impact_factor=0.2, level=None)},
        ]}
    return {"k": 1, "family": "validation_technique",
            "groups": [group("mission-A", "a"), group("mission-B", "b")]}


def test_STAGE_E2_ACCEPTANCE_harness_runs_lomo_and_gates_superiority():
    dataset = _dataset()
    weights = [0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0]  # confidence + chain
    record = ev.evaluate_ordering(dataset, weights, k=1)
    assert ev.verify_evaluation(record)
    assert record["evaluation_method"] == "LEAVE_ONE_MISSION_OUT"
    assert record["semantics"]["authorization_minted"] is False

    ppo = record["orderers"][ev.ORDERER_PPO]
    ranked = record["orderers"][ev.ORDERER_RANKED]
    thompson = record["orderers"][ev.ORDERER_THOMPSON]
    # Gate is faithful: ppo_superior iff strictly better than BOTH on BOTH metrics.
    expected = (ppo["ndcg_at_k"] > ranked["ndcg_at_k"] and ppo["ndcg_at_k"] > thompson["ndcg_at_k"]
                and ppo["validated_hit_rate_at_k"] > ranked["validated_hit_rate_at_k"]
                and ppo["validated_hit_rate_at_k"] > thompson["validated_hit_rate_at_k"])
    assert record["superiority"]["ppo_superior"] is expected
    # On this constructed data the confidence/chain policy surfaces the buried validated hit,
    # while the deterministic ranked order buries it (precision@1 == 0 for ranked).
    assert ppo["precision_at_k"] == 1.0 and ranked["precision_at_k"] == 0.0


def test_STAGE_E2_ACCEPTANCE_harness_reports_absent_checkpoint_without_claiming():
    record = ev.evaluate_ordering(_dataset(), None, k=1)
    assert record["orderers"][ev.ORDERER_PPO] is None
    assert record["superiority"]["ppo_superior"] is False
    assert "ppo_checkpoint_absent" in record["superiority"]["not_superior_reasons"]
