"""CLI for the Stage E3.4 reward-source comparison gate.

Trains a synthetic-reward and a CAE-label-reward masked-PPO v2 policy offline (seeded) on the
same STRIPS problems, then compares their proposal ORDERING against the Thompson bandit and the
deterministic ranked_paths order on a labelled historical dataset (leave-one-mission-out).

Run from the mission_orchestrator/ directory::

    python -m run.eval_reward_source --dataset labelled.json --problems plans.json \
        --cae-runs cae_runs.json [--episodes 200] [--seed 7] [--k 3] [--allow-sparse] [--her]

A "reward-CAE > baselines" claim is valid only when `superiority.cae_superior` is True. With too
few labels the gate reports the numbers and claims nothing (evidence that Stage 7 must run first).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from pentest_subsystem import cae_learning
from pentest_subsystem.masked_ppo import MaskedPPO
from pentest_subsystem.train_attack_policy import build_cae_reward_fn
from pentest_subsystem.exploitation_reward_eval import evaluate_reward_sources


def _train_v2(problems, *, episodes, seed, reward_fn, her):
    policy = MaskedPPO(feature_schema="v2")
    policy.train(problems, episodes=episodes, seed=seed, reward_fn=reward_fn, her=her)
    return list(policy.weights)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dataset", type=Path, required=True, help="labelled ordering dataset (JSON)")
    parser.add_argument("--problems", type=Path, required=True, help="JSON plan revision(s) for training")
    parser.add_argument("--cae-runs", type=Path, required=True, help="JSON list of sealed CAE run records")
    parser.add_argument("--episodes", type=int, default=200)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--k", type=int, default=None)
    parser.add_argument("--reward-scale", type=float, default=1.0)
    parser.add_argument("--reward-goal-weight", type=float, default=1.0)
    parser.add_argument("--allow-sparse", action="store_true")
    parser.add_argument("--her", action="store_true")
    args = parser.parse_args(argv)

    dataset = json.loads(args.dataset.read_text(encoding="utf-8"))
    records = json.loads(args.problems.read_text(encoding="utf-8"))
    records = records if isinstance(records, list) else [records]
    problems = [r["plan"]["problem"] for r in records]

    runs = json.loads(args.cae_runs.read_text(encoding="utf-8"))
    runs = runs if isinstance(runs, list) else [runs]
    store = cae_learning.CaeLearningStore()
    for run in runs:
        store.ingest(cae_learning.observations_from_run(run))
    counts = store.label_counts()
    if not store.can_train() and not args.allow_sparse:
        raise SystemExit(
            f"INSUFFICIENT_CAE_LABELS: confirmed={counts[cae_learning.LABEL_CONFIRMED]} "
            f"refuted={counts[cae_learning.LABEL_REFUTED]} (need >= {cae_learning.MIN_TRAIN_SAMPLES} "
            "and both classes). Run Stage 7.4-7.7 first, or pass --allow-sparse."
        )

    cae_reward = build_cae_reward_fn(store, scale=args.reward_scale, goal_weight=args.reward_goal_weight)
    weights_synth = _train_v2(problems, episodes=args.episodes, seed=args.seed, reward_fn=None, her=args.her)
    weights_cae = _train_v2(problems, episodes=args.episodes, seed=args.seed, reward_fn=cae_reward, her=args.her)
    record = evaluate_reward_sources(dataset, weights_synth, weights_cae, k=args.k)
    print(json.dumps(record, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
