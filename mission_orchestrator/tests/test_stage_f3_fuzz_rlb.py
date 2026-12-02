"""Stage F3 acceptance — RL-B frozen payload-selection policy (proposal-only, oracle-reward).

Covers: untrained prior reproduces F1 static order (fail-closed); features are deterministic and
corpus-pinned; a model trained on CONFIRMED oracle labels re-ranks; the LOMO gate only promotes a
ranker that beats the static order; the planner orders by the frozen policy when a checkpoint is
present (deterministic, non-authoritative provenance) and is byte-identical without one; the
trainer writes a model only when promotable.
"""
from __future__ import annotations

import json

import pytest

from pentest_subsystem import fuzz_rl_policy as rlb
from pentest_subsystem import fuzz_corpus
from pentest_subsystem import train_fuzz_rlb_policy as trainer
from pentest_subsystem.fuzzing_payload_engine import (
    build_campaign_plan, verify_campaign_plan, FUZZING_RLB_CHECKPOINT_ENV,
)

_POINT = {"route_template": "/rest/products/search", "param": "q"}
_FAMILY = "reflected-injection"


def _candidate(si, rule):
    rank = {"identity": 0, "case_swap": 1, "url_encode": 2}[rule]
    return {"payload_id": f"fzp-{rule}-{si}", "mutations": [rule],
            "priority": round(1.0 - 0.1 * rank - 0.01 * si, 6),
            "rendered_payload": f"payload-{si}-{rule}-aptsfuzz-0000"}


def _dataset():
    # url_encode ALWAYS confirms, identity never — but static priority ranks identity first.
    recs = []
    for mission in ("mA", "mB"):
        for si in range(7):  # >= MIN_TRAIN_SAMPLES per mission so each LOMO fold actually fits
            recs.append({"mission_id": mission, "family": _FAMILY, "candidate": _candidate(si, "url_encode"), "label": 1})
            recs.append({"mission_id": mission, "family": _FAMILY, "candidate": _candidate(si, "identity"), "label": 0})
    return recs


# ---- prior / fail-closed -----------------------------------------------------------------------

def test_STAGE_F3_ACCEPTANCE_prior_is_static_and_unusable():
    prior = rlb.prior_model()
    assert prior["status"] == "PRIOR_UNTRAINED"
    assert rlb.model_is_usable(prior) is False
    cand = _candidate(0, "url_encode")
    # With no usable model, priority == the F1 static priority (byte-identical fallback).
    assert rlb.payload_priority(None, _FAMILY, cand) == cand["priority"]
    assert rlb.payload_priority(prior, _FAMILY, cand) == cand["priority"]


def test_STAGE_F3_ACCEPTANCE_features_are_deterministic_and_corpus_pinned():
    cand = _candidate(1, "url_encode")
    assert rlb.candidate_features(_FAMILY, cand) == rlb.candidate_features(_FAMILY, cand)
    assert len(rlb.RLB_FEATURES) == 1 + len(fuzz_corpus.families()) + len(fuzz_corpus.mutator_names()) + 1
    model = rlb.build_promoted_model(_dataset())
    assert model is not None and rlb.verify_model(model)
    tampered = {**model, "corpus_fingerprint": "deadbeef"}
    assert rlb.verify_model(tampered) is False       # corpus change invalidates the model
    assert rlb.model_is_usable(tampered) is False


# ---- LOMO promotion gate -----------------------------------------------------------------------

def test_STAGE_F3_ACCEPTANCE_lomo_gate_promotes_only_when_beating_static():
    result = rlb.evaluate_ranking(_dataset(), k=3)
    ev = result["evaluation"]
    assert rlb.verify_evaluation(ev)
    assert ev["semantics"]["reward_source"] == "STAGE6_AE_CAMPAIGN_ORACLE_CONFIRMED"
    # The learned ranker surfaces the confirmed (url_encode) payloads the static order buried.
    assert ev["promotable"] is True
    assert ev["lomo"]["hit_rate_at_k"] > ev["static_baseline"]["hit_rate_at_k"]

    # A single-class / too-sparse dataset is NOT promotable (fail-closed, honest).
    sparse = [{"mission_id": "mA", "family": _FAMILY, "candidate": _candidate(0, "identity"), "label": 0}]
    ev2 = rlb.evaluate_ranking(sparse, k=3)["evaluation"]
    assert ev2["promotable"] is False and ev2["model"] is None


# ---- planner wiring (fail-closed static; frozen policy reorders) -------------------------------

def test_STAGE_F3_ACCEPTANCE_planner_fallback_is_byte_identical(monkeypatch):
    monkeypatch.delenv(FUZZING_RLB_CHECKPOINT_ENV, raising=False)
    budget = {"max_payloads": 6, "max_requests": 10}
    p1 = build_campaign_plan(_POINT, _FAMILY, budget)
    p2 = build_campaign_plan(_POINT, _FAMILY, budget)
    assert p1 == p2
    assert "ordering_provenance" not in p1                     # no policy -> no audit field
    keys = [(-c["priority"], c["payload_id"]) for c in p1["candidates"]]
    assert keys == sorted(keys)                                # static priority order


def test_STAGE_F3_ACCEPTANCE_planner_uses_frozen_policy_when_present(tmp_path, monkeypatch):
    model = rlb.build_promoted_model(_dataset())
    assert model is not None
    ckpt = tmp_path / "rlb.json"
    ckpt.write_text(json.dumps(model), encoding="utf-8")
    monkeypatch.setenv(FUZZING_RLB_CHECKPOINT_ENV, str(ckpt))
    budget = {"max_payloads": 12, "max_requests": 20}
    plan = build_campaign_plan(_POINT, _FAMILY, budget)
    assert verify_campaign_plan(plan)
    assert plan["ordering_provenance"]["ordering_policy"] == "FUZZ_RLB_LINEAR_V1"
    assert plan["ordering_provenance"]["policy_sha256"] == model["weights_sha256"]
    assert plan["semantics"]["authorization_minted"] is False
    # Reproducible across runs.
    plan2 = build_campaign_plan(_POINT, _FAMILY, budget)
    assert [c["payload_id"] for c in plan["candidates"]] == [c["payload_id"] for c in plan2["candidates"]]
    # The learned policy pulls url_encode payloads ahead of the static identity-first order.
    top = plan["candidates"][0]
    assert "url_encode" in top["mutations"]


# ---- trainer CLI -------------------------------------------------------------------------------

def test_STAGE_F3_ACCEPTANCE_trainer_writes_model_only_when_promotable(tmp_path, capsys):
    ds = tmp_path / "ds.json"
    ds.write_text(json.dumps(_dataset()), encoding="utf-8")
    out = tmp_path / "model.json"
    assert trainer.main(["--dataset", str(ds), "--output", str(out), "--k", "3"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["promotable"] is True and report["model_written"] is True
    assert rlb.model_is_usable(json.loads(out.read_text(encoding="utf-8")))

    # Sparse dataset -> not promotable -> no model file written.
    ds2 = tmp_path / "sparse.json"
    ds2.write_text(json.dumps([{"mission_id": "mA", "family": _FAMILY,
                                "candidate": _candidate(0, "identity"), "label": 0}]), encoding="utf-8")
    out2 = tmp_path / "none.json"
    trainer.main(["--dataset", str(ds2), "--output", str(out2), "--k", "3"])
    report2 = json.loads(capsys.readouterr().out)
    assert report2["promotable"] is False and report2["model_written"] is False
    assert not out2.exists()


def test_STAGE_F3_ACCEPTANCE_samples_from_campaign_joins_plan_and_run():
    plan = {"weakness_family": _FAMILY, "candidates": [
        {"payload_id": "a", "mutations": ["url_encode"], "priority": 0.8, "rendered_payload": "x"},
        {"payload_id": "b", "mutations": ["identity"], "priority": 1.0, "rendered_payload": "y"}]}
    run = {"orchestration_id": "orch-9", "payloads": [
        {"payload_id": "a", "injection_point_confirmed": True},
        {"payload_id": "b", "injection_point_confirmed": False}]}
    samples = rlb.samples_from_campaign(plan, run)
    by_pid = {s["candidate"]["payload_id"]: s for s in samples}
    assert by_pid["a"]["label"] == 1 and by_pid["b"]["label"] == 0
    assert all(s["mission_id"] == "orch-9" and s["family"] == _FAMILY for s in samples)
