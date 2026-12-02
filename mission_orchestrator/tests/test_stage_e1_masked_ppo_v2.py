"""Stage E1 acceptance -- versioned masked-PPO features (v1 regression + v2 BRON-KG priors).

Covers the E1 contract (design RANCANGAN_MODUL_EXPLOITATION_RL_BRON_KG_FUZZING.md section 8, E1):
  * v1 is byte-identical to the pre-v2 6-feature policy; the public `features` alias is `_features_v1`.
  * v2 adds 4 BRON-KG prior features with a NEUTRAL 0.0 default when the KG source is absent (honest-gap).
  * export/restore round-trips for v1 and v2; a legacy v1 checkpoint (no `feature_schema`) still restores.
  * cross-schema weight-length mismatch is rejected; abs(w)<=20 holds for both schemas.
  * compile_problem attaches KG features ONLY for an attack_chain-bearing hypothesis (determinism / no cascade).
"""
from __future__ import annotations

import pytest

from pentest_subsystem import masked_ppo as mp
from pentest_subsystem.masked_ppo import MaskedPPO, FEATURE_SCHEMAS
from pentest_subsystem.symbolic_planner import seal, verify, _attach_knowledge_features


_ACTION = {"confidence": 0.5, "cost": 1.0, "impact": 4, "effects": ["e1", "e2"]}
_STATE = ["s1"]
_GOALS = ["e1", "g2"]
_EXPECTED_V1 = [1.0, 0.5, 0.5, -0.5, 0.5, 1.0]


# ---- v1 regression -----------------------------------------------------------------------------

def test_STAGE_E1_ACCEPTANCE_v1_features_are_byte_identical():
    assert mp.features is mp._features_v1
    assert mp._features_v1(_ACTION, _STATE, _GOALS) == _EXPECTED_V1
    # The KG-extended builder keeps the first 6 slots identical to v1.
    assert mp._features_v2(_ACTION, _STATE, _GOALS)[:6] == _EXPECTED_V1


def test_STAGE_E1_ACCEPTANCE_default_policy_is_v1_six_weights():
    policy = MaskedPPO()
    assert policy.feature_schema == "v1"
    assert policy._dim == 6
    assert policy.weights == [0.0] * 6
    assert FEATURE_SCHEMAS["v1"][1] == 6 and FEATURE_SCHEMAS["v2"][1] == 10


# ---- v2 honest-gap + populated KG features -----------------------------------------------------

def test_STAGE_E1_ACCEPTANCE_v2_absent_kg_is_neutral_zero():
    assert mp._features_v2(_ACTION, _STATE, _GOALS)[6:] == [0.0, 0.0, 0.0, 0.0]


def test_STAGE_E1_ACCEPTANCE_v2_present_kg_is_clipped_and_rounded():
    action = dict(_ACTION, chain_mapping_strength=0.66, attack_mapping_level_norm=1.3,
                  needs_session=True, method_rank_norm=0.5)
    assert mp._features_v2(action, _STATE, _GOALS)[6:] == [0.66, 1.0, 1.0, 0.5]
    # Negative / non-finite inputs clip to 0.0, falsy needs_session -> 0.0.
    action2 = dict(_ACTION, chain_mapping_strength=-5.0, needs_session=0, method_rank_norm=float("inf"))
    assert mp._features_v2(action2, _STATE, _GOALS)[6:] == [0.0, 0.0, 0.0, 0.0]


# ---- export / restore round-trips --------------------------------------------------------------

def test_STAGE_E1_ACCEPTANCE_export_restore_roundtrip_v1_and_v2():
    for schema, dim in (("v1", 6), ("v2", 10)):
        policy = MaskedPPO([0.1] * dim, feature_schema=schema)
        policy.episodes = 7
        record = policy.export()
        assert verify(record)
        assert record["schema_version"] == mp._SCHEMA_VERSION_BY_FEATURE[schema]
        assert record["feature_schema"] == schema
        restored = MaskedPPO.restore(record)
        assert restored.feature_schema == schema
        assert restored._dim == dim
        assert restored.weights == [0.1] * dim
        assert restored.episodes == 7


def test_STAGE_E1_ACCEPTANCE_legacy_v1_checkpoint_without_feature_schema_restores():
    # The pre-E1 export shape: no `feature_schema` key.
    legacy = seal({"schema_version": "apts-masked-ppo-linear-v1", "weights": [0.2] * 6,
                   "episodes": 5, "environment": "OFFLINE_SYMBOLIC_ONLY"})
    assert "feature_schema" not in legacy
    restored = MaskedPPO.restore(legacy)
    assert restored.feature_schema == "v1" and restored._dim == 6
    assert restored.weights == [0.2] * 6


def test_STAGE_E1_ACCEPTANCE_v2_record_restores_to_dim_ten():
    policy = MaskedPPO([0.0] * 10, feature_schema="v2")
    policy.episodes = 3
    restored = MaskedPPO.restore(policy.export())
    assert restored.feature_schema == "v2" and restored._dim == 10


def test_STAGE_E1_ACCEPTANCE_cross_schema_weight_length_is_rejected():
    # v2 schema_version but only 6 weights -> ValueError.
    bad = seal({"schema_version": "apts-masked-ppo-linear-v2", "feature_schema": "v2",
                "weights": [0.0] * 6, "episodes": 3, "environment": "OFFLINE_SYMBOLIC_ONLY"})
    with pytest.raises(ValueError):
        MaskedPPO.restore(bad)
    # schema_version/feature_schema disagreement -> ValueError.
    mismatched = seal({"schema_version": "apts-masked-ppo-linear-v1", "feature_schema": "v2",
                       "weights": [0.0] * 6, "episodes": 3, "environment": "OFFLINE_SYMBOLIC_ONLY"})
    with pytest.raises(ValueError):
        MaskedPPO.restore(mismatched)


def test_STAGE_E1_ACCEPTANCE_weight_bound_enforced_for_both_schemas():
    with pytest.raises(ValueError):
        MaskedPPO([21.0] + [0.0] * 5, feature_schema="v1")
    with pytest.raises(ValueError):
        MaskedPPO([21.0] + [0.0] * 9, feature_schema="v2")
    with pytest.raises(ValueError):
        MaskedPPO(feature_schema="v3")


# ---- compile-time KG projection (determinism / no cascade for KG-absent actions) ---------------

def test_STAGE_E1_ACCEPTANCE_attach_knowledge_features_is_guarded():
    # No attack_chain -> action is byte-identical (dict unchanged), neutral at serve.
    action = {"preconditions": ["observed:a", "session:authenticated"], "effects": ["validated:h1"]}
    original = dict(action)
    _attach_knowledge_features(action, {"knowledge": {}})
    assert action == original
    # attack_chain present -> KG fields projected (pure read, preconditions untouched).
    block = {"attack_techniques": [{"mapping_level": "authoritative"}, {"mapping_level": "heuristic"}],
             "completeness": {"reached_attack": True, "tail_truncated": False}}
    _attach_knowledge_features(action, {"knowledge": {"attack_chain": block}})
    assert action["preconditions"] == original["preconditions"]  # dynamics untouched
    assert action["attack_mapping_level_norm"] == 1.0            # max(authoritative=1.0, heuristic=0.1)
    assert action["needs_session"] is True
    assert 0.0 < action["chain_mapping_strength"] <= 1.0
