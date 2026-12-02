"""Offline acceptance: observation response, online weight reuse, replay, reward and API isolation."""
import json
import sqlite3
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from pentest_subsystem.rl_simulation_contract import normalize_config, snapshot, verify
from pentest_subsystem.rl_simulation_environment import OBSERVE, SymbolicEnvironment
from pentest_subsystem.rl_simulation_eval import adaptivity, evaluate_experiment, evaluate_frozen
from pentest_subsystem.rl_simulation_policy import OnlinePPO
from pentest_subsystem.rl_simulation_repository import SimulationRepository
from pentest_subsystem.rl_simulation_service import SimulationSession
from pentest_subsystem.web_ui import PentestWebMixin


def complete(config=None, count=32):
    session = SimulationSession(config or {"interaction_budget": 64})
    while session.status == "RUNNING":
        session.advance(count)
    return session


def test_RL_SIMULATION_ACCEPTANCE_risk_deduplicates_configuration_across_paths():
    env = SymbolicEnvironment("duplicate-path", 7)
    first, duplicate = env.step("CAPEC-66"), env.step("CAPEC-152")
    assert first["reward_components"]["risk_before"] == 0
    assert first["reward_components"]["risk_after"] == 4
    assert first["reward"] == 3.95
    assert duplicate["reward_components"]["risk_before"] == duplicate["reward_components"]["risk_after"] == 4
    assert duplicate["reward"] == -0.05
    assert not duplicate["terminated"]
    last = env.step("CAPEC-126")
    assert last["reward_components"]["risk_after"] == 8
    assert last["terminated"] and not last["truncated"]
    assert last["end_reason"] == "GOAL_REACHED"


def test_observation_is_separate_from_hidden_state_and_fixture_has_a_cost():
    a, b = SymbolicEnvironment("paired-a", 11), SymbolicEnvironment("paired-b", 11)
    assert a.observation() == b.observation()
    assert not {"branch", "impacted", "seed", "scenario_id"} & a.observation().keys()
    a.observation()["visible_configurations"].clear()
    assert a.observation()["visible_configurations"] == ["CFG-A", "CFG-B"]
    ar, br = a.step(OBSERVE), b.step(OBSERVE)
    assert ar["observation"]["symbol"] == "A" and br["observation"]["symbol"] == "B"
    assert ar["reward"] == pytest.approx(-0.2)
    assert ar["reward_components"]["observation_cost"] == 0.15
    missing = SymbolicEnvironment("missing-data", 11).step(OBSERVE)
    assert missing["observation"]["symbol"] == "NO_DATA"
    assert missing["reward"] == pytest.approx(-0.2)


def test_RL_SIMULATION_ACCEPTANCE_frozen_observation_distributions_and_neutral_negative():
    policy = OnlinePPO(SymbolicEnvironment("adaptive", 7).actions)
    before = policy.export()
    result = adaptivity(policy)
    assert result["initial_observations_identical"] and result["masks_identical"]
    assert result["total_variation"] > 0 and not result["identical"]
    assert adaptivity(policy, "neutral")["identical"]
    assert policy.export() == before


def test_prior_is_optional_noncausal_and_does_not_mask_other_valid_choices():
    env = SymbolicEnvironment("paired-a", 7)
    env.step(OBSERVE)
    obs = env.observation()
    prior = env.prior(obs)
    assert prior["edge_sources"] and not prior["is_success_probability"]
    assert prior["snapshot_version"] == snapshot()["snapshot_version"]
    assert env.prior(obs, "neutral")["offsets"] == [0.0] * len(env.actions)
    unknown = {**obs, "visible_configurations": ["CFG-UNKNOWN"]}
    assert env.prior(unknown)["offsets"] == [0.0] * len(env.actions)
    probs = OnlinePPO(env.actions).probabilities(obs, env.mask(), prior["offsets"])
    assert all(p > 0 for p, mask in zip(probs, env.mask()) if mask)
    assert probs[env.actions.index(OBSERVE)] == 0
    with pytest.raises(ValueError):
        env.step(OBSERVE)


def test_all_masked_ends_without_a_fake_transition_and_time_limit_is_distinct():
    blocked = SimulationSession({"scenario_id": "blocked"})
    assert blocked.status == "COMPLETED" and blocked.end_reason == "NO_VALID_ACTIONS"
    assert blocked.steps == [] and not any(blocked.env.mask())
    assert blocked.episodes[0]["terminated"] and not blocked.episodes[0]["truncated"]
    env = SymbolicEnvironment("paired-a", 7, 1)
    result = env.step(OBSERVE)
    assert not result["terminated"] and result["truncated"] and result["end_reason"] == "TIME_LIMIT"


def test_RL_SIMULATION_ACCEPTANCE_online_updates_actual_parameters_and_reuses_them():
    session = complete({"interaction_budget": 70, "batch_size": 16})
    assert len(session.steps) == 70
    assert [u["transition_count"] for u in session.updates] == [16, 16, 16, 16, 6]
    assert all(u["parameters_changed"] and u["parameter_delta_l2"] > 0 for u in session.updates)
    assert any(u["actor_changed"] for u in session.updates)
    for update in session.updates:
        batch = session.steps[update["first_transition"] - 1:update["last_transition"]]
        assert {t["policy_version"] for t in batch} == {update["rollout_policy_version"]}
        assert {t["parameter_sha256"] for t in batch} == {update["parameters_before_sha256"]}
        if update["last_transition"] < len(session.steps):
            next_step = session.steps[update["last_transition"]]
            assert next_step["policy_version"] == update["next_policy_version"]
            assert next_step["parameter_sha256"] == update["parameters_after_sha256"]
    assert session.policy.parameter_hash() != session.initial_policy["parameter_sha256"]


def test_no_update_before_batch_and_frozen_variant_keeps_initial_parameters():
    session = SimulationSession({"batch_size": 16, "interaction_budget": 32})
    session.advance(15)
    assert session.policy.version == 0 and not session.updates
    session.advance(1)
    assert session.policy.version == 1
    frozen = complete({"online": False, "interaction_budget": 32})
    assert not frozen.updates and frozen.policy.export() == frozen.initial_policy


def test_ppo_rejects_mixed_policy_rollout_and_bootstraps_only_nonterminal_cuts():
    session = SimulationSession({"scenario_id": "paired-a", "interaction_budget": 32})
    session.advance(1)
    transition = deepcopy(session.steps[0])
    config = normalize_config({"epochs": 1})
    natural, truncated = OnlinePPO(session.env.actions), OnlinePPO(session.env.actions)
    natural.value_weights[0] = truncated.value_weights[0] = 1.0
    transition.update(terminated=True, truncated=False, old_value=1.0)
    natural.update([transition], config)
    transition.update(terminated=False, truncated=True)
    truncated.update([transition], config)
    assert truncated.value_weights[0] > natural.value_weights[0]
    transition["policy_version"] = 99
    with pytest.raises(ValueError, match="one policy version"):
        truncated.update([transition], config)


def test_RL_SIMULATION_ACCEPTANCE_replay_is_identical_across_chunks_and_restores():
    config = {"interaction_budget": 64, "batch_size": 16, "seed": 19}
    single = complete(config, count=1)
    chunked = complete(config, count=32)
    assert single.export() == chunked.export()
    partial = SimulationSession(config)
    partial.advance(7)
    restored = SimulationSession.restore(json.loads(json.dumps(partial.export())))
    while restored.status == "RUNNING":
        restored.advance(32)
    assert restored.export() == chunked.export()
    record = partial.export()
    record["runtime"]["environment"]["steps"] += 1
    with pytest.raises(ValueError, match="integrity"):
        SimulationSession.restore(record)


def test_every_record_is_sealed_and_step_parent_chain_is_verifiable():
    session = complete()
    view = session.view()
    assert verify(view, "SESSION") and verify(session.export(), "STORAGE")
    assert verify(view["scenario"], "SCENARIO") and verify(view["scenario"]["snapshot"], "SNAPSHOT")
    previous = view["scenario"]["integrity"]["canonical_sha256"]
    for step in session.steps:
        assert verify(step, "STEP") and step["parent_reference"] == previous
        previous = step["integrity"]["canonical_sha256"]
        assert step["observations_source"] == "SIMULATOR"
    assert all(verify(update, "UPDATE") for update in session.updates)
    assert all(verify(episode, "EPISODE") for episode in session.episodes)


def test_stop_discards_partial_rollout_and_prevents_further_training():
    session = SimulationSession({"interaction_budget": 128})
    session.advance(5)
    before = session.policy.export()
    stopped = session.stop()
    assert stopped["status"] == "STOPPED" and stopped["end_reason"] == "USER_STOP"
    assert stopped["summary"]["discarded_transitions"] == 5
    assert session.advance() == stopped
    assert session.policy.export() == before


@pytest.mark.parametrize("payload", [None, [], {"url": "http://example.test"}, {"credentials": {}},
    {"request_descriptor": {}}, {"transport": "http"}, {"seed": True}, {"seed": -1},
    {"interaction_budget": 0}, {"interaction_budget": 2049}, {"batch_size": 1},
    {"online": "true"}, {"learning_rate": float("nan")}, {"scenario_id": "http://example.test"}])
def test_closed_input_rejects_transport_and_invalid_configuration(payload):
    with pytest.raises(ValueError):
        SimulationSession(payload)


def test_repository_is_durable_idempotent_and_serializes_revisions(tmp_path):
    repo = SimulationRepository(tmp_path / "experiments.db")
    initial, created = repo.start({"interaction_budget": 64})
    assert created
    same, created = repo.start({"interaction_budget": 64})
    assert not created and same == initial
    sid = initial["session_id"]
    advanced = repo.mutate(sid, "advance", count=5, expected_revision=0)
    assert advanced["revision"] == 1 and advanced["parent_reference"] == initial["integrity"]["canonical_sha256"]
    assert SimulationRepository(repo.path).get(sid) == advanced
    with pytest.raises(ValueError, match="Revision changed"):
        repo.mutate(sid, "advance", expected_revision=0)
    stopped = repo.mutate(sid, "stop", expected_revision=1)
    assert stopped["status"] == "STOPPED"
    assert repo.mutate(sid, "advance", expected_revision=2) == stopped
    with sqlite3.connect(repo.path) as conn:
        revisions = conn.execute("SELECT record_json FROM rl_simulation_revisions ORDER BY revision").fetchall()
    assert len(revisions) == 3
    decoded = [json.loads(row[0]) for row in revisions]
    assert all(verify(row, "REVISION") for row in decoded)
    assert decoded[1]["parent_reference"] == decoded[0]["session_sha256"]
    assert decoded[2]["parent_reference"] == decoded[1]["session_sha256"]


class FakeHandler(PentestWebMixin):
    def __init__(self, tmp_path, route, body=None, headers=None):
        self.path = "/api/pentest/ui/rl-simulation/" + route
        self._body, self.headers, self.sent = body, headers or {}, None
        self.service = SimpleNamespace(repository=SimpleNamespace(sqlite_path=tmp_path / "mission.db"))

    def _read_json(self):
        return self._body

    def _send_json(self, status, data):
        self.sent = status, data


def test_RL_SIMULATION_ACCEPTANCE_api_is_local_and_separate_from_mission_evidence(tmp_path):
    handler = FakeHandler(tmp_path, "start", {"interaction_budget": 64})
    assert handler.handle_pentest_ui_post()
    status, data = handler.sent
    assert status == 201
    assert not (tmp_path / "mission.db").exists()
    assert (tmp_path / "mission_rl_experiments.db").exists()
    view = data["session"]
    assert not {"runtime", "environment_state", "impacted", "branch"} & view.keys()
    handler.path = "/api/pentest/ui/rl-simulation/advance"
    handler._body = {"session_id": view["session_id"], "expected_revision": 0, "count": 4}
    handler.handle_pentest_ui_post()
    assert handler.sent[0] == 200 and handler.sent[1]["session"]["summary"]["transitions"] == 4
    handler.path = "/api/pentest/ui/rl-simulation/session?session_id=" + view["session_id"]
    assert handler.handle_pentest_ui_get() and handler.sent[0] == 200
    handler.path = "/api/pentest/ui/rl-simulation/stop"
    handler._body = {"session_id": view["session_id"], "expected_revision": 1}
    handler.handle_pentest_ui_post()
    assert handler.sent[1]["session"]["status"] == "STOPPED"


@pytest.mark.parametrize("route,body,headers,code", [
    ("start", {"url": "http://example.test"}, {}, 400),
    ("start", {}, {"Origin": "http://other.test", "Host": "localhost"}, 403),
    ("advance", {"session_id": "../../mission.db", "expected_revision": 0}, {}, 400),
    ("advance", {"session_id": "rlsim-" + "a" * 40, "expected_revision": 0, "count": 100}, {}, 400),
    ("stop", {"session_id": "rlsim-" + "a" * 40, "expected_revision": True}, {}, 400),
])
def test_api_rejects_bad_inputs_before_creating_storage(tmp_path, route, body, headers, code):
    handler = FakeHandler(tmp_path, route, body, headers)
    assert handler.handle_pentest_ui_post() and handler.sent[0] == code
    assert not list(tmp_path.iterdir())


def test_RL_SIMULATION_ACCEPTANCE_whole_evaluation_runs_with_network_disabled():
    with patch("socket.socket.connect", side_effect=AssertionError("Network forbidden")), patch("socket.getaddrinfo", side_effect=AssertionError("DNS forbidden")):
        result = evaluate_experiment(training_seeds=(7, 19), evaluation_seeds=tuple(range(10000, 10008)), interaction_budget=64)
    assert verify(result, "EVALUATION")
    assert result["reward_manual_check"]["passed"]
    for run in result["runs"]:
        assert {v["training_transitions"] for v in run["variants"].values()} == {64}
        assert all(v["evaluation"]["frozen_during_evaluation"] for v in run["variants"].values())
        assert run["variants"]["online_graph"]["update_reuse_verified"]
    policy = OnlinePPO(SymbolicEnvironment("adaptive", 7).actions)
    assert evaluate_frozen(policy, (10000, 10001)) == evaluate_frozen(policy, (10000, 10001))
    with pytest.raises(ValueError, match="separate"):
        evaluate_experiment(training_seeds=(7,), evaluation_seeds=(7,))
    with pytest.raises(ValueError, match="episode seed"):
        evaluate_experiment(training_seeds=(7,), evaluation_seeds=(1016,))
