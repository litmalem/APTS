"""BRON v2 acceptance: catalog nodes/edges stay non-causal and never leak into the
STRIPS problem. Adding verbatim catalog properties must not change any planner
decision (paths/cost/reachability), and catalog property values must never appear as
STRIPS facts/preconditions/effects."""
import json
import re

from tests.test_bron_graph_planning import start
from tests.test_cti_attack_chain_normalize import _raw_full
from tests.bron_v2_fixtures import raw_v2


def _canon(value):
    """Normalize run-scoped entity ids (enumasset-<hex>, hypmodel-<hex>, ...) so the
    STRIPS structure can be compared across two runs with different sealed hypotheses."""
    if isinstance(value, str):
        return re.sub(r"-[0-9a-f]{16,}", "-<id>", value)
    if isinstance(value, list):
        return [_canon(v) for v in value]
    if isinstance(value, dict):
        return {k: _canon(v) for k, v in value.items()}
    return value


def _decision_skeleton(output):
    """Planner DECISIONS (fact shape + costs), independent of content-derived ids. The
    hypothesis id changes when the sealed chain changes -- expected, not a STRIPS decision."""
    plan = output["symbolic_plan"]
    paths = [{k: p.get(k) for k in ("cost", "length", "reachability_confirmed",
                                    "goal_satisfied_in_model", "confidence")}
             for p in plan["paths"]]
    actions = [{k: _canon(a.get(k)) for k in ("preconditions", "effects", "cost")}
               for a in plan["problem"]["actions"]]
    return {"paths": paths, "actions": actions,
            "initial_facts": _canon(plan["problem"].get("initial_facts"))}


def test_no_catalog_edge_is_causal(tmp_path):
    _, _, _, _, run = start(tmp_path, raw_v2())
    for snapshot in (s["snapshot"] for s in run["output"]["knowledge_graph_snapshots"]):
        catalog = [e for e in snapshot["edges"] if e["relation"].startswith("CATALOG_")]
        assert catalog
        assert all(e["is_causal"] is False for e in catalog)


def test_properties_do_not_change_strips_paths_or_cost(tmp_path):
    _, _, _, _, run_props = start(tmp_path / "props", raw_v2(with_properties=True))
    _, _, _, _, run_base = start(tmp_path / "base", _raw_full())
    # Same planner decisions (paths, costs, reachability) with or without catalog props.
    assert _decision_skeleton(run_props["output"]) == _decision_skeleton(run_base["output"])
    assert all(p["reachability_confirmed"] is False
               for p in run_props["output"]["symbolic_plan"]["paths"])


def test_catalog_property_values_never_enter_the_strips_problem(tmp_path):
    _, _, _, _, run = start(tmp_path, raw_v2())
    plan = run["output"]["symbolic_plan"]
    blob = json.dumps({"problem": plan["problem"], "paths": plan["paths"]})
    # Verbatim catalog content must not become a STRIPS fact / precondition / effect.
    for leaked in ("7.5", "HIGH", "Initial Access", "TA0001", "initial-access",
                   "Exploit Public-Facing Application", "Authorization Bypass",
                   "Authentication Abuse", "cvss", "cpe:2.3"):
        assert leaked not in blob, f"catalog value {leaked!r} leaked into the STRIPS problem"
