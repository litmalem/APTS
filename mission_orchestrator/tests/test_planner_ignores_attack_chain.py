"""Stage 5.5 attack-chain provenance (#5): the planner carries the attack_chain as
DESCRIPTIVE, NON-CAUSAL provenance only. It must never enter STRIPS
preconditions/effects.

BRON v2 (commit "bron knowledge graph") superseded the earlier stage-5 contract in which
a chain changed nothing the planner decided: a hypothesis that resolves a knowledge-graph
chain now yields a taxonomy graph-route candidate (CPE->...->TACTIC, ``stage_sequence==[]``)
that REPLACES the generic kill-chain stage template, while a chain-free hypothesis keeps
the legacy stage template unchanged. The chain stays purely descriptive and never enters
STRIPS. (Gate ``test_graph_candidates_replace_templates_and_round_trip_storage`` pins the
graph-route shape; ``test_missing_graph_keeps_explicit_legacy_fallback`` pins the fallback.)
"""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path

from pentest_subsystem.attack_path_planning import (
    ATTACK_PATH_STAGE_SEQUENCE,
    build_candidate_attack_paths,
    verify_candidate_attack_path,
    verify_attack_path_planning_output,
)
from pentest_subsystem.cti_attack_chain import normalize_attack_chain

from tests.test_stage5_4_vulnerability_hypothesis_agent import knowledge_item
from tests.test_stage5_5_attack_path_planning_agent import _start_repo, attack_path_request


def _chain():
    raw = {
        "snapshot": {"source": "vulndesk", "graph_snapshot_id": "ctigs-plan55"},
        "links": [
            {"from_type": "CPE", "from_id": "cpe:2.3:a:apache:http_server:2.4.1:*", "to_type": "CVE",
             "to_id": "CVE-2021-0001", "mapping_level": "authoritative", "source_ref": "vulndesk://cpe"},
            {"from_type": "CVE", "from_id": "CVE-2021-0001", "to_type": "CWE", "to_id": "CWE-79",
             "mapping_level": "authoritative", "source_ref": "vulndesk://cve-cwes"},
            {"from_type": "CWE", "from_id": "CWE-79", "to_type": "CAPEC", "to_id": "CAPEC-63",
             "mapping_level": "related", "source_ref": "vulndesk://capec"},
            {"from_type": "CAPEC", "from_id": "CAPEC-63", "to_type": "ATTACK", "to_id": "T1190",
             "tactic": "Initial Access", "mapping_level": "partial", "source_ref": "vulndesk://attack"},
        ],
    }
    return normalize_attack_chain(raw, entry="CPE")


def _item_with_chain():
    item = knowledge_item("planchain")
    item["attack_chain"] = _chain()
    return item


def _plan(tmp_path: Path, items):
    repo, boundary, task, orch, recon, enum, hyp, _, _ = _start_repo(
        tmp_path, "planchain", knowledge_items=items)
    run, created = repo.run_attack_path_planning(
        orch["orchestration_id"], attack_path_request(boundary, hyp, "planchain"))
    assert created is True
    return run


def test_chain_is_descriptive_provenance_not_strips(tmp_path: Path):
    run = _plan(tmp_path, [_item_with_chain()])
    output = run["output"]
    assert verify_attack_path_planning_output(output)
    paths = output["candidate_paths"]
    assert paths
    for path in paths:
        assert verify_candidate_attack_path(path)
        # Chain rides in provenance.knowledge and the descriptive summary.
        assert "attack_chain" in path["provenance"]["knowledge"]
        summary = path["attack_techniques"]
        assert summary["semantics"] == "DESCRIPTIVE_NON_CAUSAL_ATTACK_CHAIN_PROVENANCE"
        assert all(t["is_causal"] is False for t in summary["techniques"])
        assert any(t["technique_id"] == "T1190" for t in summary["techniques"])

    # The technique id and attack_chain must NOT appear anywhere in STRIPS.
    actions = output["symbolic_plan"]["problem"]["actions"]
    for action in actions:
        blob = str(action.get("preconditions")) + str(action.get("effects"))
        assert "T1190" not in blob
        assert "attack_chain" not in blob
        assert "attack_techniques" not in blob
    # No node/edge references the technique either.
    for path in paths:
        for node in path["nodes"]:
            assert "T1190" not in str(node.get("required_evidence"))
            assert "attack_chain" not in str(node)


def test_chain_builds_graph_route_candidate_not_legacy_template(tmp_path: Path):
    """BRON v2: a resolved attack_chain makes the planner emit a taxonomy graph-route
    candidate that REPLACES the generic kill-chain stage template, while a chain-free
    hypothesis keeps the legacy template. The chain stays descriptive, never STRIPS."""
    chained = _plan(tmp_path / "a", [_item_with_chain()])
    baseline = _plan(tmp_path / "b", [knowledge_item("planchain")])

    cpaths = chained["output"]["candidate_paths"]
    bpaths = baseline["output"]["candidate_paths"]
    assert len(cpaths) == len(bpaths) == 1
    cpath, bpath = cpaths[0], bpaths[0]
    assert verify_candidate_attack_path(cpath) and verify_candidate_attack_path(bpath)

    # The chained hypothesis resolves the knowledge graph: the candidate is a taxonomy
    # route (CPE->...->TACTIC) that replaces the generic stage template.
    assert cpath["stage_sequence"] == []
    assert cpath["selection_reason"] == "BOUNDED_CATALOG_TRAVERSAL_FROM_STAGE5_4_ENTRY"
    assert [n["node_type"] for n in cpath["nodes"]] == ["CPE", "CVE", "CWE", "CAPEC", "TECHNIQUE", "TACTIC"]
    assert all("sequence" not in n for n in cpath["nodes"])  # taxonomy node schema, not stage schema

    # The chain-free hypothesis keeps the legacy kill-chain stage template UNCHANGED:
    # adding a chain never degrades or rewrites the fallback behaviour.
    assert bpath["stage_sequence"] == list(ATTACK_PATH_STAGE_SEQUENCE)
    assert bpath["selection_reason"] == "LEGACY_FALLBACK_NO_REACHABLE_CATALOG_RELATIONS"
    assert all({"sequence", "stage", "state"} <= set(n) for n in bpath["nodes"])
    assert all("node_type" not in n for n in bpath["nodes"])  # stage schema, not taxonomy

    # The chain is additive, descriptive provenance only: present on the chained path,
    # absent on the baseline.
    assert "attack_techniques" in cpath and "attack_techniques" not in bpath
    assert "attack_chain" in cpath["provenance"]["knowledge"]
    assert "attack_chain" not in bpath["provenance"]["knowledge"]

    # Non-causal invariant (the point of this file): neither the technique id nor the
    # attack_chain ever leaks into STRIPS preconditions/effects, chained or not.
    for run in (chained, baseline):
        for action in run["output"]["symbolic_plan"]["problem"]["actions"]:
            blob = str(action.get("preconditions")) + str(action.get("effects"))
            assert "T1190" not in blob and "attack_chain" not in blob
