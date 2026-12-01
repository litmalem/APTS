"""BRON v2 acceptance: the TACTIC layer is populated as a first-class node with a
TECHNIQUE->TACTIC catalog edge (closes root cause G1)."""
from tests.bron_v2_fixtures import enriched, nodes_by_type, node_type_of


def test_tactic_node_and_technique_edge_exist(tmp_path):
    _, enrichment, _ = enriched(tmp_path)
    snapshot = enrichment["snapshot"]
    by_type = nodes_by_type(snapshot)
    assert by_type.get("TACTIC"), "TACTIC layer must be populated"
    assert by_type.get("TECHNIQUE"), "TECHNIQUE layer must be populated"
    types = node_type_of(snapshot)
    technique_to_tactic = [
        e for e in snapshot["edges"]
        if e["relation"] == "CATALOG_TACTIC_ASSOCIATION"
        and types[e["from"]] == "TECHNIQUE" and types[e["to"]] == "TACTIC"
    ]
    assert technique_to_tactic, "a TECHNIQUE->TACTIC edge must exist"
    assert all(e["is_causal"] is False for e in technique_to_tactic)
    assert snapshot["missing_layers"] == []  # all six BRON layers formed


def test_tactic_node_carries_verbatim_identity(tmp_path):
    _, enrichment, _ = enriched(tmp_path)
    tactic = nodes_by_type(enrichment["snapshot"])["TACTIC"][0]
    assert tactic["record_id"] == "Initial Access"
    assert tactic["properties"]["tactic_id"] == "TA0001"
    assert tactic["properties"]["tactic_shortname"] == "initial-access"
