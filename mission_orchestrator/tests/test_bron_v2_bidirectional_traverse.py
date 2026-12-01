"""BRON v2 acceptance: catalog edges are two-directional/non-causal, so the taxonomy
is traversable CPE->...->TACTIC and TACTIC->...->CPE over the same sealed edges."""
from tests.bron_v2_fixtures import (
    enriched, nodes_by_type, reaches, undirected_catalog_adjacency,
)


def test_traversal_is_bidirectional_across_all_six_layers(tmp_path):
    snapshot = enriched(tmp_path)[1]["snapshot"]
    by_type = nodes_by_type(snapshot)
    cpe = by_type["CPE"][0]["node_id"]
    tactic = by_type["TACTIC"][0]["node_id"]
    adjacency = undirected_catalog_adjacency(snapshot)
    assert reaches(adjacency, cpe, tactic), "forward CPE->...->TACTIC must be traversable"
    assert reaches(adjacency, tactic, cpe), "reverse TACTIC->...->CPE must be traversable"


def test_source_direction_is_recorded_forward_on_every_catalog_edge(tmp_path):
    snapshot = enriched(tmp_path)[1]["snapshot"]
    catalog_edges = [e for e in snapshot["edges"] if e["relation"].startswith("CATALOG_")]
    assert catalog_edges
    assert all(e["source_direction"] == "FORWARD" for e in catalog_edges)


def test_enrichment_routes_reach_the_tactic_tail(tmp_path):
    _, enrichment, _ = enriched(tmp_path)
    types = {n["node_id"]: n["node_type"] for n in enrichment["snapshot"]["nodes"]}
    tails = {types[route["node_ids"][-1]] for route in enrichment["routes"]}
    assert "TACTIC" in tails
