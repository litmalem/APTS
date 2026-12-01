"""Shared fixtures for the BRON v2 acceptance suite (test_bron_v2_*).

Builds a Stage 5.4 hypothesis whose sealed attack_chain carries verbatim node
properties and tactic identity, reusing the existing offline builders. Not a test
module itself (no ``test_`` prefix), so pytest does not collect it.
"""
from copy import deepcopy

from tests.test_bron_graph_planning import start
from tests.test_cti_attack_chain_normalize import _raw_full

CPE_URI = "cpe:2.3:a:vendor:product:1.0:*"


def raw_v2(*, with_versions=True, with_properties=True):
    """A full six-layer raw chain (CPE->CVE->CWE->CAPEC->ATTACK + tactic) optionally
    carrying verbatim properties and catalog versions."""
    raw = _raw_full()
    if not with_versions:
        raw["snapshot"] = {"source": "vulndesk", "graph_snapshot_id": "ctigs-abc123"}
    if with_properties:
        idx = {(l["from_type"], l["to_type"]): l for l in raw["links"]}
        idx[("CPE", "CVE")]["from_properties"] = {
            "cpe23Uri": CPE_URI, "vendor": "vendor", "product": "product", "version": "1.0"}
        idx[("CPE", "CVE")]["properties"] = {
            "name": "CVE-2021-1234", "description": "Synthetic advisory",
            "cvss_base_score": 7.5, "cvss_severity": "HIGH", "cvss_version": "3.1"}
        idx[("CVE", "CWE")]["properties"] = {"name": "Authorization Bypass"}
        idx[("CWE", "CAPEC")]["properties"] = {"name": "Authentication Abuse"}
        attack = idx[("CAPEC", "ATTACK")]
        attack["properties"] = {"name": "Exploit Public-Facing Application",
                                "description": "Adversaries may exploit a public-facing application."}
        attack["tactic_id"] = "TA0001"
        attack["tactic_shortname"] = "initial-access"
    return raw


def enriched(tmp_path, **kw):
    """Run the offline Stage 5.5 pipeline and return (hypothesis, enrichment, run)."""
    _, _, _, hyp, run = start(tmp_path, raw_v2(**kw))
    h = hyp["output"]["vulnerability_hypotheses"][0]
    enrichment = run["output"]["knowledge_graph_snapshots"][0]
    return h, enrichment, run


def nodes_by_type(snapshot):
    out = {}
    for node in snapshot["nodes"]:
        out.setdefault(node["node_type"], []).append(node)
    return out


def node_type_of(snapshot):
    return {n["node_id"]: n["node_type"] for n in snapshot["nodes"]}


def undirected_catalog_adjacency(snapshot):
    """Adjacency over catalog edges, both directions, proving transpose-traversability."""
    adjacency = {}
    for edge in snapshot["edges"]:
        if not edge["relation"].startswith("CATALOG_"):
            continue
        adjacency.setdefault(edge["from"], set()).add(edge["to"])
        adjacency.setdefault(edge["to"], set()).add(edge["from"])
    return adjacency


def reaches(adjacency, start_id, target_id):
    seen, stack = {start_id}, [start_id]
    while stack:
        current = stack.pop()
        if current == target_id:
            return True
        for neighbor in adjacency.get(current, ()):
            if neighbor not in seen:
                seen.add(neighbor)
                stack.append(neighbor)
    return target_id in seen
