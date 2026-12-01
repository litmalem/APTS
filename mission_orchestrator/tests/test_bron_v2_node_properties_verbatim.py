"""BRON v2 acceptance: catalog nodes carry verbatim, snapshot-pinned properties and
a property key outside the per-type whitelist is rejected (closes G2)."""
import pytest

from pentest_subsystem.bron_graph_service import _validate_node_properties
from pentest_subsystem.cti_attack_chain import AttackChainError, normalize_attack_chain
from tests.bron_v2_fixtures import enriched, nodes_by_type, raw_v2


def test_nodes_expose_verbatim_properties(tmp_path):
    snapshot = enriched(tmp_path)[1]["snapshot"]
    by_type = nodes_by_type(snapshot)
    cpe = by_type["CPE"][0]["properties"]
    assert (cpe["vendor"], cpe["product"], cpe["version"]) == ("vendor", "product", "1.0")
    cve = by_type["CVE"][0]["properties"]
    assert cve["cvss_base_score"] == 7.5 and cve["cvss_severity"] == "HIGH" and cve["cvss_version"] == "3.1"
    assert cve["name"] == "CVE-2021-1234"
    assert by_type["TECHNIQUE"][0]["properties"]["name"] == "Exploit Public-Facing Application"


def test_every_property_key_is_whitelisted(tmp_path):
    from pentest_subsystem.bron_graph_contract import NODE_PROPERTY_KEYS
    snapshot = enriched(tmp_path)[1]["snapshot"]
    for node in snapshot["nodes"]:
        allowed = NODE_PROPERTY_KEYS.get(node["node_type"])
        for key in node.get("properties", {}):
            assert allowed is not None and key in allowed


def test_foreign_property_key_is_rejected_at_the_service_boundary():
    # cvss_* belongs to CVE, never to a CWE node.
    with pytest.raises(ValueError):
        _validate_node_properties("CWE", {"cvss_base_score": 7.5})
    # A node type that does not accept catalog properties at all.
    with pytest.raises(ValueError):
        _validate_node_properties("MISSION", {"name": "x"})


def test_foreign_property_key_is_rejected_at_normalization():
    raw = raw_v2()
    # Inject a key that is not valid for the CWE `to` node of the CVE->CWE link.
    for link in raw["links"]:
        if link["to_type"] == "CWE":
            link["properties"] = {"vendor": "nope"}
    with pytest.raises(AttackChainError):
        normalize_attack_chain(raw, entry="CPE")
