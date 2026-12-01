"""BRON v2 acceptance: the enriched snapshot is a deterministic, content-addressed,
sealed projection (byte-identical on replay; verify_snapshot recomputes it)."""
from pentest_subsystem.bron_graph_contract import verify_snapshot
from pentest_subsystem.bron_graph_service import enrichment, verify_enrichment
from tests.bron_v2_fixtures import enriched


def test_snapshot_is_byte_identical_on_replay(tmp_path):
    h, enrichment_value, _ = enriched(tmp_path)
    assert enrichment(h) == enrichment(h)  # pure/deterministic
    # The sealed run enrichment replays byte-identically (asset-bound) via its verifier.
    assert verify_enrichment(enrichment_value, h)


def test_seal_verifies_and_replays_including_properties(tmp_path):
    snapshot = enriched(tmp_path)[1]["snapshot"]
    assert verify_snapshot(snapshot)
    # Tampering with a verbatim property breaks the seal / replay.
    tampered = {**snapshot, "nodes": [dict(n) for n in snapshot["nodes"]]}
    for node in tampered["nodes"]:
        if node["node_type"] == "CVE":
            node["properties"] = {**node["properties"], "cvss_base_score": 9.9}
            break
    assert not verify_snapshot(tampered)
