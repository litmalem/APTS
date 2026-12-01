"""BRON v2 acceptance: graph_enrichment_status is COMPLETE only when all six layers
are formed with concrete catalog versions; a missing version keeps it PARTIAL and
missing_layers honest (closes G3)."""
from tests.bron_v2_fixtures import enriched


def test_full_versions_and_full_path_is_complete(tmp_path):
    _, enrichment, _ = enriched(tmp_path, with_versions=True)
    snapshot = enrichment["snapshot"]
    assert snapshot["missing_layers"] == []
    catalog_versions = [
        v for node in snapshot["nodes"]
        for key, v in node["provenance"]["versions"].items() if key.endswith("_version")]
    assert catalog_versions and "unknown" not in catalog_versions  # all concrete
    assert enrichment["graph_enrichment_status"] == "COMPLETE"


def test_unknown_versions_downgrade_to_partial(tmp_path):
    _, enrichment, _ = enriched(tmp_path, with_versions=False)
    # Layers still fully formed, so this is specifically the version gate, not a gap.
    assert enrichment["snapshot"]["missing_layers"] == []
    assert enrichment["graph_enrichment_status"] == "PARTIAL"


def test_missing_layers_are_reported_honestly(tmp_path):
    # A chain truncated before the tactic tail must report the missing layers rather
    # than fabricating them, and never report COMPLETE.
    from tests.test_bron_graph_planning import start
    from tests.bron_v2_fixtures import raw_v2
    raw = raw_v2()
    raw["links"] = raw["links"][:2]  # CPE->CVE, CVE->CWE only
    _, _, _, _, run = start(tmp_path, raw)
    enrichment = run["output"]["knowledge_graph_snapshots"][0]
    assert enrichment["graph_enrichment_status"] != "COMPLETE"
    assert set(enrichment["snapshot"]["missing_layers"]) >= {"TACTIC", "TECHNIQUE", "CAPEC"}
