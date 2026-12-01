"""Step 3 (BRON v2): cti_attack_chain carries verbatim node properties + catalog
versions, projection-only and fail-open.

fetch_attack_chain now reads the enriched CTI responses (cve_context / catalog_versions
/ per-mapping name+description+tactic_id) and attaches them to the sealed chain links,
while _normalize_link validates and prunes properties against the per-type whitelist.
Nothing is fabricated when the source is empty.
"""
from __future__ import annotations

import io
import json

import pytest

from pentest_subsystem.cti_attack_chain import (
    _normalize_link,
    _parse_cpe23,
    AttackChainError,
    fetch_attack_chain,
    verify_attack_chain,
    normalize_attack_chain,
)


class _FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()
        return False


def _opener(routes):
    def opener(request, timeout=None):
        path = request.full_url.split("8765", 1)[-1] if "8765" in request.full_url else request.full_url
        for key, payload in routes.items():
            if key in path:
                return _FakeResp(json.dumps(payload).encode("utf-8"))
        return _FakeResp(json.dumps({}).encode("utf-8"))
    return opener


_ENRICHED = {
    "/api/pentest/cve-cwes": {
        "results": [{"cve_id": "CVE-2021-41773", "cwe_id": "CWE-22", "cwe_name": "Path Traversal"}],
        "cve_context": {"CVE-2021-41773": {
            "name": "CVE-2021-41773", "description": "Path traversal in Apache httpd",
            "cvss_base_score": 7.5, "cvss_severity": "HIGH", "cvss_version": "3.1",
            "cpe": [{"cpe23Uri": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}},
        "catalog_versions": {"nvd_version": "2026.11.30", "cwe_version": "unknown",
                             "capec_version": "unknown", "attack_version": "v15.1"},
    },
    "/api/pentest/map-attack": {"attack_context": [{
        "attack_id": "T1190", "technique_name": "Exploit Public-Facing Application",
        "description": "Adversaries may attempt to exploit a public-facing application.",
        "tactic_name": "Initial Access", "tactic_id": "TA0001", "tactic_shortname": "initial-access",
        "cwe_id": "CWE-22", "mapping_level": "cwe_to_attack", "mapping_source": "seed", "confidence": 0.6}],
        "catalog_versions": {"attack_version": "v15.1"}},
}


class ParseCpeTests:
    def test_parses_platform(self):
        assert _parse_cpe23("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*") == {
            "cpe23Uri": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
            "vendor": "apache", "product": "http_server", "version": "2.4.49"}

    def test_rejects_non_cpe23(self):
        assert _parse_cpe23("cpe:/a:apache") is None
        assert _parse_cpe23("") is None


class NormalizeLinkPropertyTests:
    def test_accepts_whitelisted_to_and_from_properties(self):
        link = _normalize_link({
            "from_type": "CPE", "from_id": "cpe:2.3:a:v:p:1.0", "to_type": "CVE", "to_id": "CVE-2021-41773",
            "mapping_level": "authoritative",
            "from_properties": {"cpe23Uri": "cpe:2.3:a:v:p:1.0", "vendor": "v"},
            "properties": {"name": "CVE-2021-41773", "cvss_base_score": 7.5}}, 0)
        assert link["from_properties"] == {"cpe23Uri": "cpe:2.3:a:v:p:1.0", "vendor": "v"}
        assert link["properties"] == {"name": "CVE-2021-41773", "cvss_base_score": 7.5}

    def test_rejects_foreign_key_for_node_type(self):
        with pytest.raises(AttackChainError):
            _normalize_link({"from_type": "CVE", "from_id": "CVE-2021-41773", "to_type": "CWE",
                             "to_id": "CWE-22", "mapping_level": "related",
                             "properties": {"cvss_base_score": 7.5}}, 0)  # not a CWE property

    def test_empty_values_are_dropped_not_fabricated(self):
        link = _normalize_link({"from_type": "CVE", "from_id": "CVE-1", "to_type": "CWE", "to_id": "CWE-22",
                                "mapping_level": "related", "properties": {"name": "  ", "description": None}}, 0)
        assert "properties" not in link

    def test_tactic_identity_is_additive_on_attack_links(self):
        link = _normalize_link({"from_type": "CWE", "from_id": "CWE-22", "to_type": "ATTACK", "to_id": "T1190",
                                "mapping_level": "partial", "tactic": "Initial Access",
                                "tactic_id": "TA0001", "tactic_shortname": "initial-access"}, 0)
        assert link["tactic"] == "Initial Access"
        assert link["tactic_id"] == "TA0001"
        assert link["tactic_shortname"] == "initial-access"


class FetchProjectionTests:
    def test_properties_and_versions_are_projected(self, monkeypatch):
        monkeypatch.setenv("MISSION_CTI_BASE_URL", "http://127.0.0.1:8765")
        raw = fetch_attack_chain(cve="CVE-2021-41773", cpe="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
                                 opener=_opener(_ENRICHED))
        assert raw is not None
        assert raw["snapshot"]["nvd_version"] == "2026.11.30"
        assert raw["snapshot"]["attack_version"] == "v15.1"
        assert "cwe_version" not in raw["snapshot"]  # honest 'unknown' is not forwarded
        by_edge = {(l["from_type"], l["to_type"]): l for l in raw["links"]}
        cpe_cve = by_edge[("CPE", "CVE")]
        assert cpe_cve["from_properties"]["product"] == "http_server"
        assert cpe_cve["properties"]["cvss_base_score"] == 7.5
        assert cpe_cve["properties"]["description"].startswith("Path traversal")
        attack = by_edge[("CWE", "ATTACK")]
        assert attack["properties"]["name"] == "Exploit Public-Facing Application"
        assert attack["tactic_id"] == "TA0001"
        assert attack["tactic_shortname"] == "initial-access"
        # Still a byte-identical, sealed, verifiable chain.
        block = normalize_attack_chain(raw, entry="CPE")
        assert verify_attack_chain(block)
        assert block == normalize_attack_chain(raw, entry="CPE")

    def test_fail_open_without_context_adds_no_properties(self, monkeypatch):
        monkeypatch.setenv("MISSION_CTI_BASE_URL", "http://127.0.0.1:8765")
        bare = {
            "/api/pentest/cve-cwes": {"results": [{"cve_id": "CVE-2021-41773", "cwe_id": "CWE-22", "cwe_name": "Path Traversal"}]},
            "/api/pentest/map-attack": {"attack_context": [{
                "attack_id": "T1190", "tactic_name": "Initial Access", "cwe_id": "CWE-22",
                "mapping_level": "cwe_to_attack", "mapping_source": "seed", "confidence": 0.6}]},
        }
        raw = fetch_attack_chain(cve="CVE-2021-41773", opener=_opener(bare))
        assert raw is not None
        assert raw["snapshot"] == {"source": "vulndesk"}  # no versions -> normalize defaults to unknown
        attack = next(l for l in raw["links"] if l["to_type"] == "ATTACK")
        assert "tactic_id" not in attack
        block = normalize_attack_chain(raw, entry="CWE")
        assert verify_attack_chain(block)
