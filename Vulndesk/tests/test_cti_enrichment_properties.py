"""Step 2 (BRON v2): verbatim node properties + catalog versions in the CTI
enrichment responses (/api/pentest/cve-cwes and /api/pentest/map-attack).

These responses previously returned only (cve_id, cwe_id, cwe_name) and the raw
attack mappings, so the Stage 5.4 projection had no CVSS/CPE/name/description to
attach to BRON nodes and no catalog versions to reach COMPLETE. The facade now adds
a per-CVE ``cve_context`` block, a CPE platform tail, and a ``catalog_versions`` block.
Read-only, loopback-only, fail-open (no DB -> honest 'unknown'/empty).
"""
import types
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
package = types.ModuleType("cti_services")
package.__path__ = [str(ROOT / "cti_services"), r"D:\APTS\Vulndesk\cti_services"]
sys.modules.setdefault("cti_services", package)

from cti_services.vulnerability_context_service import VulnerabilityContextService


class _FakeDb:
    """Routes fetch_all by a marker substring in the SQL."""

    def __init__(self, tables, routes):
        self._tables = set(tables)
        self._routes = routes

    def table_exists(self, name):
        return name in self._tables

    def fetch_all(self, sql, params=None):
        for marker, rows in self._routes.items():
            if marker in sql:
                return rows
        return []


def _facade(db=None):
    service = VulnerabilityContextService.__new__(VulnerabilityContextService)
    if db is not None:
        service.db = db
    return service


class ParseCpeTests(unittest.TestCase):
    def test_parses_vendor_product_version(self):
        self.assertEqual(
            VulnerabilityContextService._parse_cpe23("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"),
            {"cpe23Uri": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
             "vendor": "apache", "product": "http_server", "version": "2.4.49"},
        )

    def test_wildcards_become_empty(self):
        parsed = VulnerabilityContextService._parse_cpe23("cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*")
        self.assertEqual(parsed["version"], "")

    def test_rejects_non_cpe23(self):
        self.assertIsNone(VulnerabilityContextService._parse_cpe23("cpe:/a:apache:http_server"))
        self.assertIsNone(VulnerabilityContextService._parse_cpe23(""))


class CatalogVersionTests(unittest.TestCase):
    def test_resolves_from_source_state_watermarks(self):
        db = _FakeDb(["cti_source_state"], {"cti_source_state": [
            {"source_id": "nvd-cve", "watermark_value": "2026.11.30"},
            {"source_id": "mitre-attack", "watermark_value": "v15.1"},
        ]})
        versions = _facade(db)._catalog_versions()
        self.assertEqual(versions["nvd_version"], "2026.11.30")
        self.assertEqual(versions["attack_version"], "v15.1")
        # No CWE/CAPEC source -> honest unknown, never fabricated.
        self.assertEqual(versions["cwe_version"], "unknown")
        self.assertEqual(versions["capec_version"], "unknown")

    def test_missing_db_is_all_unknown(self):
        versions = _facade()._catalog_versions()
        self.assertEqual(set(versions.values()), {"unknown"})
        self.assertEqual(sorted(versions), ["attack_version", "capec_version", "cwe_version", "nvd_version"])


class CveContextTests(unittest.TestCase):
    def _db(self):
        return _FakeDb(["vulnerabilities", "cpe_matches"], {
            "FROM vulnerabilities WHERE cve_id": [
                {"cve_id": "CVE-2021-41773", "description_text": "Path traversal in Apache",
                 "preferred_base_score": "7.5", "preferred_base_severity": "HIGH",
                 "preferred_cvss_version": "3.1"},
            ],
            "JOIN cpe_matches": [
                {"cve_id": "CVE-2021-41773", "criteria_uri": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"},
                {"cve_id": "CVE-2021-41773", "criteria_uri": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"},
                {"cve_id": "CVE-2021-41773", "criteria_uri": "bogus"},
            ],
        })

    def test_verbatim_cvss_and_cpe(self):
        context = _facade(self._db())._cve_context(["CVE-2021-41773"])
        entry = context["CVE-2021-41773"]
        self.assertEqual(entry["cvss_base_score"], 7.5)
        self.assertEqual(entry["cvss_severity"], "HIGH")
        self.assertEqual(entry["cvss_version"], "3.1")
        self.assertEqual(entry["description"], "Path traversal in Apache")
        # Duplicate CPE deduped, unparseable one dropped (fail-open).
        self.assertEqual(len(entry["cpe"]), 1)
        self.assertEqual(entry["cpe"][0]["product"], "http_server")

    def test_missing_db_is_empty(self):
        self.assertEqual(_facade()._cve_context(["CVE-2021-41773"]), {})


class ResponseShapeTests(unittest.TestCase):
    def test_cve_cwes_includes_context_and_versions(self):
        db = _FakeDb(["vulnerabilities", "vulnerability_cwes", "cwe_catalog", "cti_source_state", "cpe_matches"], {
            "JOIN cwe_catalog": [{"cve_id": "CVE-2021-41773", "cwe_id": "CWE-22", "cwe_name": "Path Traversal"}],
            "FROM vulnerabilities WHERE cve_id": [
                {"cve_id": "CVE-2021-41773", "description_text": "x", "preferred_base_score": "7.5",
                 "preferred_base_severity": "HIGH", "preferred_cvss_version": "3.1"}],
            "cti_source_state": [{"source_id": "nvd-cve", "watermark_value": "2026.11.30"}],
            "JOIN cpe_matches": [],
        })
        result = _facade(db).cve_cwes({"cve_ids": ["CVE-2021-41773"]})
        self.assertIn("cve_context", result)
        self.assertIn("CVE-2021-41773", result["cve_context"])
        self.assertEqual(result["catalog_versions"]["nvd_version"], "2026.11.30")
        # Legacy field preserved for back-compat.
        self.assertEqual(result["results"][0]["cwe_id"], "CWE-22")

    def test_map_attack_includes_catalog_versions(self):
        service = _facade(_FakeDb(["cti_source_state"], {
            "cti_source_state": [{"source_id": "mitre-attack", "watermark_value": "v15.1"}]}))
        service.attack_mapper = MagicMock()
        service.attack_mapper.map_vulnerability.return_value = [{"attack_id": "T1190", "tactic_id": "TA0001"}]
        service.threat_context = MagicMock()
        result = service.map_attack({"candidate": {"cve_id": "CVE-2021-41773"}, "include_threat_context": False})
        self.assertEqual(result["attack_context"], [{"attack_id": "T1190", "tactic_id": "TA0001"}])
        self.assertEqual(result["catalog_versions"]["attack_version"], "v15.1")


if __name__ == "__main__":
    unittest.main()
