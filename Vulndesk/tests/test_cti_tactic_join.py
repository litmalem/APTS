"""Step 1 (BRON v2): backfill the TACTIC layer from ``attack_kill_chain_phases``.

The CTI ``AttackMappingService`` previously selected ``tactic_name`` but left it NULL
for CAPEC-derived mappings and never joined the kill-chain phase table. These tests
pin the deterministic join + backfill: a null tactic resolves to its display name and
``TA####`` id, a technique in several kill-chain phases emits one mapping per tactic,
and an unknown phase shortname is kept honestly (no fabricated TA id).

Pattern follows tests/test_mapping_service_integration.py (construct via ``__new__``,
mock the ``DbAdapter`` surface). No production DB writes.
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

from cti_services.attack_mapping_service import AttackMappingService, _resolve_tactic


class _PhaseDb:
    """Minimal DbAdapter surface returning canned kill-chain phase rows."""

    def __init__(self, phases):
        self._phases = phases
        self.calls = []

    def table_exists(self, name):
        return name in {"attack_kill_chain_phases", "attack_patterns"}

    def fetch_all(self, sql, params=None):
        self.calls.append((sql, params or {}))
        return [{"phase_name": p} for p in self._phases]


def _service(phases):
    service = AttackMappingService.__new__(AttackMappingService)
    service.db = _PhaseDb(phases)
    return service


class ResolveTacticTests(unittest.TestCase):
    def test_shortname_resolves_to_display_name_and_ta_id(self):
        self.assertEqual(
            _resolve_tactic("defense-evasion"),
            {"tactic_shortname": "defense-evasion", "tactic_name": "Defense Evasion", "tactic_id": "TA0005"},
        )

    def test_display_name_resolves_back_to_shortname_and_ta_id(self):
        self.assertEqual(
            _resolve_tactic("Initial Access"),
            {"tactic_shortname": "initial-access", "tactic_name": "Initial Access", "tactic_id": "TA0001"},
        )

    def test_unknown_phase_keeps_derived_display_and_no_fabricated_id(self):
        resolved = _resolve_tactic("defense-impairment")
        self.assertEqual(resolved["tactic_name"], "Defense Impairment")
        self.assertEqual(resolved["tactic_shortname"], "defense-impairment")
        self.assertIsNone(resolved["tactic_id"])

    def test_blank_is_none(self):
        self.assertIsNone(_resolve_tactic("  "))
        self.assertIsNone(_resolve_tactic(None))


class TacticJoinTests(unittest.TestCase):
    def test_join_reads_kill_chain_phases_with_stix_and_attack_id(self):
        service = _service(["execution"])
        tactics = service._tactics_for_technique("attack-pattern--abc", "T1059")
        self.assertEqual(tactics, [
            {"tactic_shortname": "execution", "tactic_name": "Execution", "tactic_id": "TA0002"}])
        sql, params = service.db.calls[0]
        self.assertIn("attack_kill_chain_phases", sql)
        self.assertIn("ap.id = akp.attack_pattern_id", sql)
        self.assertEqual(params, {"stix": "attack-pattern--abc", "attack_id": "T1059"})

    def test_no_identity_short_circuits_without_query(self):
        service = _service(["execution"])
        self.assertEqual(service._tactics_for_technique("", ""), [])
        self.assertEqual(service.db.calls, [])

    def test_backfill_emits_one_mapping_per_tactic(self):
        service = _service(["execution", "persistence", "privilege-escalation"])
        rows = service._backfill_tactics({"attack_id": "T1059", "attack_pattern_stix_id": "attack-pattern--abc"})
        self.assertEqual(len(rows), 3)
        self.assertEqual(
            {(r["tactic_name"], r["tactic_id"]) for r in rows},
            {("Execution", "TA0002"), ("Persistence", "TA0003"), ("Privilege Escalation", "TA0004")},
        )
        # Every emitted row keeps the technique identity it came from.
        self.assertTrue(all(r["attack_id"] == "T1059" for r in rows))

    def test_backfill_is_deterministic_and_dedupes_duplicate_phases(self):
        service = _service(["persistence", "execution", "persistence"])
        first = service._backfill_tactics({"attack_id": "T1059"})
        second = _service(["persistence", "execution", "persistence"])._backfill_tactics({"attack_id": "T1059"})
        self.assertEqual(first, second)
        self.assertEqual([r["tactic_shortname"] for r in first], ["persistence", "execution"])

    def test_present_tactic_is_normalized_in_place_without_expansion(self):
        service = _service([])
        rows = service._backfill_tactics({"attack_id": "T1190", "tactic_name": "initial-access"})
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["tactic_name"], "Initial Access")
        self.assertEqual(rows[0]["tactic_id"], "TA0001")
        self.assertEqual(rows[0]["tactic_shortname"], "initial-access")
        self.assertEqual(service.db.calls, [])  # no join needed when already populated

    def test_null_tactic_without_kill_chain_data_stays_null(self):
        service = _service([])  # join returns no rows -> fail-open
        rows = service._backfill_tactics({"attack_id": "T9999"})
        self.assertEqual(len(rows), 1)
        self.assertNotIn("tactic_id", rows[0])
        self.assertIsNone(rows[0].get("tactic_name"))


if __name__ == "__main__":
    unittest.main()
