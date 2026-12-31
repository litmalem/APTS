"""Stage 5.4 — CWE weakness wiring for CVE-less targets (WebGoat).

build_weakness_knowledge_items exists but was never wired; web_ui now merges its
output with the CVE path before the empty-check so a CVE-less target (WebGoat:
only "Java Servlet", no version/CPE) produces knowledge_items instead of being
stuck at AWAITING_CTI. Seeds are technology-gated, so non-Java targets stay
byte-identical (no weakness item emitted).

Hermetic: with_attack_chain=False keeps the builder offline (no VulnDesk I/O).
Full end-to-end run creation + status transition is covered on the Windows host
with the live service/DB.
"""
from __future__ import annotations

from pentest_subsystem import cti_hypothesis_adapter as adapter
from pentest_subsystem.knowledge_packs import weakness_seeds
from pentest_subsystem.knowledge_packs.owasp_webgoat import WEBGOAT_WEAKNESS_SEEDS
from pentest_subsystem.vulnerability_hypothesis import _normalize_knowledge_item

_WEBGOAT_RUN = {"output": {"technology_identifications": [{"technology": "Java Servlet"}],
                           "enumerated_assets": []}}
_JUICE_RUN = {"output": {"technology_identifications": [{"technology": "Angular"},
                                                        {"technology": "Express"}],
                         "enumerated_assets": []}}


def test_default_registry_is_generic_not_webgoat():
    # WS2: the default weakness registry is the target-agnostic generic catalog.
    # The per-target WebGoat pack is no longer the mechanism (kept for reference).
    seeds = weakness_seeds()
    ids = {s["knowledge_id"] for s in seeds}
    # v3 adds the target-agnostic SURFACE_CANDIDATE tier (weakness-candidate-*).
    assert ids and all(i.startswith(("weakness-generic-", "weakness-candidate-")) for i in ids)
    assert not ({s["knowledge_id"] for s in WEBGOAT_WEAKNESS_SEEDS} & ids)
    assert all(isinstance(s.get("match"), dict) and any(s["match"].values()) for s in seeds)


def test_webgoat_reference_pack_still_yields_items_when_passed_explicitly():
    # The reference pack remains usable when supplied directly (technology-gated,
    # not surface-gated): WebGoat confirms "Java Servlet".
    items = adapter.build_weakness_knowledge_items(_WEBGOAT_RUN, WEBGOAT_WEAKNESS_SEEDS,
                                                   with_attack_chain=False)
    assert items, "WebGoat (Java Servlet) must produce weakness knowledge_items"
    for item in items:
        assert item["knowledge_type"] == "WEAKNESS_PATTERN"
        assert "vulnerability_id" not in item  # CVE-less
        norm = _normalize_knowledge_item(item, 0)
        assert norm["knowledge_type"] == "WEAKNESS_PATTERN"
        assert norm["knowledge_sha256"]


def test_non_java_target_stays_byte_identical():
    # Juice Shop confirms Angular/Express, not Java Servlet -> all WebGoat seeds
    # skipped -> no weakness item added -> analyze path unchanged for this target.
    items = adapter.build_weakness_knowledge_items(_JUICE_RUN, WEBGOAT_WEAKNESS_SEEDS,
                                                   with_attack_chain=False)
    assert items == []


def test_weakness_items_are_deterministic():
    a = adapter.build_weakness_knowledge_items(_WEBGOAT_RUN, WEBGOAT_WEAKNESS_SEEDS, with_attack_chain=False)
    b = adapter.build_weakness_knowledge_items(_WEBGOAT_RUN, WEBGOAT_WEAKNESS_SEEDS, with_attack_chain=False)
    assert [x["content_sha256"] for x in a] == [x["content_sha256"] for x in b]
    assert [x["knowledge_id"] for x in a] == [x["knowledge_id"] for x in b]
