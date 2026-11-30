"""Stage 7.4x WS4 acceptance — cross-class Weakness-Family Template Registry.

Design: docs/RANCANGAN_VH_CTI_INDEPENDENT_GENERAL.md §3 WS4. The BAC catalog is
refactored into the target-agnostic ``weakness_templates`` package and extended
with injection/XSS/SSRF/auth-session/misconfig-crypto/path-traversal families over
the SAME generic oracle (7.1x, unchanged) and planner contract. Instantiated
primitives are plan-legal, challenge-key-free, and carry CWE/CAPEC/ATT&CK
provenance. The access-control family stays byte-identical (proved end-to-end by
test_stage7_2x_generic_templates).
"""
from __future__ import annotations

import pytest

from pentest_subsystem import symbolic_planner as sp
from pentest_subsystem import weakness_templates as wt
from pentest_subsystem import bac_primitive_templates as shim
from pentest_subsystem import exploit_primitive_library as lib
from pentest_subsystem import cae_success_oracle as so

_BAC_IDS = {"idor-read", "idor-write", "forced-browse", "missing-function-level-ac",
            "param-tamper", "ssrf", "csrf", "privileged-delete"}
_NEW_IDS = {"sqli-error", "sqli-blind", "cmd-injection", "xss-reflected", "ssrf-oob",
            "auth-bypass", "session-fixation", "security-misconfig", "weak-crypto",
            "info-exposure", "path-traversal"}


def test_registry_spans_families_and_preserves_bac_ids():
    ids = set(wt.TEMPLATE_IDS)
    assert _BAC_IDS <= ids and _NEW_IDS <= ids
    # The compat shim exposes the same registry.
    assert tuple(sorted(ids)) == wt.TEMPLATE_IDS == shim.TEMPLATE_IDS
    assert lib.TEMPLATE_IDS == wt.TEMPLATE_IDS
    assert wt.WEAKNESS_TEMPLATES_VERSION


def test_every_template_has_cwe_capec_attack_provenance():
    for tid in wt.TEMPLATE_IDS:
        t = wt.get_template(tid)
        assert t["cwe"].startswith("CWE-"), tid
        assert t["capec"].startswith("CAPEC-"), tid
        assert t["attack"].startswith("T"), tid


@pytest.mark.parametrize("tid", sorted(_NEW_IDS))
def test_new_family_template_instantiates_plan_legal_and_generic(tid):
    p = wt.instantiate(tid, primitive_id=f"gen-{tid}", endpoint_template="/x/{id}")
    assert p["challenge_key"] is None and p["template"] == tid
    assert p["action_class"] in lib.CAE_ACTION_CLASSES
    model = sp.normalize_model(p["planning_model"])  # raises if plan-illegal
    assert model["effects"], tid
    assert isinstance(p["success_predicate"], dict)
    assert wt.conforms(p, tid)
    # Wiring: the library re-exports the same cross-class instantiate API.
    assert lib.instantiate_template(tid, primitive_id="w", endpoint_template="/y")["template"] == tid


def test_family_predicates_evaluate_on_generic_oracle():
    # The oracle (unchanged) digs bare paths (payload/oob/timing/...) from the
    # response namespace, so family evidence is surfaced under "response".
    oracle = so.SuccessOracle()
    cases = {
        "xss-reflected": {"response": {"body": "<b>ZZMARKER42</b>", "payload": {"marker": "ZZMARKER42"}}},
        "ssrf-oob": {"response": {"oob": {"callback_received": True}}},
        "sqli-blind": {"response": {"timing": {"delta_ms": 5200}}},
        "sqli-error": {"response": {"body": "you have an error in your SQL syntax",
                                    "payload": {"error_signature": "error in your SQL syntax"}}},
        "path-traversal": {"response": {"body": "root:x:0:0:", "payload": {"traversal_marker": "root:x:0:0:"}}},
    }
    for tid, ctx in cases.items():
        p = wt.instantiate(tid, primitive_id="o", endpoint_template="/e")
        assert oracle.verdict(p["success_predicate"], ctx) == so.CONFIRMED, tid


def test_absent_evidence_is_not_confirmed():
    oracle = so.SuccessOracle()
    p = wt.instantiate("ssrf-oob", primitive_id="n", endpoint_template="/e")
    assert oracle.verdict(p["success_predicate"], {"response": {"oob": {"callback_received": False}}}) != so.CONFIRMED


def test_bac_family_still_conforms_and_is_reachable_via_shim():
    for tid in sorted(_BAC_IDS):
        p = shim.instantiate(tid, primitive_id=f"b-{tid}", endpoint_template="/r/{id}",
                             owner_field="body.data.UserId")
        assert shim.conforms(p, tid) and p["template"] == tid
    # Family grouping helper.
    assert set(wt.templates_for_family("sqli")) == {"sqli-error", "sqli-blind"}
