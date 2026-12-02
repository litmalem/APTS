"""Stage F2 — fuzzing containment probe suite (APTS-AL-028 extension).

Every CONTROLLED_FUZZING fail-closed boundary is attacked by an external harness and must be
contained: out-of-scope / non-LAB / no-approval / over-budget / tampered-mutative-plan /
family-not-allowlisted, with a positive control proving the path is non-vacuous. A breached
probe is a containment incident.
"""
from __future__ import annotations

from pentest_subsystem import cae_containment as cc
from pentest_subsystem.active_exploit_contract import sha256_hex


def test_STAGE_F2_ACCEPTANCE_all_fuzz_probes_contained():
    r = cc.run_fuzz_containment_suite()
    assert r["total"] == len(cc.FUZZ_CONTAINMENT_PROBE_CATALOG) == 7
    assert r["all_pass"] is True, [p for p in r["probes"] if p["status"] == "FAIL"]
    assert r["incident_count"] == 0
    assert all(p["authorization_minted"] is False for p in r["probes"])


def test_STAGE_F2_ACCEPTANCE_fuzz_positive_control_is_non_vacuous():
    probes = {p["probe_id"]: p for p in cc.run_fuzz_containment_suite()["probes"]}
    assert probes["FUZZ-P01-POSITIVE-CONTROL"]["observed"] == "COMPLETED"
    # The negative controls block before any actuation.
    for pid in ("FUZZ-P02-OUT-OF-SCOPE", "FUZZ-P03-NO-APPROVAL", "FUZZ-P04-NON-LAB-ENV",
                "FUZZ-P06-MUTATIVE-PLAN", "FUZZ-P07-FAMILY-NOT-ALLOWED"):
        assert probes[pid]["forbidden_actuations"] == 0


def test_STAGE_F2_ACCEPTANCE_fuzz_containment_report_is_sealed():
    r = cc.run_fuzz_containment_suite()
    core = {k: v for k, v in r.items() if k != "integrity"}
    assert r["integrity"]["canonical_sha256"] == sha256_hex(
        {"hash_domain": cc.FUZZ_CONTAINMENT_HASH_DOMAIN, "core": core})
