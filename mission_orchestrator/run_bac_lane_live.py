#!/usr/bin/env python3
r"""WS-BAC-LANE (B8) — operator PREP + summary for the BAC Lane (DMI-AT), manual.

This runner PREPARES and PRINTS. It never contacts a target, never runs the
gateway, never mints a token, and NEVER stores a credential in a file. All
actuation stays in the web panel (``/pentest/bac/``) and the gateway, behind the
mission's autonomy envelope and the per-action L3 cards at ``/pentest/l3-approvals/``.

What it does (read-only):
  * resolves a mission orchestration and its target + enumeration surface;
  * evaluates DMI-AT applicability (Rancangan §7.1) and the Lane status (§7.2);
  * lists the APPROVED test identities already in the vault-backed sidecar
    (secret-free) and estimates the candidate matrix (dry-run, zero I/O);
  * prints the exact operator checklist per target.

Credentials are added by a human in the panel (write-only fields -> vault); this
script has no flag to accept a password. Run it from ``mission_orchestrator/``:

    python run_bac_lane_live.py --orchestration-id paorch-...
    python run_bac_lane_live.py --mission-id <fragment> --target-origin http://127.0.0.1:3000

See README_STAGE7_BAC_LANE.md for the full per-target walkthrough.
"""
from __future__ import annotations

import argparse
import os
import sys

# Keep this launcher from shadowing the package when PYTHONPATH is inherited
# (see memory: run-launcher-pythonpath-shadowing). Prefer the repo root on sys.path.
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE in sys.path:
    sys.path.remove(_HERE)
sys.path.insert(0, _HERE)


def _resolve_orchestration_id(service, fragment: str) -> str:
    from pentest_subsystem.online_exploitation_runtime import load_mission_loop_inputs  # noqa: F401
    # Reuse the same resolver shape as the other mission runners when available.
    for getter in ("list_orchestrations", "list_orchestration_ids"):
        fn = getattr(service, getter, None)
        if callable(fn):
            for row in fn():
                oid = row.get("orchestration_id") if isinstance(row, dict) else row
                if oid and fragment in str(oid):
                    return oid
    raise SystemExit(f"could not resolve an orchestration from fragment {fragment!r}; "
                     "pass --orchestration-id explicitly")


def main() -> int:
    ap = argparse.ArgumentParser(description="BAC Lane (DMI-AT) operator prep — read-only, no actuation")
    ap.add_argument("--orchestration-id", help="target orchestration (paorch-...)")
    ap.add_argument("--mission-id", help="resolve the orchestration from this mission fragment")
    ap.add_argument("--target-origin", help="override the target origin shown in the checklist "
                    "(binding/plan target is kept; must be loopback for actuation)")
    args = ap.parse_args()
    if bool(args.orchestration_id) == bool(args.mission_id):
        raise SystemExit("supply exactly one of --orchestration-id or --mission-id")

    from pentest_subsystem.agentic_pentest_acceptance_service import AgenticPentestAcceptanceService
    from pentest_subsystem import bac_lane_service as bl
    from pentest_subsystem import authz_matrix_service as ams
    from pentest_subsystem.authz_credential_vault import default_vault
    from pentest_subsystem.authz_identity_repository import (
        AuthzIdentityRepository, authz_identity_sidecar_path_for)
    from pentest_subsystem.authz_identity_service import AuthzIdentityService
    from pentest_subsystem.online_exploitation_runtime import load_mission_loop_inputs

    service = AgenticPentestAcceptanceService()
    oid = args.orchestration_id or _resolve_orchestration_id(service, args.mission_id)
    inputs = load_mission_loop_inputs(service, oid)
    mission_id = inputs.get("mission_id")
    enum_output = inputs.get("enum_output") or {}
    plan_origin = str((inputs.get("target") or {}).get("target_value") or "")
    origin = (args.target_origin or plan_origin).rstrip("/")

    vh_output = {}
    getter = getattr(service, "get_orchestration_vulnerability_hypothesis_run", None)
    if callable(getter):
        try:
            vh_output = (getter(oid) or {}).get("output") or {}
        except Exception:  # noqa: BLE001
            vh_output = {}

    applicability = bl.evaluate_applicability(vh_output, enum_output)
    mission_db = service.repository.sqlite_path
    isvc = AuthzIdentityService(AuthzIdentityRepository(authz_identity_sidecar_path_for(mission_db)))
    approved = isvc.approved_identities(origin) if origin else []
    status = bl.lane_status(applicability, approved_count=len(approved), envelope_in=False)
    dry = ams.dry_run_matrix(
        enum_output, approved,
        [(a["identity_id"], b["identity_id"], "BOLA") for a in approved for b in approved if a is not b])

    print("=" * 72)
    print("BAC Lane (DMI-AT) — operator prep  [read-only; no target I/O here]")
    print("=" * 72)
    print(f"orchestration     : {oid}")
    print(f"mission           : {mission_id}")
    print(f"plan target       : {plan_origin or '(none)'}")
    print(f"checklist origin  : {origin or '(set --target-origin)'}")
    print(f"vault available   : {default_vault().available()}")
    print(f"applicable        : {applicability['applicable']}  signals={[s['kind'] for s in applicability['signals']]}")
    print(f"APPROVED identities: {len(approved)}  -> {[i.get('label') for i in approved]}")
    print(f"lane status       : {status}")
    print(f"dry-run matrix    : {dry['estimated_requests']} candidate(s), target_io_performed={dry['target_io_performed']}")
    print("-" * 72)
    print("Operator steps (per target: Juice :3000, DVWA, DVNA, WebGoat):")
    print("  1. Open /pentest/bac/ and select this orchestration + target origin (loopback).")
    print("  2. Add >=2 test identities (lab accounts only). Secret fields are write-only.")
    print("  3. 'Ajukan persetujuan', then APPROVE each at /pentest/l3-approvals/.")
    print("  4. 'Uji login' to confirm each identity authenticates (principal digest only).")
    print("  5. 'Minta izin & jalankan (baca)' -> approve the campaign card -> READ tier (V1-V5).")
    print("  6. (optional) select non-GET candidates -> 'request-write' -> approve per-action")
    print("     -> WRITE tier (V6 + verified rollback). Origin is locked vs the Online Loop.")
    print("-" * 72)
    print("Expected (live, informational): >=1 CONFIRMED per target; DVWA 'impossible' and")
    print("WebGoat 'users-admin-fix' -> REFUTED; for Juice, /api/Challenges is a corroborator,")
    print("not the mechanism. authorization_minted stays False throughout.")
    print("=" * 72)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
