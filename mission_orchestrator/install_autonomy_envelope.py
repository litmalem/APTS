#!/usr/bin/env python3
r"""Opsi A operator bridge — install a HUMAN-ISSUED GSS AL-025 grant into the local
autonomy-envelope handoff store so the exploitation dispatcher can see it.

This bridge NEVER issues, approves, or mints authorization. The authorization decision
stays where it belongs: a human issues an AL-025 authorization-level grant in GSS
(``aptsGS``, the authoritative plane, human-gated). You then hand that grant's JSON to
this bridge, which maps it to a *sealed*, orchestration-bound autonomy envelope
(``build_autonomy_envelope`` / ``verify_autonomy_envelope``) and writes it to the store
next to the mission DB. ``resolve_mission_envelope`` reads that store fail-closed.

No GSS import, no network, no secrets — just a verified mapping + install.

Obtain the grant JSON from GSS (human-issued), e.g. the console's authorization-level
grant, or a direct API call made with YOUR human governance token. The input may be the
raw grant object, or the GET-endpoint body ``{"authorization_level_grant": {...}}``.

    # Install a grant you issued in GSS, binding it to this orchestration:
    python install_autonomy_envelope.py \
        --orchestration-id paorch-396d2c41750b1afcc5fa583a7001d412cb457a60cff97439 \
        --grant-json grant.json

    # From stdin, asserting the mission it must be for:
    cat grant.json | python install_autonomy_envelope.py \
        --orchestration-id paorch-... --grant-json - \
        --expect-mission-id mission-gmo-85b07785-ff73-42ee-8a11-0b7f8c536777

    # Show what is currently installed for an orchestration (no write):
    python install_autonomy_envelope.py --orchestration-id paorch-... --show
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pentest_subsystem.gss_autonomy_client import grant_to_autonomy_envelope
from pentest_subsystem.autonomy_envelope_store import (
    read_active_envelope, write_sealed_envelope, store_dir)
from pentest_subsystem.orchestration.autonomy_envelope import (
    evaluate_dispatch_envelope, verify_autonomy_envelope, DISPOSITION_IN_ENVELOPE)
from datetime import datetime, timezone


class _Svc:
    """Minimal anchor so the store lands next to the live mission DB (same place :8790 reads)."""
    def __init__(self, mission_db: str):
        self.repository = type("R", (), {"sqlite_path": Path(mission_db)})()


def _load_grant(src: str) -> dict:
    raw = sys.stdin.read() if src == "-" else Path(src).read_text(encoding="utf-8")
    body = json.loads(raw)
    if not isinstance(body, dict):
        raise SystemExit("grant JSON must be an object")
    grant = body.get("authorization_level_grant", body)
    if not isinstance(grant, dict):
        raise SystemExit("could not locate the authorization_level_grant object")
    return grant


def _summary(env: dict) -> dict:
    now = datetime.now(timezone.utc)
    dec = evaluate_dispatch_envelope(env, capability_id="exploitation", now=now)
    return {
        "envelope_id": env.get("envelope_id"),
        "mission_id": env.get("mission_id"),
        "orchestration_id": env.get("orchestration_id"),
        "authorized_level": env.get("authorized_level"),
        "authorized_level_name": env.get("authorized_level_name"),
        "approver": env.get("approver"),
        "status": env.get("status"),
        "valid_from": env.get("valid_from"),
        "valid_until": env.get("valid_until"),
        "verifies": verify_autonomy_envelope(env),
        "exploitation_disposition_now": dec.get("disposition"),
        "exploitation_in_envelope_now": dec.get("disposition") == DISPOSITION_IN_ENVELOPE,
        "in_envelope_capabilities": env.get("in_envelope_capabilities"),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Install a human-issued GSS AL-025 grant into the autonomy-envelope store.")
    ap.add_argument("--orchestration-id", required=True)
    ap.add_argument("--grant-json", help="path to the grant JSON, or '-' for stdin")
    ap.add_argument("--mission-db", default="data/pentest_subsystem.db")
    ap.add_argument("--expect-mission-id", help="assert the grant is for this mission")
    ap.add_argument("--show", action="store_true", help="show the installed envelope (no write)")
    args = ap.parse_args()

    svc = _Svc(args.mission_db)

    if args.show:
        env = read_active_envelope(svc, args.orchestration_id)
        if env is None:
            print(json.dumps({"installed": False, "store_dir": str(store_dir(svc)),
                              "orchestration_id": args.orchestration_id}, indent=2))
            return 1
        print(json.dumps({"installed": True, "store_dir": str(store_dir(svc)),
                          "summary": _summary(env)}, indent=2))
        return 0

    if not args.grant_json:
        raise SystemExit("--grant-json is required (or use --show)")

    grant = _load_grant(args.grant_json)
    if args.expect_mission_id and str(grant.get("mission_id")) != args.expect_mission_id:
        raise SystemExit(f"grant mission_id {grant.get('mission_id')!r} != --expect-mission-id {args.expect_mission_id!r}")

    env = grant_to_autonomy_envelope(grant, args.orchestration_id)
    if env is None or not verify_autonomy_envelope(env):
        raise SystemExit("grant did not map to a verifiable autonomy envelope (check the grant shape / fields)")

    path = write_sealed_envelope(svc, env)
    print(json.dumps({"installed": True, "path": str(path),
                      "store_dir": str(store_dir(svc)), "summary": _summary(env)}, indent=2))
    print("\nThe exploitation dispatcher will pick this up on the next execute()/workspace() "
          "for this orchestration. It does NOT auto-run L3 actions: fuzzing/mutation legs "
          "still mint a per-action human L3 card.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
