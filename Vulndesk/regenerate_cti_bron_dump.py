"""Full CTI/BRON catalog dump regeneration (CTI M5, §13 item 5) — for reproducibility.

Exports the CTI subsystem's catalog tables (the BRON standard layers: ``capec_*``, ``cti_*``,
``attack_*``, ``cwe_*``, ``cpe_*``, ``nvd_*``) to a deterministic on-disk dump plus a
``manifest.json`` whose per-table and overall SHA-256 digests pin the catalog snapshot, so
a run that consumed a given catalog can be reproduced and audited later.

Properties (match the subsystem invariants):
  * READ-ONLY. Issues only ``SELECT`` against tables the SQLAlchemy inspector reports; never
    writes, alters or drops anything. Table names come from DB metadata (not user input) and
    are additionally validated against ``^[A-Za-z0-9_]+$``.
  * DETERMINISTIC. No wall-clock or randomness enters any hash: rows are canonicalized
    (sorted keys, ``default=str`` for bytes/Decimal/datetime) and sorted by their canonical
    text, tables are processed in sorted order, and the overall digest is a hash of the
    sorted ``<table>:<sha256>`` lines. ``generated_at`` is recorded OUTSIDE every hash, for
    humans only, so re-running against an unchanged DB yields an identical ``content_sha256``.
  * FAIL-CLOSED / DB-GATED. Reuses the project's own DB config (``config.Config`` via
    ``db.engine``); if the database is unreachable it prints a clear message and exits
    non-zero rather than emitting a partial or fabricated dump.

Usage (run from the Vulndesk package directory, against a populated CTI DB):
    py -3.13 regenerate_cti_bron_dump.py --list              # dry: list tables, no rows read
    py -3.13 regenerate_cti_bron_dump.py --out cti_bron_dump # write the dump + manifest
    py -3.13 regenerate_cti_bron_dump.py --prefixes capec_,cti_
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

# Default BRON-standard catalog layer prefixes. §13 highlights capec_* and cti_*; the full
# chain (CPE->CVE->CWE->CAPEC->ATT&CK) and NVD source tables are included for a complete,
# reproducible snapshot. Override with --prefixes.
DEFAULT_PREFIXES = ("attack_", "capec_", "cwe_", "cpe_", "nvd_", "cti_")

# The ``cti_`` prefix spans both the reproducible CATALOG/knowledge tables and VOLATILE
# operational tables (audit, events, agent/mission state) that a live subsystem rewrites
# continuously. Including the volatile tables makes the dump non-reproducible (two runs a
# second apart differ), so they are excluded by default and the catalog-only dump is
# deterministic. Pass --include-volatile to capture a full operational snapshot instead.
CTI_VOLATILE_TABLES = frozenset({
    "cti_action_proposals", "cti_asset_profiles", "cti_attack_paths", "cti_audit_log",
    "cti_beliefs", "cti_component_registry", "cti_cpe_resolution_claims", "cti_decision_traces",
    "cti_enrichment_requirements", "cti_event_deliveries", "cti_events", "cti_intentions",
    "cti_missions", "cti_normalized_objects", "cti_pip_artifacts", "cti_pip_validation_results",
    "cti_plans", "cti_policy_decision_revocations", "cti_priority_portfolios",
    "cti_provenance_records", "cti_raw_artifacts", "cti_source_monitor_state",
    "cti_source_registry", "cti_source_state",
})

DUMP_SCHEMA_VERSION = "apts-cti-bron-catalog-dump-v1"
_TABLE_NAME_RE = re.compile(r"^[A-Za-z0-9_]+$")


def _canonical(obj) -> str:
    """Deterministic JSON text: sorted keys, compact, stable rendering of non-JSON scalars
    (bytes/Decimal/datetime) via str(). Pure; no wall-clock."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _row_to_jsonable(mapping) -> dict:
    out = {}
    for key, value in dict(mapping).items():
        if isinstance(value, (bytes, bytearray)):
            out[str(key)] = {"__bytes_sha256__": hashlib.sha256(bytes(value)).hexdigest(), "__len__": len(value)}
        else:
            out[str(key)] = value
    return out


def _matching_tables(all_tables, prefixes, *, include_volatile=False):
    picked = []
    for name in all_tables:
        if not _TABLE_NAME_RE.match(name):
            continue
        if not any(name.startswith(p) for p in prefixes):
            continue
        if not include_volatile and name in CTI_VOLATILE_TABLES:
            continue
        picked.append(name)
    return sorted(picked)


def _dump_table(conn, text_sql, table: str) -> tuple[list[dict], str]:
    """Return (sorted jsonable rows, sha256 of their canonical text). Read-only SELECT."""
    result = conn.execute(text_sql(f"SELECT * FROM {table}"))  # table validated by regex + from metadata
    rows = [_row_to_jsonable(m) for m in result.mappings()]
    rows.sort(key=_canonical)  # order-independent, deterministic regardless of DB row order
    return rows, _sha256_text(_canonical(rows))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Regenerate the CTI/BRON catalog dump (read-only).")
    parser.add_argument("--out", default="cti_bron_dump", help="output directory (created if absent)")
    parser.add_argument("--prefixes", default=",".join(DEFAULT_PREFIXES),
                        help="comma-separated table-name prefixes to include")
    parser.add_argument("--list", action="store_true", dest="list_only",
                        help="only list the tables that would be dumped (no rows read, no files written)")
    parser.add_argument("--include-volatile", action="store_true", dest="include_volatile",
                        help="also dump the volatile CTI operational tables (non-reproducible full snapshot)")
    args = parser.parse_args(argv)

    prefixes = tuple(p.strip() for p in args.prefixes.split(",") if p.strip())
    if not prefixes:
        print("ERROR: no prefixes given", file=sys.stderr)
        return 2

    # DB-gated: reuse the project's own engine/config; fail closed if unreachable.
    try:
        from sqlalchemy import inspect as sa_inspect, text as sa_text
        from sqlalchemy.exc import SQLAlchemyError
        from db import engine
    except Exception as exc:  # import-time config/driver problems
        print(f"ERROR: cannot load the CTI DB layer (run from the Vulndesk package dir): {exc}", file=sys.stderr)
        return 3

    try:
        with engine.connect() as conn:
            all_tables = sa_inspect(engine).get_table_names()
            tables = _matching_tables(all_tables, prefixes, include_volatile=args.include_volatile)
            if not tables:
                print(f"No tables matched prefixes {prefixes}. Available: {len(all_tables)} tables.", file=sys.stderr)
                return 4
            if args.list_only:
                print(f"{len(tables)} table(s) match {prefixes}:")
                for name in tables:
                    print(f"  {name}")
                return 0

            os.makedirs(args.out, exist_ok=True)
            per_table = {}
            for name in tables:
                rows, digest = _dump_table(conn, sa_text, name)
                with open(os.path.join(args.out, f"{name}.json"), "w", encoding="utf-8") as fh:
                    fh.write(_canonical(rows))
                per_table[name] = {"row_count": len(rows), "sha256": digest}
                print(f"  dumped {name}: {len(rows)} rows  {digest[:16]}")
    except SQLAlchemyError as exc:
        print(f"ERROR: CTI database is unreachable or query failed; no dump written: {exc}", file=sys.stderr)
        return 5

    # Overall content digest: pure function of the per-table digests (no wall-clock).
    overall = _sha256_text("\n".join(f"{t}:{per_table[t]['sha256']}" for t in sorted(per_table)))
    manifest = {
        "schema_version": DUMP_SCHEMA_VERSION,
        "prefixes": list(prefixes),
        "include_volatile": bool(args.include_volatile),
        "tables": per_table,
        "content_sha256": overall,
        "generated_at": datetime.now(timezone.utc).isoformat(),  # OUTSIDE every hash; humans only
    }
    with open(os.path.join(args.out, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
    print(f"OK: {len(per_table)} table(s) -> {args.out}  content_sha256={overall}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
