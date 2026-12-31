"""Apply the Standing CTI scope migration (S1) to a governance SQLite database.

Idempotent and additive. Dry-run by default; pass --apply to change the file.
A byte-for-byte backup is written next to the database before any change.

    python scripts/apply_standing_cti_scope_migration.py --db data/governance.sqlite3          # dry run
    python scripts/apply_standing_cti_scope_migration.py --db data/governance.sqlite3 --apply  # apply
"""
from __future__ import annotations

import argparse
import shutil
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "sql" / "05_standing_cti_scope_sqlite.sql"
REQUIRED = ("binding_mode", "mission_id_prefix")


def existing_columns(conn: sqlite3.Connection) -> set[str]:
    return {row[1] for row in conn.execute('PRAGMA table_info("gov_scope_contracts")')}


def migration_statements() -> list[str]:
    body = "\n".join(line for line in MIGRATION.read_text(encoding="utf-8").splitlines()
                     if not line.lstrip().startswith("--"))
    return [s.strip() for s in body.split(";") if s.strip()]


def plan(path: Path) -> list[str]:
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as conn:
        columns = existing_columns(conn)
    if not columns:
        raise SystemExit("gov_scope_contracts not found; not a governance database")
    return [s for s in migration_statements() if not any(f'"{c}"' in s and c in columns for c in REQUIRED)]


def apply(path: Path) -> Path | None:
    pending = plan(path)
    if not pending:
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    backup = path.with_name(f"{path.stem}.before-standing-cti-{stamp}{path.suffix}")
    with closing(sqlite3.connect(path)) as src, closing(sqlite3.connect(backup)) as dst:
        src.backup(dst)
    with closing(sqlite3.connect(path, isolation_level=None)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            for statement in pending:
                conn.execute(statement)
            missing = set(REQUIRED) - existing_columns(conn)
            if missing:
                raise RuntimeError(f"columns still missing: {sorted(missing)}")
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    return backup


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    path = args.db.resolve()
    if not path.is_file():
        raise SystemExit(f"database not found: {path}")
    pending = plan(path)
    if not args.apply:
        print("pending statements:", len(pending))
        for statement in pending:
            print("  ", statement)
        return
    backup = apply(path)
    print("already migrated" if backup is None else f"migrated; backup: {backup}")


if __name__ == "__main__":
    main()
