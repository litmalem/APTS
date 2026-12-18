"""Backup-stage tests: batched/streamed dump + selection-scoped prepare.

These cover the fix for the 180s reset timeout, where the Vulndesk backup dumped
every operational table row-by-row. They use isolated in-memory SQLite fixtures
and a minimal mogrify shim; they never touch a live MySQL database.
"""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import reset_vulndesk as reset


# --- Fake MySQL driver cursor backed by SQLite, enough for _backup() ---------

class _FakeCursor:
    def __init__(self, db):
        self.db = db
        self._cur = None
        self.description = None
        self._mode = None
        self._ddl = None

    def execute(self, sql):
        if sql.startswith("SHOW CREATE TABLE"):
            name = sql.split("`")[1]
            self._ddl = "CREATE TABLE `%s` (id INTEGER, value TEXT)" % name
            self._mode = "ddl"
        else:
            self._cur = self.db.execute(sql)
            self.description = self._cur.description
            self._mode = "rows"

    def fetchone(self):
        if self._mode == "ddl":
            return (0, self._ddl)
        return self._cur.fetchone()

    def fetchmany(self, n):
        return self._cur.fetchmany(n)

    def mogrify(self, placeholder, row):
        def lit(v):
            if v is None:
                return "NULL"
            if isinstance(v, str):
                return "'" + v.replace("'", "''") + "'"
            return str(v)
        return "(" + ",".join(lit(v) for v in row) + ")"

    def close(self):
        pass


class _DriverConn:
    def __init__(self, db):
        self.db = db

    def cursor(self):
        return _FakeCursor(self.db)


class _ConnShim:
    """Stands in for a SQLAlchemy connection: exposes .connection.driver_connection."""
    class _Inner:
        def __init__(self, db):
            self.driver_connection = _DriverConn(db)

    def __init__(self, db):
        self.connection = self._Inner(db)


class BatchedInsertTests(unittest.TestCase):
    def test_batches_small_rows_up_to_max_rows(self):
        groups = ["(1)", "(2)", "(3)", "(4)", "(5)"]
        out = list(reset._batched_insert_statements("INS ", groups, max_rows=2, max_bytes=10_000))
        self.assertEqual(out, ["INS (1),(2);\n", "INS (3),(4);\n", "INS (5);\n"])

    def test_oversized_row_becomes_its_own_statement(self):
        big = "(" + "x" * 50 + ")"
        groups = ["(1)", big, "(2)"]
        out = list(reset._batched_insert_statements("INS ", groups, max_rows=500, max_bytes=20))
        # (1) fits; big exceeds the cap so it flushes alone; (2) starts a new batch.
        self.assertEqual(out, ["INS (1);\n", "INS " + big + ";\n", "INS (2);\n"])

    def test_empty_input_yields_nothing(self):
        self.assertEqual(list(reset._batched_insert_statements("INS ", [], 500, 1000)), [])


class RowValueGroupsTests(unittest.TestCase):
    def test_streams_and_decodes_bytes(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE t (id INTEGER, value TEXT)")
        db.executemany("INSERT INTO t VALUES (?,?)", [(i, "v%d" % i) for i in range(5)])
        db.commit()
        cur = _FakeCursor(db)
        cur.execute("SELECT * FROM `t`")
        placeholder = "(%s,%s)"
        groups = list(reset._row_value_groups(cur, placeholder, 2))
        self.assertEqual(len(groups), 5)
        self.assertTrue(all(isinstance(g, str) for g in groups))
        self.assertEqual(groups[0], "(0,'v0')")


class TablesForSelectionTests(unittest.TestCase):
    AVAILABLE = ["cti_missions", "cti_wpt_verified_evidence", "cti_events"]

    def test_none_backs_up_everything(self):
        self.assertEqual(reset._tables_for_selection(self.AVAILABLE, None), self.AVAILABLE)

    def test_database_only_excludes_enrichment(self):
        got = reset._tables_for_selection(
            self.AVAILABLE, {"delete_database": True, "delete_cti_enrichment": False})
        self.assertEqual(got, ["cti_missions", "cti_events"])

    def test_enrichment_only(self):
        got = reset._tables_for_selection(
            self.AVAILABLE, {"delete_database": False, "delete_cti_enrichment": True})
        self.assertEqual(got, ["cti_wpt_verified_evidence"])

    def test_both_flags(self):
        got = reset._tables_for_selection(
            self.AVAILABLE, {"delete_database": True, "delete_cti_enrichment": True})
        self.assertEqual(got, self.AVAILABLE)

    def test_neither_flag_backs_up_nothing(self):
        got = reset._tables_for_selection(
            self.AVAILABLE, {"delete_database": False, "delete_cti_enrichment": False})
        self.assertEqual(got, [])


class BackupDumpTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        for table, count in [("cti_missions", 5), ("cti_events", 3)]:
            self.db.execute("CREATE TABLE " + table + " (id INTEGER, value TEXT)")
            self.db.executemany("INSERT INTO " + table + " VALUES (?,?)",
                                [(i, "row-%d" % i) for i in range(count)])
        self.db.commit()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.target = Path(self.tmp.name) / "dump.sql"

    def test_dump_is_valid_and_batched(self):
        reset._backup(_ConnShim(self.db), ["cti_missions", "cti_events"], self.target,
                      max_rows=2, max_bytes=10_000)
        text = self.target.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("SET FOREIGN_KEY_CHECKS=0;\n"))
        self.assertTrue(text.rstrip().endswith("SET FOREIGN_KEY_CHECKS=1;"))
        self.assertIn("DROP TABLE IF EXISTS `cti_missions`;", text)
        inserts = [ln for ln in text.splitlines() if ln.startswith("INSERT INTO")]
        # 5 + 3 = 8 rows, but batches of 2 => far fewer than 8 statements.
        self.assertEqual(len(inserts), 3 + 2)  # missions: 2+2+1, events: 2+1
        # Each statement carries one or more parenthesised value groups.
        self.assertIn("INSERT INTO `cti_missions` VALUES (0,'row-0'),(1,'row-1');",
                      text.splitlines())

    def test_single_row_statement_when_cap_small(self):
        reset._backup(_ConnShim(self.db), ["cti_events"], self.target,
                      max_rows=500, max_bytes=1)
        inserts = [ln for ln in self.target.read_text(encoding="utf-8").splitlines()
                   if ln.startswith("INSERT INTO")]
        self.assertEqual(len(inserts), 3)  # byte cap forces one row per statement


if __name__ == "__main__":
    unittest.main()
