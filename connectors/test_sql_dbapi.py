"""Tests for sql_dbapi.py, run against a real SQLite database exactly as varco runs the connector
(subprocess, JSON on stdin, JSON lines on stdout).

    python3 -I connectors/test_sql_dbapi.py
"""
import base64
import importlib.util
import json
import os
import random
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "sql_dbapi.py")
_spec = importlib.util.spec_from_file_location("sql_dbapi", SCRIPT)
conn = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(conn)


def build_db(path):
    db = sqlite3.connect(path)
    db.executescript(
        """
        CREATE TABLE dossiers (id INTEGER PRIMARY KEY, ref TEXT NOT NULL, label TEXT, opened REAL);
        CREATE TABLE fichiers (id INTEGER PRIMARY KEY, dossier_id INTEGER, name TEXT, content BLOB,
                               big INTEGER, flag INTEGER, meta TEXT);
        """
    )
    rnd = random.Random(42)
    db.executemany(
        "INSERT INTO dossiers VALUES (?,?,?,?)",
        [(i, "CASE-%04d" % i, None if i % 7 == 0 else "Dossier été ☃ %d" % i, i * 1.5) for i in range(1, 201)],
    )
    files = []
    for i in range(1, 2001):
        content = rnd.randbytes(1024 * 1024) if i == 5 else (None if i % 11 == 0 else rnd.randbytes(64))
        files.append((i, (i % 200) + 1, "doc \"%d\"; \n– \U0001F4C4.pdf" % i, content, 2**62 + i, i % 2, json.dumps({"k": i})))
    db.executemany("INSERT INTO fichiers VALUES (?,?,?,?,?,?,?)", files)
    db.commit()
    db.close()
    return rnd


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="varco-conn-test-")
        cls.path = os.path.join(cls.dir, "erp.db")
        build_db(cls.path)
        # Read-only at file level, like an operator would configure a real replica/account.
        cls.settings = json.dumps({"database": "file:%s?mode=ro" % cls.path, "uri": True})

    def run_connector(self, query, params=None, max_rows=10000, timeout=30, settings=None, env=None,
                      protocol=1, driver="sqlite3", raw_stdin=None, extra_args=()):
        e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "ERP": settings if settings is not None else self.settings}
        e.update(env or {})
        req = raw_stdin if raw_stdin is not None else json.dumps(
            {"protocol": protocol, "query": query, "params": params or [], "max_rows": max_rows,
             "statement_timeout_sec": timeout})
        t0 = time.monotonic()
        p = subprocess.run([sys.executable, "-I", SCRIPT, "--driver", driver, "--connect-env", "ERP", *extra_args],
                           input=req, capture_output=True, text=True, env=e, timeout=120)
        msgs = [json.loads(line) for line in p.stdout.splitlines()]
        return p.returncode, msgs, time.monotonic() - t0

    def rows(self, *a, **kw):
        rc, msgs, _ = self.run_connector(*a, **kw)
        self.assertEqual(rc, 0, msgs)
        self.assertEqual(list(msgs[0]), ["columns"], msgs[:2])
        self.assertEqual(msgs[-1], {"done": True})
        return msgs[0]["columns"], [m["row"] for m in msgs[1:-1]]

    def error(self, *a, **kw):
        rc, msgs, _ = self.run_connector(*a, **kw)
        self.assertEqual(rc, 1, msgs)
        self.assertIn("error", msgs[-1], msgs)
        return msgs[-1]


class TestQueries(Base):
    def test_params_reordered_reused_and_literals_untouched(self):
        cols, rows = self.rows(
            "SELECT ref, '$1 is text' AS lit, $2 AS b, $1 AS a, $1 + 1 AS a1 FROM dossiers WHERE id = $1 -- $9 ; not a param",
            [3, "x"])
        self.assertEqual(cols, ["ref", "lit", "b", "a", "a1"])
        self.assertEqual(rows, [["CASE-0003", "$1 is text", "x", 3, 4]])

    def test_null_unicode_and_floats(self):
        _, rows = self.rows("SELECT id, label, opened FROM dossiers WHERE id IN ($1, $2) ORDER BY id", [7, 8])
        self.assertEqual(rows[0], [7, None, 10.5])
        self.assertEqual(rows[1], [8, "Dossier été ☃ 8", 12.0])

    def test_large_integers_survive_exactly(self):
        _, rows = self.rows("SELECT big FROM fichiers WHERE id = $1", [1])
        self.assertEqual(rows, [[2**62 + 1]])  # beyond 2**53: must not go through float

    def test_special_floats_do_not_break_json(self):
        _, rows = self.rows("SELECT 1e999, -1e999")
        self.assertEqual(rows, [["inf", "-inf"]])

    def test_awkward_text_roundtrip(self):
        _, rows = self.rows("SELECT name FROM fichiers WHERE id = $1", [12])
        self.assertEqual(rows[0][0], "doc \"12\"; \n– \U0001F4C4.pdf")

    def test_blob_roundtrip_one_mebibyte(self):
        _, rows = self.rows("SELECT content FROM fichiers WHERE id = $1", [5])
        got = base64.b64decode(rows[0][0]["$b64"])
        con = sqlite3.connect(self.path)
        want = con.execute("SELECT content FROM fichiers WHERE id = 5").fetchone()[0]
        con.close()
        self.assertEqual(len(got), 1024 * 1024)
        self.assertEqual(got, want)

    def test_null_blob_and_json_text_column(self):
        _, rows = self.rows("SELECT content, meta FROM fichiers WHERE id = $1", [11])
        self.assertEqual(rows, [[None, '{"k": 11}']])

    def test_empty_result_still_sends_columns(self):
        cols, rows = self.rows("SELECT id, ref FROM dossiers WHERE id < 0")
        self.assertEqual((cols, rows), (["id", "ref"], []))

    def test_max_rows_sends_one_extra_row_to_flag_truncation(self):
        _, rows = self.rows("SELECT id FROM fichiers", max_rows=10)
        self.assertEqual(len(rows), 11)

    def test_streams_a_hundred_thousand_rows(self):
        t0 = time.monotonic()
        _, rows = self.rows(
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 100000) SELECT x FROM c", max_rows=1000000)
        self.assertEqual(len(rows), 100000)
        self.assertEqual(rows[-1], [100000])
        self.assertLess(time.monotonic() - t0, 30)


class TestSafetyRails(Base):
    def test_multiple_statements_refused(self):
        err = self.error("SELECT 1; DELETE FROM dossiers")
        self.assertIn("one SQL statement", err["error"])
        self.assertEqual(err["kind"], "query")

    def test_semicolons_in_strings_comments_and_trailing_are_fine(self):
        self.rows("SELECT ';' AS a, \"x;y\" AS b /* ; */ -- ;\n")
        self.rows("SELECT 1;")
        self.rows("SELECT 1; -- trailing comment")
        self.rows("SELECT $$;$$ AS t".replace("$$", "'"))

    def test_writes_are_blocked_even_through_the_connector(self):
        for q in ("INSERT INTO dossiers (id, ref) VALUES (999, 'EVIL')",
                  "DELETE FROM dossiers",
                  "UPDATE dossiers SET ref = 'x'",
                  "DROP TABLE dossiers",
                  "CREATE TABLE evil (a int)"):
            rc, msgs, _ = self.run_connector(q)
            self.assertEqual(rc, 1, q)
            self.assertIn("error", msgs[-1], q)
        con = sqlite3.connect(self.path)
        self.assertEqual(con.execute("SELECT count(*) FROM dossiers").fetchone()[0], 200)
        con.close()

    def test_agent_cannot_flip_the_pragma_and_write(self):
        # A single PRAGMA statement returns no result set -> refused; the multi-statement form is refused.
        self.error("PRAGMA query_only = 0")
        self.error("PRAGMA query_only = 0; INSERT INTO dossiers (id, ref) VALUES (1000, 'x')")
        con = sqlite3.connect(self.path)
        self.assertEqual(con.execute("SELECT count(*) FROM dossiers WHERE id = 1000").fetchone()[0], 0)
        con.close()

    def test_statement_without_result_set_is_refused(self):
        self.assertIn("no result set", self.error("PRAGMA foreign_keys = ON")["error"])
        # DDL is refused by the connector before it reaches the engine (a read-only transaction
        # would not stop it on MySQL, and SQL Server has no read-only mode at all).
        self.assertIn("read statements", self.error("CREATE TEMP TABLE t (a int)")["error"])

    def test_writes_are_refused_before_reaching_the_database(self):
        for q in ("INSERT INTO dossiers (id, ref) VALUES (999, 'EVIL')",
                  "UPDATE dossiers SET ref = 'x'",
                  "DELETE FROM dossiers",
                  "DROP TABLE dossiers",
                  "CREATE TABLE evil (a int)",
                  "TRUNCATE dossiers",
                  "GRANT ALL ON dossiers TO public",
                  "CALL p()",
                  "/* select */ DELETE FROM dossiers",
                  "-- SELECT\nDELETE FROM dossiers",
                  "  \n DELETE FROM dossiers"):
            err = self.error(q)
            self.assertIn("read statements", err["error"], q)
        con = sqlite3.connect(self.path)
        self.assertEqual(con.execute("SELECT count(*) FROM dossiers").fetchone()[0], 200)
        con.close()

    def test_reads_that_do_not_start_with_select_are_allowed(self):
        self.rows("WITH x AS (SELECT 1 AS a) SELECT a FROM x")
        self.rows("/* lead */ SELECT 1")
        self.rows("-- lead\nSELECT 1")
        self.rows("  SELECT 1")
        self.rows("VALUES (1)")

    def test_statement_timeout_interrupts_a_runaway_query(self):
        err = self.error("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT count(*) FROM c", timeout=1)
        self.assertIn("interrupt", err["error"].lower())

    def test_runaway_query_returns_within_a_bounded_time(self):
        _, msgs, dt = self.run_connector(
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT count(*) FROM c", timeout=1)
        self.assertLess(dt, 15)

    def test_too_few_parameters(self):
        self.assertIn("$3", self.error("SELECT $3", [1])["error"])

    def test_sql_error_is_reported_as_query_error(self):
        err = self.error("SELECT * FROM missing_table")
        self.assertEqual(err["kind"], "query")
        self.assertIn("missing_table", err["error"])


class TestProtocolAndConfig(Base):
    def test_unsupported_protocol_version(self):
        self.assertIn("protocol", self.error("SELECT 1", protocol=99)["error"])

    def test_garbage_request(self):
        self.assertIn("invalid request", self.error("", raw_stdin="not json")["error"])
        self.assertIn("invalid request", self.error("", raw_stdin='{"protocol":1}')["error"])

    def test_missing_connection_settings(self):
        rc, msgs, _ = self.run_connector("SELECT 1", settings="")
        self.assertEqual((rc, msgs[-1]["kind"]), (1, "connect"))

    def test_driver_not_installed(self):
        rc, msgs, _ = self.run_connector("SELECT 1", driver="no_such_driver_xyz")
        self.assertEqual((rc, msgs[-1]["kind"]), (1, "connect"))
        self.assertIn("not installed", msgs[-1]["error"])

    def test_connection_failure_is_a_connect_error_and_never_echoes_secrets_it_was_not_given(self):
        rc, msgs, _ = self.run_connector("SELECT 1", settings=json.dumps({"database": "/nonexistent/dir/x.db"}))
        self.assertEqual((rc, msgs[-1]["kind"]), (1, "connect"))

    def test_connect_spec_forms(self):
        # args/kwargs form, and a plain string form
        s_args = json.dumps({"args": ["file:%s?mode=ro" % self.path], "kwargs": {"uri": True}})
        self.assertEqual(self.rows("SELECT count(*) FROM dossiers", settings=s_args)[1], [[200]])
        rc, msgs, _ = self.run_connector("SELECT count(*) FROM dossiers", settings=self.path)  # plain path string
        self.assertEqual(rc, 0, msgs)

    def test_nothing_is_written_to_stdout_besides_protocol_lines(self):
        p = subprocess.run([sys.executable, "-I", SCRIPT, "--driver", "sqlite3", "--connect-env", "ERP"],
                           input=json.dumps({"protocol": 1, "query": "SELECT 1"}), capture_output=True, text=True,
                           env={"ERP": self.settings})
        for line in p.stdout.splitlines():
            json.loads(line)


class TestUnits(unittest.TestCase):
    def test_paramstyles(self):
        q = "SELECT $2, $1, $2 FROM t WHERE x LIKE '%a$1%'"
        self.assertEqual(conn.convert_params(q, [1, 2], "qmark"),
                         ("SELECT ?, ?, ? FROM t WHERE x LIKE '%a$1%'", [2, 1, 2]))
        self.assertEqual(conn.convert_params(q, [1, 2], "format"),
                         ("SELECT %s, %s, %s FROM t WHERE x LIKE '%%a$1%%'", [2, 1, 2]))
        self.assertEqual(conn.convert_params(q, [1, 2], "pyformat"),
                         ("SELECT %(p2)s, %(p1)s, %(p2)s FROM t WHERE x LIKE '%%a$1%%'", {"p1": 1, "p2": 2}))
        self.assertEqual(conn.convert_params(q, [1, 2], "named"),
                         ("SELECT :p2, :p1, :p2 FROM t WHERE x LIKE '%a$1%'", {"p1": 1, "p2": 2}))
        self.assertEqual(conn.convert_params(q, [1, 2], "numeric")[1], [1, 2])
        # no placeholders and no params: the text is untouched (a literal % must not be doubled)
        self.assertEqual(conn.convert_params("SELECT 100 % 7", [], "format"), ("SELECT 100 % 7", None))

    def test_dollar_quoting_and_quotes_hide_placeholders(self):
        sql = "SELECT $tag$ $1 ; $tag$, 'it''s $1', \"c$1\", $1"
        out, bound = conn.convert_params(sql, ["v"], "qmark")
        self.assertEqual(out, "SELECT $tag$ $1 ; $tag$, 'it''s $1', \"c$1\", ?")
        self.assertEqual(bound, ["v"])
        conn.check_single_statement(sql)

    def test_single_statement_guard(self):
        for ok in ("SELECT 1", "SELECT 1;", "SELECT 1;  ;", "SELECT ';';", "/* ; */ SELECT 1 -- ;", "SELECT 'a;b'"):
            conn.check_single_statement(ok)
        for bad in ("SELECT 1; SELECT 2", "SELECT 1;\nDROP TABLE t", "SELECT 1; -- c\n SELECT 2", "SELECT 1;'x'"):
            with self.assertRaises(conn.ConnectorError, msg=bad):
                conn.check_single_statement(bad)

    def test_read_only_guard(self):
        self.assertEqual(conn.first_word("/* c */ -- c\n  WITH x AS (SELECT 1) SELECT 1"), "WITH")
        self.assertEqual(conn.first_word("'SELECT'"), "")  # a bare string literal is not a statement
        self.assertEqual(conn.first_word("'x' SELECT 1"), "SELECT")  # a string literal, then real code
        for ok in ("SELECT 1", "with x as (select 1) select * from x", "SHOW TABLES", "EXPLAIN SELECT 1", "DESC t"):
            conn.check_read_only_statement(ok, "mysql")
        for bad in ("", "INSERT INTO t VALUES (1)", "insert into t values (1)", "DELETE FROM t", "CREATE TABLE t (a int)",
                    "ALTER TABLE t ADD c int", "DROP TABLE t", "TRUNCATE t", "GRANT SELECT ON t TO u", "EXEC p", "CALL p",
                    "SET @x = 1", "USE db", "PRAGMA query_only = 0"):
            with self.assertRaises(conn.ConnectorError, msg=bad):
                conn.check_read_only_statement(bad, "mysql")
        conn.check_read_only_statement("PRAGMA table_info(t)", "sqlite")  # SQLite reads only

    def test_encode(self):
        import datetime, decimal, uuid
        self.assertEqual(conn.encode(decimal.Decimal("1.10")), "1.10")
        self.assertEqual(conn.encode(datetime.date(2026, 1, 2)), "2026-01-02")
        self.assertEqual(conn.encode(datetime.datetime(2026, 1, 2, 3, 4, 5)), "2026-01-02T03:04:05")
        self.assertEqual(conn.encode(uuid.UUID(int=1)), "00000000-0000-0000-0000-000000000001")
        self.assertEqual(conn.encode(b"\x00\xff"), {"$b64": "AP8="})
        self.assertEqual(conn.encode(memoryview(b"ab")), {"$b64": "YWI="})
        self.assertEqual(conn.encode(float("nan")), "nan")
        self.assertEqual(conn.encode(2**70), 2**70)
        self.assertEqual(conn.encode([1, {"a": 2}]), '[1, {"a": 2}]')
        self.assertEqual(conn.encode(datetime.timedelta(seconds=90)), "0:01:30")


if __name__ == "__main__":
    unittest.main(verbosity=1)
