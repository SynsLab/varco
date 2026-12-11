#!/usr/bin/env python3
"""Generic read-only SQL connector for varco (`type: sql_command`).

One script, any database that has a Python DB-API 2.0 driver: PostgreSQL (psycopg, psycopg2),
MySQL/MariaDB (pymysql, mysql.connector), SQL Server (pymssql, pyodbc), Oracle (oracledb),
SQLite (sqlite3), ...

varco starts it once per call, writes ONE JSON request on stdin and reads JSON lines on stdout
(protocol version 1, see docs/CONFIGURATION.md):

    stdin : {"protocol":1,"query":"...","params":[...],"max_rows":N,"statement_timeout_sec":S}
    stdout: {"columns":[...]}  then {"row":[...]} per row  then {"done":true}
            or, at any point, {"error":"...","kind":"query"|"connect"}

Install it OUTSIDE the agent's workspace, in a virtualenv the agent cannot write to, and declare
the credentials as connection secrets so that only this process receives them:

    connections:
      erp:
        type: sql_command
        command: /opt/varco/venv/bin/python
        args: [/opt/varco/connectors/sql_dbapi.py, --driver, pymssql, --connect-env, ERP_CONNECT]
        secrets: [ERP_CONNECT]

ERP_CONNECT (in varco's secrets file) is a JSON object passed to `driver.connect(**kwargs)`,
e.g. {"server":"db.internal","user":"agent_ro","password":"...","database":"erp"}.
Use {"args":[...],"kwargs":{...}} for drivers taking positional arguments (pyodbc connection string).

Agents write parameters as $1, $2, ... whatever the database; this script rewrites them to the
driver's own paramstyle.

Safety rails (best effort per engine -- the DATABASE ACCOUNT must still be least-privilege):
  * exactly one statement per call (a second statement is refused);
  * only statements that start with a read keyword (SELECT, WITH, SHOW, ...) are sent: writes and
    DDL are refused before they reach the database, whatever its engine;
  * read-only session/transaction where the engine supports it (PostgreSQL, MySQL/MariaDB,
    Oracle, SQLite); SQL Server has no such mode: rely on the account (or ApplicationIntent=ReadOnly);
  * statement timeout where supported; varco additionally kills this process at its own deadline;
  * a fresh connection per call; rows are streamed, never accumulated in memory.
"""
import argparse
import base64
import datetime
import decimal
import importlib
import json
import math
import os
import re
import sys
import uuid

PROTOCOL = 1
BATCH = 500

DIALECTS = {
    "psycopg": "postgres", "psycopg2": "postgres", "pg8000": "postgres", "asyncpg": "postgres",
    "pymysql": "mysql", "mysql.connector": "mysql", "MySQLdb": "mysql", "mariadb": "mysql",
    "pymssql": "mssql", "pyodbc": "mssql", "oracledb": "oracle", "cx_Oracle": "oracle",
    "sqlite3": "sqlite",
}


class ConnectorError(Exception):
    def __init__(self, message, kind="query"):
        super().__init__(message)
        self.kind = kind


def emit(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":"), allow_nan=False) + "\n")


# ---------------------------------------------------------------------------------------------
# SQL text handling: single statement guard and $n placeholder rewriting
# ---------------------------------------------------------------------------------------------

def scan_sql(sql):
    """Yield (kind, text) tokens where kind is 'code', 'string', 'ident' or 'comment'.

    Understands '...' (with '' escapes), "..." / `...` / [...] identifiers, -- and /* */ comments
    and PostgreSQL dollar quoting ($tag$...$tag$) so that ; and $n inside them are left alone.
    """
    i, n = 0, len(sql)
    buf_start = 0

    def flush(end):
        if end > buf_start:
            return ("code", sql[buf_start:end])
        return None

    while i < n:
        ch = sql[i]
        kind = end = None
        if ch == "'":
            j = i + 1
            while j < n:
                if sql[j] == "'":
                    if j + 1 < n and sql[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1  # backslash escapes are engine specific: deliberately not assumed
            kind, end = "string", min(j + 1, n)
        elif ch in ('"', "`"):
            j = sql.find(ch, i + 1)
            kind, end = "ident", (n if j < 0 else j + 1)
        elif sql.startswith("--", i):
            j = sql.find("\n", i)
            kind, end = "comment", (n if j < 0 else j + 1)
        elif sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            kind, end = "comment", (n if j < 0 else j + 2)
        elif ch == "$":
            m = re.match(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$", sql[i:])
            if m:
                tag = m.group(0)
                j = sql.find(tag, i + len(tag))
                kind, end = "string", (n if j < 0 else j + len(tag))
        if kind is None:
            i += 1
            continue
        tok = flush(i)
        if tok:
            yield tok
        yield (kind, sql[i:end])
        i = buf_start = end
    tok = flush(n)
    if tok:
        yield tok


def check_single_statement(sql):
    """Refuse queries containing more than one statement (a ';' followed by more code)."""
    seen_semicolon = False
    for kind, text in scan_sql(sql):
        if kind == "comment":
            continue
        if kind == "code":
            for ch in text:
                if seen_semicolon and not ch.isspace() and ch != ";":
                    raise ConnectorError("only one SQL statement per call is allowed")
                if ch == ";":
                    seen_semicolon = True
        elif seen_semicolon:
            raise ConnectorError("only one SQL statement per call is allowed")


# Statements that cannot change data. Everything else is refused BEFORE it is sent: a read-only
# transaction is not enough (MySQL lets DDL through it, SQL Server has none at all).
READ_KEYWORDS = ("SELECT", "WITH", "VALUES", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "TABLE")


def first_word(sql):
    """The first word of SQL code, ignoring leading whitespace and comments ("" if there is none)."""
    for kind, text in scan_sql(sql):
        if kind != "code":
            continue
        m = re.match(r"\s*([A-Za-z_]+)", text)
        if m:
            return m.group(1).upper()
    return ""


def check_read_only_statement(sql, dialect):
    """Refuse anything that does not start with a read keyword (INSERT, UPDATE, DDL, CALL, ...)."""
    first = first_word(sql)
    allowed = first in READ_KEYWORDS or (dialect == "sqlite" and first == "PRAGMA")
    if not allowed:
        raise ConnectorError("only SELECT-like read statements are allowed (got %r)" % (first or sql.strip()[:40]))


def check_statement(sql, dialect):
    check_single_statement(sql)
    check_read_only_statement(sql, dialect)


PLACEHOLDER = re.compile(r"\$(\d+)")


def convert_params(sql, params, paramstyle):
    """Rewrite $1..$n into the driver's paramstyle. Returns (sql, bound_params_or_None)."""
    tokens = list(scan_sql(sql))
    if not params and not any(k == "code" and PLACEHOLDER.search(t) for k, t in tokens):
        return sql, None                       # nothing to bind: leave the text untouched

    escape = paramstyle in ("format", "pyformat")   # a literal % must be doubled once params are bound
    order, out = [], []

    def repl(m):
        idx = int(m.group(1))
        if idx < 1 or idx > len(params):
            raise ConnectorError("query uses $%d but %d parameter(s) were given" % (idx, len(params)))
        order.append(idx)
        if paramstyle == "qmark":
            return "?"
        if paramstyle == "format":
            return "%s"
        if paramstyle == "pyformat":
            return "%%(p%d)s" % idx
        if paramstyle == "numeric":
            return ":%d" % idx
        if paramstyle == "named":
            return ":p%d" % idx
        raise ConnectorError("unsupported driver paramstyle %r" % paramstyle)

    for kind, text in tokens:
        if escape:
            # escape first, then substitute (the substituted markers contain their own %)
            text = text.replace("%", "%%")
        out.append(PLACEHOLDER.sub(repl, text) if kind == "code" else text)
    sql2 = "".join(out)
    if paramstyle in ("qmark", "format"):
        return sql2, [params[i - 1] for i in order]
    if paramstyle in ("pyformat", "named"):
        return sql2, {"p%d" % i: params[i - 1] for i in sorted(set(order))}
    if paramstyle == "numeric":
        # numeric markers refer to positions: keep all params in order
        return sql2, list(params)
    return sql2, list(params)


# ---------------------------------------------------------------------------------------------
# value encoding
# ---------------------------------------------------------------------------------------------

def encode(v):
    if v is None or isinstance(v, (bool, str)):
        return v
    if isinstance(v, int):
        return v
    if isinstance(v, float):
        return v if math.isfinite(v) else str(v)
    if isinstance(v, (bytes, bytearray, memoryview)):
        return {"$b64": base64.b64encode(bytes(v)).decode("ascii")}
    if isinstance(v, decimal.Decimal):
        return str(v)
    if isinstance(v, (datetime.datetime, datetime.date, datetime.time)):
        return v.isoformat()
    if isinstance(v, datetime.timedelta):
        return str(v)
    if isinstance(v, uuid.UUID):
        return str(v)
    if isinstance(v, (list, tuple, dict)):
        return json.dumps(v, default=str)
    return str(v)


# ---------------------------------------------------------------------------------------------
# connection + per-engine session setup
# ---------------------------------------------------------------------------------------------

def load_driver(name):
    try:
        return importlib.import_module(name)
    except ImportError as e:
        raise ConnectorError("driver %r is not installed in this environment: %s" % (name, e), "connect")


def connect(driver, spec):
    if isinstance(spec, dict) and ("args" in spec or "kwargs" in spec) and set(spec) <= {"args", "kwargs"}:
        args, kwargs = spec.get("args", []), spec.get("kwargs", {})
    elif isinstance(spec, dict):
        args, kwargs = [], spec
    elif isinstance(spec, str):
        args, kwargs = [spec], {}
    else:
        raise ConnectorError("the connection settings must be a JSON object or string", "connect")
    try:
        return driver.connect(*args, **kwargs)
    except Exception as e:  # noqa: BLE001 - any driver error is a connection failure
        raise ConnectorError("connection failed: %s" % e, "connect")


def prepare_session(conn, dialect, driver_name, timeout_s, deadline_check):
    """Best-effort read-only + timeout setup. Returns a cursor factory."""
    ms = max(1, int(timeout_s * 1000))
    cur = conn.cursor()

    def run(sql):
        cur.execute(sql)

    try:
        if dialect == "postgres":
            if hasattr(conn, "read_only"):          # psycopg 3
                conn.read_only = True
            elif hasattr(conn, "set_session"):      # psycopg2
                conn.set_session(readonly=True)
            else:
                run("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")
            run("SELECT 1")                          # take the snapshot: READ WRITE can no longer be set
            run("SET LOCAL statement_timeout = %d" % ms)
        elif dialect == "mysql":
            try:
                run("SET SESSION max_execution_time = %d" % ms)        # MySQL
            except Exception:                                          # noqa: BLE001
                try:
                    run("SET SESSION max_statement_time = %d" % max(1, timeout_s))  # MariaDB
                except Exception:                                      # noqa: BLE001
                    pass
            run("START TRANSACTION READ ONLY")
        elif dialect == "oracle":
            if hasattr(conn, "call_timeout"):
                conn.call_timeout = ms
            run("SET TRANSACTION READ ONLY")
        elif dialect == "sqlite":
            run("PRAGMA query_only = ON")
            if hasattr(conn, "set_progress_handler"):
                conn.set_progress_handler(deadline_check, 10000)
        elif dialect == "mssql":
            # No read-only mode in SQL Server: the account's permissions are the control.
            run("SET LOCK_TIMEOUT %d" % ms)
            if hasattr(conn, "timeout"):
                try:
                    conn.timeout = max(1, int(timeout_s))
                except Exception:                                      # noqa: BLE001
                    pass
    except ConnectorError:
        raise
    except Exception as e:  # noqa: BLE001
        raise ConnectorError("could not prepare a read-only session: %s" % e, "connect")
    return cur


# ---------------------------------------------------------------------------------------------

def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--driver", required=True, help="DB-API module name, e.g. psycopg, pymssql, oracledb, sqlite3")
    ap.add_argument("--connect-env", required=True, help="environment variable holding the driver.connect() settings as JSON")
    ap.add_argument("--dialect", default="auto", choices=["auto"] + sorted(set(DIALECTS.values())))
    args = ap.parse_args(argv)

    try:
        req = json.loads(sys.stdin.read())
        if req.get("protocol") != PROTOCOL:
            raise ConnectorError("unsupported protocol version %r" % req.get("protocol"))
        query = req["query"]
        params = req.get("params") or []
        max_rows = int(req.get("max_rows") or 10000)
        timeout_s = float(req.get("statement_timeout_sec") or 30)
    except ConnectorError:
        raise
    except Exception as e:  # noqa: BLE001
        raise ConnectorError("invalid request: %s" % e)

    dialect = args.dialect if args.dialect != "auto" else DIALECTS.get(args.driver, "generic")

    raw = os.environ.get(args.connect_env)
    if not raw:
        raise ConnectorError("environment variable %s is empty or missing" % args.connect_env, "connect")
    try:
        spec = json.loads(raw)
    except ValueError:
        spec = raw  # a plain connection string

    check_statement(query, dialect)

    driver = load_driver(args.driver)
    import time
    deadline = time.monotonic() + timeout_s

    def deadline_check():
        return 1 if time.monotonic() > deadline else 0   # non-zero aborts a SQLite statement

    conn = connect(driver, spec)
    try:
        cur = prepare_session(conn, dialect, args.driver, timeout_s, deadline_check)
        sql, bound = convert_params(query, params, getattr(driver, "paramstyle", "qmark"))
        try:
            cur.execute(sql, bound) if bound is not None else cur.execute(sql)
        except Exception as e:  # noqa: BLE001
            raise ConnectorError(str(e))
        if time.monotonic() > deadline:
            # Some engines (MySQL: max_execution_time) abort a statement and still return a
            # partial result without any error: never pass that off as a complete answer.
            raise ConnectorError("statement timeout: the query statement was interrupted after %gs" % timeout_s)
        if cur.description is None:
            raise ConnectorError("the statement returned no result set (only SELECT-like statements are supported)")
        emit({"columns": [d[0] for d in cur.description]})
        sent = 0
        while sent <= max_rows:        # one more than max_rows so varco can flag truncation
            try:
                rows = cur.fetchmany(BATCH)
            except Exception as e:  # noqa: BLE001
                raise ConnectorError(str(e))
            if not rows:
                break
            for r in rows:
                if sent > max_rows:
                    break
                emit({"row": [encode(v) for v in r]})
                sent += 1
            sys.stdout.flush()
        emit({"done": True})
    finally:
        try:
            conn.rollback()
        except Exception:                                              # noqa: BLE001
            pass
        try:
            conn.close()
        except Exception:                                              # noqa: BLE001
            pass


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except ConnectorError as e:
        emit({"error": str(e), "kind": e.kind})
        sys.exit(1)
    except BrokenPipeError:
        sys.exit(0)
    except Exception as e:  # noqa: BLE001
        emit({"error": "%s: %s" % (type(e).__name__, e), "kind": "query"})
        sys.exit(1)
