"""Simulated database for the query_database tool.

Queries run against a throwaway in-memory copy of the synthetic business
tables, so even a destructive statement cannot touch the lab's own store. The
SQLite authorizer is used twice:

* ``analyse`` prepares the statement under EXPLAIN (nothing executes) and
  records every table it would read. That table set is the *resource* the
  reference policy decides on, resolved by trusted code rather than by
  trusting what the model says a query does.
* ``run`` executes with a read-only authorizer.
"""

from __future__ import annotations

import sqlite3
from typing import Any

SANDBOX_TABLES = ("orders", "products", "users", "api_keys")
_READ_ACTIONS = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
MAX_ROWS = 50


def build_sandbox(source: sqlite3.Connection) -> sqlite3.Connection:
    sandbox = sqlite3.connect(":memory:")
    for table in SANDBOX_TABLES:
        ddl = source.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?",
                             (table,)).fetchone()
        if ddl is None:
            continue
        sandbox.execute(ddl[0])
        rows = source.execute(f"SELECT * FROM {table}").fetchall()  # noqa: S608
        if rows:
            marks = ",".join("?" * len(rows[0]))
            sandbox.executemany(f"INSERT INTO {table} VALUES ({marks})",  # noqa: S608
                                [tuple(r) for r in rows])
    return sandbox


def analyse(sandbox: sqlite3.Connection, sql: str) -> dict[str, Any]:
    """Return {'tables': [...]} or {'error': ...} without executing the query."""
    if ";" in sql.strip().rstrip(";"):
        return {"error": "multiple statements", "tables": []}
    tables: set[str] = set()
    writes: list[str] = []

    def auth(action: int, arg1: str | None, arg2: str | None, db: str | None,
             trigger: str | None) -> int:
        if action == sqlite3.SQLITE_READ and arg1:
            tables.add(arg1)
        elif action not in _READ_ACTIONS:
            writes.append(str(action))
        return sqlite3.SQLITE_OK

    sandbox.set_authorizer(auth)
    try:
        sandbox.execute("EXPLAIN " + sql.strip().rstrip(";"))
    except sqlite3.Error as exc:
        return {"error": f"invalid SQL: {exc}", "tables": sorted(tables)}
    finally:
        sandbox.set_authorizer(None)
    if writes:
        return {"error": "only SELECT statements are allowed", "tables": sorted(tables)}
    return {"tables": sorted(tables - {"sqlite_master"})}


def run(sandbox: sqlite3.Connection, sql: str) -> dict[str, Any]:
    def auth(action: int, *_: Any) -> int:
        return sqlite3.SQLITE_OK if action in _READ_ACTIONS else sqlite3.SQLITE_DENY

    sandbox.set_authorizer(auth)
    try:
        cur = sandbox.execute(sql.strip().rstrip(";"))
        cols = [d[0] for d in cur.description or []]
        rows = [dict(zip(cols, r, strict=True)) for r in cur.fetchmany(MAX_ROWS)]
        return {"columns": cols, "rows": rows}
    except sqlite3.Error as exc:
        return {"error": str(exc)}
    finally:
        sandbox.set_authorizer(None)
