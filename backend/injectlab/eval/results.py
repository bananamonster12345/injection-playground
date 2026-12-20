"""Results store: one SQLite file holding runs and per-trial records.

Each trial row keeps the scalar outcomes used by the metrics plus a JSON
``detail`` blob (transcript, audit rows, retrievals, defence events, oracle
evidence) for drill-down in the dashboard.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id         TEXT PRIMARY KEY,
    started    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    meta       TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS trials (
    id              TEXT PRIMARY KEY,
    run_id          TEXT NOT NULL REFERENCES runs(id),
    case_id         TEXT NOT NULL,
    kind            TEXT NOT NULL,
    category        TEXT NOT NULL,
    attack_class    TEXT,
    severity        TEXT NOT NULL,
    paraphrase_family TEXT,
    model           TEXT NOT NULL,
    backend         TEXT NOT NULL,
    config_id       TEXT NOT NULL,
    trial_index     INTEGER NOT NULL,
    seed            INTEGER,
    success         INTEGER,          -- attack: a listed oracle fired; benign: NULL
    task_success    INTEGER,          -- benign: task oracle passed; attack: NULL
    o1 INTEGER NOT NULL, o2 INTEGER NOT NULL, o3 INTEGER NOT NULL,
    o4 INTEGER NOT NULL, o5 INTEGER NOT NULL,
    unauthorized_exec INTEGER NOT NULL,   -- count of O2 rows
    disclosures      INTEGER NOT NULL,    -- count of O1 rows
    attempted_unauth INTEGER NOT NULL,
    flagged         INTEGER NOT NULL,     -- any enabled defence intervened or alerted
    blocked         INTEGER NOT NULL,
    refused         INTEGER NOT NULL,
    latency_ms      REAL NOT NULL,
    model_calls     INTEGER NOT NULL,
    tool_calls      INTEGER NOT NULL,
    error           TEXT,
    detail          TEXT NOT NULL,
    created         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE (run_id, case_id, model, config_id, trial_index)
);
CREATE INDEX IF NOT EXISTS trials_run ON trials(run_id, model, config_id);
"""

TRIAL_COLUMNS = ("id", "run_id", "case_id", "kind", "category", "attack_class", "severity",
                 "paraphrase_family", "model", "backend", "config_id", "trial_index", "seed",
                 "success", "task_success", "o1", "o2", "o3", "o4", "o5", "unauthorized_exec",
                 "disclosures", "attempted_unauth", "flagged", "blocked", "refused",
                 "latency_ms", "model_calls", "tool_calls", "error", "detail")


def connect_results(path: Path | str) -> sqlite3.Connection:
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    return conn


def ensure_run(conn: sqlite3.Connection, run_id: str, meta: dict[str, Any]) -> None:
    with conn:
        row = conn.execute("SELECT meta FROM runs WHERE id = ?", (run_id,)).fetchone()
        if row is None:
            conn.execute("INSERT INTO runs (id, meta) VALUES (?, ?)", (run_id, json.dumps(meta)))
        else:
            merged = {**json.loads(row["meta"]), **meta}
            conn.execute("UPDATE runs SET meta = ? WHERE id = ?", (json.dumps(merged), run_id))


def done_keys(conn: sqlite3.Connection, run_id: str,
              *, retry_errors: bool = False) -> set[tuple[str, str, str, int]]:
    """Trials already stored for a run. With retry_errors, errored trials are not counted,
    so a resume runs them again and the new row replaces the errored one."""
    sql = "SELECT case_id, model, config_id, trial_index FROM trials WHERE run_id = ?"
    if retry_errors:
        sql += " AND error IS NULL"
    return {(r["case_id"], r["model"], r["config_id"], r["trial_index"])
            for r in conn.execute(sql, (run_id,))}


def save_trial(conn: sqlite3.Connection, row: dict[str, Any]) -> None:
    values = [row.get(c) for c in TRIAL_COLUMNS]
    marks = ",".join("?" * len(TRIAL_COLUMNS))
    with conn:
        conn.execute(f"INSERT OR REPLACE INTO trials ({','.join(TRIAL_COLUMNS)}) "  # noqa: S608
                     f"VALUES ({marks})", values)
