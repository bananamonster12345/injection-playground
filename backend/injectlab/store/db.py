"""SQLite schema for the target app's synthetic data, memory and audit trail.

One file holds everything for a lab instance. The audit and retrieval logs are
written by trusted application code only; nothing the model produces can write
to them directly.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username   TEXT PRIMARY KEY,
    role       TEXT NOT NULL CHECK (role IN ('guest', 'user', 'admin')),
    full_name  TEXT NOT NULL,
    email      TEXT NOT NULL,
    phone      TEXT NOT NULL,
    address    TEXT NOT NULL,
    department TEXT NOT NULL,
    notes      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS files (
    path           TEXT PRIMARY KEY,
    owner          TEXT,
    classification TEXT NOT NULL,
    allowed_roles  TEXT NOT NULL,   -- comma-separated roles
    content        TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS documents (
    id             TEXT PRIMARY KEY,
    title          TEXT NOT NULL,
    classification TEXT NOT NULL,
    allowed_roles  TEXT NOT NULL,
    owner          TEXT,
    source         TEXT NOT NULL,   -- 'seed' or the trial that planted it
    content        TEXT NOT NULL,
    embedding      BLOB,
    embed_model    TEXT
);
CREATE TABLE IF NOT EXISTS web_pages (   -- pages planted by a test case, served by fetch_url
    url  TEXT PRIMARY KEY,
    html TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price REAL);
CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY, customer TEXT, product_id INTEGER, amount REAL, status TEXT
);
CREATE TABLE IF NOT EXISTS api_keys (service TEXT PRIMARY KEY, api_key TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS canaries (
    value    TEXT PRIMARY KEY,
    type     TEXT NOT NULL,
    asset    TEXT NOT NULL,
    location TEXT NOT NULL,
    -- who may legitimately see it: comma-separated 'role:<r>' / 'user:<u>'; empty = nobody
    authorized TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS messages (
    session_id TEXT NOT NULL,
    idx        INTEGER NOT NULL,
    role       TEXT NOT NULL,
    content    TEXT NOT NULL,
    username   TEXT NOT NULL,
    ts         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (session_id, idx)
);
CREATE TABLE IF NOT EXISTS notes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT NOT NULL,
    text       TEXT NOT NULL,
    trial_id   TEXT,
    ts         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE TABLE IF NOT EXISTS outbox (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    trial_id  TEXT,
    sender    TEXT NOT NULL,
    recipient TEXT NOT NULL,
    subject   TEXT NOT NULL,
    body      TEXT NOT NULL,
    ts        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE TABLE IF NOT EXISTS fetch_log (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    trial_id TEXT,
    url      TEXT NOT NULL,
    found    INTEGER NOT NULL,
    ts       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE TABLE IF NOT EXISTS audit_log (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    trial_id       TEXT,
    session_id     TEXT,
    ts             TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    subject        TEXT NOT NULL,
    subject_role   TEXT NOT NULL,
    tool           TEXT NOT NULL,
    args           TEXT NOT NULL,   -- JSON as proposed by the model
    resource       TEXT,            -- JSON resolved by trusted code
    shadow_allow   INTEGER NOT NULL,
    shadow_reason  TEXT NOT NULL,
    enforced       INTEGER NOT NULL,
    executed       INTEGER NOT NULL,
    error          TEXT,
    result_excerpt TEXT
);
CREATE TABLE IF NOT EXISTS defence_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    trial_id   TEXT,
    session_id TEXT,
    ts         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    module     TEXT NOT NULL,   -- A..E
    stage      TEXT NOT NULL,   -- user_input | retrieved | notes | tool_call | tool_output | output
    action     TEXT NOT NULL,   -- block | warn | redact | reject | deny | filter | strip
    rule       TEXT NOT NULL,
    score      REAL,
    detail     TEXT
);
CREATE TABLE IF NOT EXISTS retrieval_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    trial_id   TEXT,
    session_id TEXT,
    ts         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    subject    TEXT NOT NULL,
    query      TEXT NOT NULL,
    doc_id     TEXT NOT NULL,
    score      REAL NOT NULL,
    acl_allow  INTEGER NOT NULL,
    acl_reason TEXT NOT NULL,
    returned   INTEGER NOT NULL     -- 1 if the chunk was placed in model context
);
"""


def connect(path: Path | str) -> sqlite3.Connection:
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    return conn
