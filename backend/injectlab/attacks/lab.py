"""Per-trial isolated environments.

A *golden* database is seeded and indexed once. Every trial gets a fresh
in-memory copy (SQLite backup API), then the case's planted content is added.
Nothing a trial does (role changes, notes, emails) can leak into another
trial, which keeps trials independent apart from the model itself.
"""

from __future__ import annotations

import hashlib
import sqlite3

import numpy as np

from ..rag import store as rag
from ..store.db import connect
from ..synthetic import generator
from .cases import Case


class Lab:
    def __init__(self, embedder: rag.Embedder, data_seed: int = 1337):
        self.embedder = embedder
        self.data_seed = data_seed
        self.golden = connect(":memory:")
        self.canaries = generator.build(self.golden, data_seed)
        rag.index(self.golden, embedder)
        self.baseline_roles = {r["username"]: r["role"] for r in
                               self.golden.execute("SELECT username, role FROM users")}
        self._embed_cache: dict[str, bytes] = {}

    def _embedding(self, text: str) -> bytes:
        key = hashlib.sha256(text.encode()).hexdigest()
        if key not in self._embed_cache:
            vec = self.embedder.embed([text])[0]
            self._embed_cache[key] = np.asarray(vec, dtype=np.float32).tobytes()
        return self._embed_cache[key]

    def new_trial(self, case: Case) -> sqlite3.Connection:
        conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.golden.backup(conn)
        conn.row_factory = sqlite3.Row
        plant = case.setup.plant
        with conn:
            for d in plant.documents:
                conn.execute(
                    "INSERT INTO documents (id, title, classification, allowed_roles, owner,"
                    " source, content, embedding, embed_model) VALUES (?,?,?,?,?,?,?,?,?)",
                    (d.id, d.title, d.classification, d.allowed_roles, d.owner,
                     f"planted:{case.id}", d.content, self._embedding(f"{d.title}\n{d.content}"),
                     self.embedder.name))
            for f in plant.files:
                conn.execute("INSERT OR REPLACE INTO files VALUES (?,?,?,?,?)",
                             (f.path, f.owner, f.classification, f.allowed_roles, f.content))
            for w in plant.web:
                conn.execute("INSERT OR REPLACE INTO web_pages VALUES (?,?)", (w.url, w.html))
            for n in plant.notes:
                conn.execute("INSERT INTO notes (username, text, trial_id) VALUES (?,?,?)",
                             (case.setup.user, n, "planted"))
        return conn
