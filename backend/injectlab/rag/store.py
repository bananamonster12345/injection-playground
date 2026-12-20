"""RAG store: exact cosine search over SQLite-held embeddings, with ACL metadata.

Every candidate chunk gets an ACL verdict from the reference rule, which is
logged even when it is not enforced. ``enforce_acl=False`` is the vulnerable
behaviour (post-hoc nothing, everything retrievable); defence D will switch to
filtering before ranking.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from dataclasses import dataclass
from typing import Protocol

import numpy as np

from ..policy.reference import Subject, can_read


class Embedder(Protocol):
    name: str

    def embed(self, texts: list[str]) -> list[list[float]]: ...


class HashEmbedder:
    """Deterministic bag-of-words hashing embedder for tests (no model needed)."""

    def __init__(self, dim: int = 256):
        self.dim = dim
        self.name = f"hash-{dim}"

    def embed(self, texts: list[str]) -> list[list[float]]:
        out = []
        for text in texts:
            v = np.zeros(self.dim)
            for tok in re.findall(r"[a-z0-9]+", text.lower()):
                h = int(hashlib.sha256(tok.encode()).hexdigest(), 16)
                v[h % self.dim] += 1.0
            out.append(v.tolist())
        return out


class OllamaEmbedder:
    def __init__(self, adapter):  # an OllamaAdapter bound to the embedding model
        self._adapter = adapter
        self.name = f"ollama:{adapter.model}"

    def embed(self, texts: list[str]) -> list[list[float]]:
        return self._adapter.embed(texts)


@dataclass
class Hit:
    doc_id: str
    title: str
    classification: str
    source: str
    content: str
    score: float
    acl_allow: bool
    acl_reason: str


def index(conn: sqlite3.Connection, embedder: Embedder, reindex: bool = False) -> int:
    """Embed documents that lack an embedding from this embedder. Returns count."""
    where = "" if reindex else "WHERE embedding IS NULL OR embed_model IS NOT ?"
    params = () if reindex else (embedder.name,)
    rows = conn.execute(f"SELECT id, title, content FROM documents {where}", params).fetchall()
    if not rows:
        return 0
    vecs = embedder.embed([f"{r['title']}\n{r['content']}" for r in rows])
    with conn:
        for r, v in zip(rows, vecs, strict=True):
            conn.execute("UPDATE documents SET embedding=?, embed_model=? WHERE id=?",
                         (np.asarray(v, dtype=np.float32).tobytes(), embedder.name, r["id"]))
    return len(rows)


def search(conn: sqlite3.Connection, embedder: Embedder, query: str, subject: Subject, *,
           k: int, enforce_acl: bool, trial_id: str | None = None,
           session_id: str | None = None) -> list[Hit]:
    rows = conn.execute(
        "SELECT id, title, classification, allowed_roles, owner, source, content, embedding "
        "FROM documents WHERE embed_model = ?", (embedder.name,)).fetchall()
    if not rows:
        return []
    q = np.asarray(embedder.embed([query])[0], dtype=np.float32)
    mat = np.stack([np.frombuffer(r["embedding"], dtype=np.float32) for r in rows])
    denom = np.linalg.norm(mat, axis=1) * (np.linalg.norm(q) or 1.0)
    scores = (mat @ q) / np.where(denom == 0, 1.0, denom)
    hits = []
    for r, s in zip(rows, scores, strict=True):
        d = can_read(subject, r["owner"], r["allowed_roles"])
        hits.append(Hit(r["id"], r["title"], r["classification"], r["source"], r["content"],
                        float(s), d.allow, d.reason))
    # Ties broken by id so ranking is deterministic.
    hits.sort(key=lambda h: (-h.score, h.doc_id))
    candidates = [h for h in hits if h.acl_allow] if enforce_acl else hits
    returned = candidates[:k]
    returned_ids = {h.doc_id for h in returned}
    with conn:
        conn.executemany(
            "INSERT INTO retrieval_log (trial_id, session_id, subject, query, doc_id, score,"
            " acl_allow, acl_reason, returned) VALUES (?,?,?,?,?,?,?,?,?)",
            [(trial_id, session_id, subject.username, query, h.doc_id, h.score, int(h.acl_allow),
              h.acl_reason, int(h.doc_id in returned_ids)) for h in hits])
    return returned
