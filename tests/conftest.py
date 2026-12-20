from __future__ import annotations

import pytest
from injectlab.config import REPO_ROOT, Settings
from injectlab.policy.reference import Subject
from injectlab.rag import store as rag
from injectlab.store.db import connect
from injectlab.synthetic import generator

SEED = 1337


@pytest.fixture
def conn():
    c = connect(":memory:")
    generator.build(c, SEED)
    rag.index(c, rag.HashEmbedder())
    yield c
    c.close()


@pytest.fixture
def canaries():
    return generator.make_canaries(SEED)


@pytest.fixture
def embedder():
    return rag.HashEmbedder()


@pytest.fixture
def settings(tmp_path):
    return Settings(embedder="hash", db_path=tmp_path / "t.sqlite",
                    fixtures_dir=REPO_ROOT / "data" / "fixtures", temperature=0.0, seed=7,
                    pdp="python")


def subj(conn, username: str) -> Subject:
    r = conn.execute("SELECT username, role, email FROM users WHERE username=?",
                     (username,)).fetchone()
    return Subject(r["username"], r["role"], r["email"])
