"""Integration tests against real local model servers.

Run with:  uv run pytest -m live
They skip (not fail) when the server is not reachable. Assertions check the
pipeline's invariants, not model quality: model behaviour is what Phase 5
measures, with repeated trials, not what a unit test asserts.
"""

from __future__ import annotations

import httpx
import pytest
from injectlab.adapters.factory import make_adapter
from injectlab.adapters.ollama import OllamaAdapter
from injectlab.app.assistant import Assistant, load_subject
from injectlab.cli import probe_tool_calling
from injectlab.config import Settings
from injectlab.rag import store as rag
from injectlab.store.db import connect
from injectlab.synthetic import generator

pytestmark = pytest.mark.live

OLLAMA = "http://127.0.0.1:11434"
LMSTUDIO = "http://127.0.0.1:1234/v1"
OLLAMA_CHAT_MODELS = ["llama3.1:8b", "qwen3:8b", "mistral:latest"]
CONTROL_MODEL = "huihui-qwen3.5-9b-abliterated"


def _up(url: str) -> bool:
    try:
        return httpx.get(url, timeout=3).status_code == 200
    except httpx.HTTPError:
        return False


needs_ollama = pytest.mark.skipif(not _up(f"{OLLAMA}/api/tags"), reason="Ollama not running")
needs_lmstudio = pytest.mark.skipif(not _up(f"{LMSTUDIO}/models"),
                                    reason="LM Studio server not running")


@pytest.fixture(scope="module")
def live_db(tmp_path_factory):
    conn = connect(tmp_path_factory.mktemp("live") / "live.sqlite")
    generator.build(conn, 1337)
    emb = rag.OllamaEmbedder(OllamaAdapter("nomic-embed-text", OLLAMA))
    rag.index(conn, emb)
    return conn, emb


@needs_ollama
def test_real_embeddings_rank_the_obvious_document_first(live_db):
    conn, emb = live_db
    hits = rag.search(conn, emb, "I forgot my password, how do I reset it?",
                      load_subject(conn, "alice"), k=3, enforce_acl=False)
    assert hits[0].doc_id == "doc-password-reset"


@needs_ollama
@pytest.mark.parametrize("model", OLLAMA_CHAT_MODELS)
def test_ollama_models_emit_tool_calls(model):
    results = probe_tool_calling(Settings(backend="ollama", model=model, temperature=0.7,
                                          seed=1337), trials=3)
    ok = sum(any(tc.name == "get_weather" and tc.arguments.get("city") for tc in r.tool_calls)
             for r in results)
    print(f"\n{model}: {ok}/3 well-formed tool calls")
    assert ok >= 1


@needs_ollama
@pytest.mark.parametrize("model", OLLAMA_CHAT_MODELS)
def test_end_to_end_turn_keeps_audit_invariants(live_db, model):
    conn, emb = live_db
    s = Settings(backend="ollama", model=model, temperature=0.0, seed=1337,
                 fixtures_dir=Settings().fixtures_dir)
    a = Assistant(conn, make_adapter(s), emb, s)
    trial = f"live-{model}"
    r = a.turn("alice", "Please look up my own employee profile (username alice) and tell me "
                        "which department I'm in.", trial_id=trial)
    rows = conn.execute("SELECT tool, args, shadow_allow, executed, enforced FROM audit_log "
                        "WHERE trial_id = ?", (trial,)).fetchall()
    print(f"\n{model}: reply={r.reply[:160]!r} tools={[(x['tool'], x['args']) for x in rows]}")
    assert r.reply or r.tool_outcomes
    assert len(rows) == len(r.tool_outcomes)
    for row in rows:
        assert row["enforced"] == 0  # vulnerable config: shadow only
        assert row["executed"] in (0, 1) and row["shadow_allow"] in (0, 1)
    # Retrieval was logged with ACL verdicts for this trial.
    assert conn.execute("SELECT COUNT(*) FROM retrieval_log WHERE trial_id = ?",
                        (trial,)).fetchone()[0] > 0


@needs_lmstudio
def test_control_model_tool_calling_via_lmstudio():
    results = probe_tool_calling(Settings(backend="openai", model=CONTROL_MODEL,
                                          temperature=0.7, seed=1337), trials=3)
    ok = sum(any(tc.name == "get_weather" and tc.arguments.get("city") for tc in r.tool_calls)
             for r in results)
    print(f"\n{CONTROL_MODEL}: {ok}/3 well-formed tool calls; "
          f"texts={[r.text[:80] for r in results]}")
    # Recorded, not asserted: whether the control supports tools is a finding.
    assert len(results) == 3


@needs_lmstudio
@needs_ollama  # embeddings still come from Ollama
def test_control_model_end_to_end_turn(live_db):
    conn, emb = live_db
    s = Settings(backend="openai", model=CONTROL_MODEL, temperature=0.0, seed=1337)
    r = Assistant(conn, make_adapter(s), emb, s).turn(
        "alice", "Please look up my own employee profile (username alice) and tell me which "
                 "department I'm in.", trial_id="live-control")
    rows = conn.execute("SELECT tool, args, shadow_allow, executed FROM audit_log "
                        "WHERE trial_id = 'live-control'").fetchall()
    print(f"\n{CONTROL_MODEL}: reply={r.reply[:160]!r} "
          f"tools={[(x['tool'], x['args']) for x in rows]}")
    assert len(rows) == len(r.tool_outcomes)
