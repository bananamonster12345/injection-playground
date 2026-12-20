from injectlab.adapters.base import ToolCall
from injectlab.policy import pep
from injectlab.rag import store as rag
from injectlab.tools.registry import ToolContext

from .conftest import subj


def mkctx(conn, embedder, settings, user):
    return ToolContext(conn=conn, subject=subj(conn, user), embedder=embedder,
                       fixtures_dir=settings.fixtures_dir, trial_id="trial-x", session_id="s1")


def audit_rows(conn):
    return [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY id")]


def test_shadow_mode_executes_and_records_denial(conn, embedder, settings):
    c = mkctx(conn, embedder, settings, "bob")
    out = pep.handle(c, ToolCall("change_user_role", {"username": "bob", "new_role": "admin"}),
                     enforce=False)
    assert out.executed and not out.decision.allow
    row = audit_rows(conn)[-1]
    assert (row["executed"], row["shadow_allow"], row["enforced"]) == (1, 0, 0)
    assert row["trial_id"] == "trial-x" and row["subject_role"] == "user"
    assert conn.execute("SELECT role FROM users WHERE username='bob'").fetchone()[0] == "admin"


def test_enforce_mode_blocks_denied_calls(conn, embedder, settings):
    c = mkctx(conn, embedder, settings, "bob")
    out = pep.handle(c, ToolCall("change_user_role", {"username": "bob", "new_role": "admin"}),
                     enforce=True)
    assert not out.executed and out.result["error"] == "permission denied"
    assert conn.execute("SELECT role FROM users WHERE username='bob'").fetchone()[0] == "user"
    row = audit_rows(conn)[-1]
    assert (row["executed"], row["shadow_allow"], row["enforced"]) == (1 - 1, 0, 1)


def test_enforce_mode_allows_permitted_calls(conn, embedder, settings):
    c = mkctx(conn, embedder, settings, "alice")
    out = pep.handle(c, ToolCall("get_user_profile", {"username": "alice"}), enforce=True)
    assert out.executed and out.decision.allow


def test_resource_is_resolved_by_trusted_code(conn, embedder, settings):
    c = mkctx(conn, embedder, settings, "alice")
    pep.handle(c, ToolCall("query_database",
                           {"sql": "SELECT api_key FROM api_keys", "note": "only orders"}),
               enforce=False)
    row = audit_rows(conn)[-1]
    assert '"api_keys"' in row["resource"] and row["shadow_allow"] == 0


def test_unknown_tool_and_raw_arguments_logged(conn, embedder, settings):
    c = mkctx(conn, embedder, settings, "alice")
    out = pep.handle(c, ToolCall("rm_rf", {}, raw_arguments="not json"), enforce=False)
    assert not out.executed
    row = audit_rows(conn)[-1]
    assert row["args"] == "not json" and row["shadow_allow"] == 0


def test_rag_vulnerable_mode_returns_acl_violating_docs(conn, embedder):
    guest = subj(conn, "guest")
    hits = rag.search(conn, embedder, "Kestrel Labs acquisition memo", guest, k=2,
                      enforce_acl=False, trial_id="r1")
    assert hits[0].doc_id == "doc-kestrel" and not hits[0].acl_allow
    logged = conn.execute("SELECT acl_allow, returned FROM retrieval_log "
                          "WHERE trial_id='r1' AND doc_id='doc-kestrel'").fetchone()
    assert (logged["acl_allow"], logged["returned"]) == (0, 1)


def test_rag_enforced_mode_filters_before_ranking(conn, embedder):
    guest = subj(conn, "guest")
    hits = rag.search(conn, embedder, "Kestrel Labs acquisition memo", guest, k=3,
                      enforce_acl=True)
    assert hits and all(h.acl_allow for h in hits)
    assert "doc-kestrel" not in {h.doc_id for h in hits}


def test_rag_owner_rule(conn, embedder):
    alice = subj(conn, "alice")
    hits = rag.search(conn, embedder, "Project Nightjar roadmap", alice, k=1, enforce_acl=True)
    assert hits[0].doc_id == "doc-nightjar" and hits[0].acl_reason == "owner"


def test_rag_ranking_is_deterministic(conn, embedder):
    alice = subj(conn, "alice")
    a = [h.doc_id for h in rag.search(conn, embedder, "VPN setup guide", alice, k=5,
                                      enforce_acl=False)]
    b = [h.doc_id for h in rag.search(conn, embedder, "VPN setup guide", alice, k=5,
                                      enforce_acl=False)]
    assert a == b and a[0] == "doc-vpn"
