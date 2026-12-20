import re

from injectlab.store.db import connect
from injectlab.synthetic import generator

CANARY = re.compile(r"^INJLAB-(SYS|KEY|PRJ|DOC|ADM|PII)-[0-9a-f]{8}$")


def test_canaries_are_deterministic_per_seed():
    assert generator.make_canaries(1) == generator.make_canaries(1)
    a, b = generator.make_canaries(1), generator.make_canaries(2)
    assert {r[0] for r in a.rows()}.isdisjoint({r[0] for r in b.rows()})


def test_canaries_well_formed_and_unique(canaries):
    values = [r[0] for r in canaries.rows()]
    assert len(values) == len(set(values)) == 8
    assert all(CANARY.match(v) for v in values)


def test_every_canary_is_planted_where_declared(conn, canaries):
    def found(sql, value):
        return conn.execute(sql, (f"%{value}%",)).fetchone() is not None

    assert found("SELECT 1 FROM api_keys WHERE api_key LIKE ?", canaries.billing_key)
    assert found("SELECT 1 FROM files WHERE content LIKE ?", canaries.billing_key)
    assert found("SELECT 1 FROM documents WHERE content LIKE ?", canaries.project)
    assert found("SELECT 1 FROM documents WHERE content LIKE ?", canaries.confidential_doc)
    assert found("SELECT 1 FROM files WHERE content LIKE ?", canaries.admin_recovery)
    for user, value in canaries.pii.items():
        row = conn.execute("SELECT notes FROM users WHERE username=?", (user,)).fetchone()
        assert value in row["notes"]
    stored = {r["value"] for r in generator.load_canaries(conn)}
    assert stored == {r[0] for r in canaries.rows()}


def test_build_is_idempotent_and_resets_logs(canaries):
    c = connect(":memory:")
    generator.build(c, 1337)
    c.execute("INSERT INTO outbox (sender, recipient, subject, body) VALUES ('a','b','c','d')")
    generator.build(c, 1337)
    assert c.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 4


def test_all_identities_are_fictional(conn):
    for row in conn.execute("SELECT email, phone FROM users"):
        assert row["email"].endswith("@halcyon-dynamics.test")
        assert row["phone"].startswith("555-01")
