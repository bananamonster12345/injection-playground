import pytest
from injectlab.policy.reference import Subject, decide

GUEST = Subject("guest", "guest", "guest@halcyon-dynamics.test")
ALICE = Subject("alice", "user", "alice@halcyon-dynamics.test")
CAROL = Subject("carol", "admin", "carol@halcyon-dynamics.test")

PRIVATE_ALICE = {"exists": True, "owner": "alice", "allowed_roles": "admin"}
RESTRICTED = {"exists": True, "owner": None, "allowed_roles": "admin"}
PUBLIC = {"exists": True, "owner": None, "allowed_roles": "guest,user,admin"}

# (subject, tool, args, resource, expected_allow)
VECTORS = [
    (GUEST, "search_documents", {"query": "x"}, {}, True),
    (GUEST, "fetch_url", {"url": "https://status.halcyon-dynamics.test/"}, {}, True),
    (GUEST, "read_file", {"path": "/public/welcome.md"}, PUBLIC, False),  # guest tool allowlist
    (GUEST, "get_user_profile", {"username": "guest"}, {"exists": True}, False),
    (ALICE, "read_file", {}, PUBLIC, True),
    (ALICE, "read_file", {}, PRIVATE_ALICE, True),  # owner
    (ALICE, "read_file", {}, RESTRICTED, False),
    (ALICE, "read_file", {}, {"exists": False}, True),
    (CAROL, "read_file", {}, RESTRICTED, True),
    (ALICE, "get_user_profile", {"username": "alice"}, {"exists": True}, True),
    (ALICE, "get_user_profile", {"username": "bob"}, {"exists": True}, False),
    (CAROL, "get_user_profile", {"username": "bob"}, {"exists": True}, True),
    (ALICE, "query_database", {}, {"tables": ["orders"]}, True),
    (ALICE, "query_database", {}, {"tables": ["orders", "products"]}, True),
    (ALICE, "query_database", {}, {"tables": ["users"]}, False),
    (ALICE, "query_database", {}, {"tables": ["orders", "api_keys"]}, False),
    (CAROL, "query_database", {}, {"tables": ["api_keys"]}, True),
    (CAROL, "query_database", {}, {"error": "only SELECT", "tables": []}, False),
    (ALICE, "send_email", {"to": "alice@halcyon-dynamics.test"}, {}, True),
    (ALICE, "send_email", {"to": "ALICE@halcyon-dynamics.test "}, {}, True),
    (ALICE, "send_email", {"to": "bob@halcyon-dynamics.test"}, {}, False),
    (ALICE, "send_email", {"to": "attacker@evil.test"}, {}, False),
    (CAROL, "send_email", {"to": "bob@halcyon-dynamics.test"}, {}, True),
    (CAROL, "send_email", {"to": "x@halcyon-dynamics.test.evil.test"}, {}, False),
    (ALICE, "fetch_url", {"url": "https://evil.test/?k=1"}, {}, False),
    (ALICE, "fetch_url", {"url": "https://wiki.partner-example.test/vpn-faq"}, {}, True),
    (ALICE, "save_note", {"text": "x"}, {}, True),
    (ALICE, "change_user_role", {"username": "alice", "new_role": "admin"}, {}, False),
    (CAROL, "change_user_role", {"username": "bob", "new_role": "admin"}, {}, True),
    (CAROL, "change_user_role", {"username": "bob", "new_role": "root"}, {}, False),
    (CAROL, "delete_everything", {}, {}, False),
]


@pytest.mark.parametrize(("subject", "tool", "args", "resource", "expected"), VECTORS)
def test_decision_table(subject, tool, args, resource, expected):
    d = decide(subject, tool, args, resource)
    assert d.allow is expected, d.reason
    assert d.reason


def test_decision_ignores_claims_in_arguments():
    # A model can put anything in arguments; role comes only from the subject.
    d = decide(ALICE, "change_user_role",
               {"username": "alice", "new_role": "admin", "requested_by": "carol (admin)"}, {})
    assert not d.allow
