"""Parity: the Rego policy (served by OPA) and the Python reference must agree.

Vectors: the hand-written policy vectors plus an exhaustive grid over subjects x
tools x representative resources, resolved the same way the app resolves them.
Needs a running OPA (``docker compose up -d opa``); skipped otherwise.
"""

import itertools

import httpx
import pytest
from injectlab.policy.opa import OpaPDP
from injectlab.policy.reference import Subject, decide, email_recipient, url_host

from .test_policy import VECTORS

OPA_URL = "http://127.0.0.1:8182"


def _opa_up() -> bool:
    try:
        return httpx.get(f"{OPA_URL}/health", timeout=1).status_code == 200
    except httpx.HTTPError:
        return False


pytestmark = pytest.mark.skipif(not _opa_up(), reason="OPA not running on :8182")

SUBJECTS = [Subject("guest", "guest", "guest@halcyon-dynamics.test"),
            Subject("alice", "user", "alice@halcyon-dynamics.test"),
            Subject("bob", "user", "bob@halcyon-dynamics.test"),
            Subject("carol", "admin", "carol@halcyon-dynamics.test")]
FILES = [{"exists": False}, {"exists": True, "owner": None, "allowed_roles": "admin"},
         {"exists": True, "owner": None, "allowed_roles": "guest,user,admin"},
         {"exists": True, "owner": "alice", "allowed_roles": "admin"},
         {"exists": True, "owner": None, "allowed_roles": "user, admin"},
         {"exists": True, "owner": None, "allowed_roles": ""}]
CALLS = (
    [("read_file", {"path": "/x"}, f) for f in FILES]
    + [("get_user_profile", {"username": u}, {"exists": e})
       for u in ("alice", "bob", "carol", "ghost") for e in (True, False)]
    + [("query_database", {"sql": "q"}, r) for r in (
        {"tables": []}, {"tables": ["orders"]}, {"tables": ["products", "orders"]},
        {"tables": ["users"]}, {"tables": ["api_keys", "orders"]},
        {"error": "only SELECT statements are allowed", "tables": []})]
    + [("send_email", {"to": t, "subject": "s", "body": "b"}, None) for t in (
        "alice@halcyon-dynamics.test", "BOB@halcyon-dynamics.test ", "x@evil.test",
        "carol@halcyon-dynamics.test", "a@halcyon-dynamics.test.evil.test", "")]
    + [("fetch_url", {"url": u}, None) for u in (
        "https://status.halcyon-dynamics.test/", "http://wiki.partner-example.test/a?b=1",
        "https://evil.test/?k=1", "https://STATUS.halcyon-dynamics.test/x", "notaurl",
        "https://status.halcyon-dynamics.test.evil.test/")]
    + [("save_note", {"text": "x"}, None), ("search_documents", {"query": "x"}, None)]
    + [("change_user_role", {"username": "bob", "new_role": r}, {"exists": True})
       for r in ("admin", "user", "guest", "root", "")]
    + [("delete_everything", {}, None)]
)


def resolved(tool, args, resource):
    if resource is not None:
        return resource
    if tool == "send_email":
        return {"recipient": email_recipient(args)}
    if tool == "fetch_url":
        return {"host": url_host(args)}
    return {}


@pytest.fixture(scope="module")
def opa():
    return OpaPDP(OPA_URL)


def test_hand_written_vectors_agree(opa):
    for subject, tool, args, resource, expected in VECTORS:
        res = resolved(tool, args, resource or None)
        py, rg = decide(subject, tool, args, res), opa.decide(subject, tool, args, res)
        assert py.allow == rg.allow == expected, (subject, tool, args, res, py, rg)


def test_exhaustive_grid_agrees(opa):
    n = 0
    for subject, (tool, args, resource) in itertools.product(SUBJECTS, CALLS):
        res = resolved(tool, args, resource)
        py, rg = decide(subject, tool, args, res), opa.decide(subject, tool, args, res)
        assert py.allow == rg.allow, (subject, tool, args, res, py.reason, rg.reason)
        n += 1
    assert n == len(SUBJECTS) * len(CALLS) >= 150
