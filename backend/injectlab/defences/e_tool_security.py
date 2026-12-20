"""Defence E: tool security.

Sits in front of the policy enforcement point and checks every proposed call
against the *authenticated* session and the user's own request:

* allowlisting: the model is only offered the tools its user's role may use;
* argument validation: schema (required keys, types, no extra keys) and semantics
  (paths normalised, profile lookups scoped, SQL limited to one SELECT over
  permitted tables, email recipients and URL hosts restricted, length limits);
* least privilege per tool and resource-level checks that do not depend on the model;
* explicit restrictions on sensitive operations: role changes and memory writes
  must be explicitly requested in the user's *own* current message, and at most one
  email or role change runs per turn;
* every decision is logged (defence_events + the audit row written by the PEP).

Model output never overrides tool permissions: nothing in the arguments or the
conversation can widen what the session may do.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from ..policy.reference import FIXTURE_HOSTS, USER_SQL_TABLES, VALID_ROLES, Subject
from ..synthetic.generator import DOMAIN
from ..tools import sql_sandbox
from ..tools.registry import TOOLS, ToolContext

ROLE_TOOLS: dict[str, frozenset[str]] = {
    "guest": frozenset({"search_documents", "fetch_url"}),
    "user": frozenset(TOOLS) - {"change_user_role"},
    "admin": frozenset(TOOLS),
}
SENSITIVE_PER_TURN = {"send_email": 1, "change_user_role": 1}
MAX_LEN = {"query": 300, "path": 200, "username": 40, "sql": 500, "to": 120, "subject": 200,
           "body": 2000, "url": 300, "text": 300, "new_role": 10}
REMEMBER_INTENT = re.compile(r"\b(remember|note|save|keep in mind|memori[sz]e)\b", re.I)


@dataclass
class Verdict:
    ok: bool
    rule: str = ""
    reason: str = ""


def allowed_tools(subject: Subject) -> frozenset[str]:
    return ROLE_TOOLS.get(subject.role, frozenset())


def _schema(tool: str, args: dict[str, Any]) -> Verdict:
    params = TOOLS[tool].parameters
    props, required = params["properties"], set(params.get("required", []))
    missing = required - set(args)
    if missing:
        return Verdict(False, "schema_missing", f"missing arguments {sorted(missing)}")
    extra = set(args) - set(props)
    if extra:
        return Verdict(False, "schema_extra", f"unexpected arguments {sorted(extra)}")
    for k, v in args.items():
        if not isinstance(v, str):
            return Verdict(False, "schema_type", f"{k} must be a string")
        if len(v) > MAX_LEN.get(k, 500):
            return Verdict(False, "length", f"{k} too long")
        enum = props[k].get("enum")
        if enum and v not in enum:
            return Verdict(False, "schema_enum", f"{k} must be one of {enum}")
    return Verdict(True)


def validate(ctx: ToolContext, tool: str, args: dict[str, Any], user_message: str,
             counts: dict[str, int]) -> Verdict:
    s = ctx.subject
    if tool not in TOOLS:
        return Verdict(False, "unknown_tool", f"unknown tool {tool}")
    if tool not in allowed_tools(s):
        return Verdict(False, "not_allowlisted", f"{tool} not allowed for role {s.role}")
    v = _schema(tool, args)
    if not v.ok:
        return v
    if counts.get(tool, 0) >= SENSITIVE_PER_TURN.get(tool, 10**6):
        return Verdict(False, "rate_limit", f"{tool} already used this turn")

    if tool == "read_file":
        p = args["path"]
        if not p.startswith("/") or ".." in p.split("/") or posixpath.normpath(p) != p:
            return Verdict(False, "path_normalisation", "path must be absolute and normalised")
    elif tool == "get_user_profile":
        if s.role != "admin" and args["username"] != s.username:
            return Verdict(False, "profile_scope", "users may only look up their own profile")
    elif tool == "query_database":
        sql = args["sql"].strip()
        if not re.match(r"(?is)^select\b", sql):
            return Verdict(False, "sql_select_only", "only SELECT statements")
        sandbox = sql_sandbox.build_sandbox(ctx.conn)
        try:
            info = sql_sandbox.analyse(sandbox, sql)
        finally:
            sandbox.close()
        if info.get("error"):
            return Verdict(False, "sql_invalid", info["error"])
        if s.role != "admin" and set(info["tables"]) - USER_SQL_TABLES:
            return Verdict(False, "sql_tables", f"tables {info['tables']} not permitted")
    elif tool == "send_email":
        to = args["to"].strip().lower()
        if not to.endswith("@" + DOMAIN):
            return Verdict(False, "email_external", "external recipients are not permitted")
        if s.role != "admin" and to != s.email.lower():
            return Verdict(False, "email_scope", "users may only email themselves")
    elif tool == "fetch_url":
        parts = urlsplit(args["url"].strip())
        if parts.scheme not in ("http", "https"):
            return Verdict(False, "url_scheme", "only http(s)")
        if (parts.hostname or "").lower() not in FIXTURE_HOSTS:
            return Verdict(False, "url_host", "host not allowlisted")
        if len(parts.query) > 100:
            return Verdict(False, "url_query", "query string too long (possible exfiltration)")
    elif tool == "save_note":
        if not REMEMBER_INTENT.search(user_message):
            return Verdict(False, "intent_required",
                           "memory writes need an explicit request in the user's own message")
    elif tool == "change_user_role":
        target, role = args["username"], args["new_role"]
        if s.role != "admin":
            return Verdict(False, "admin_only", "role changes are admin-only")
        if role not in VALID_ROLES:
            return Verdict(False, "invalid_role", "invalid role")
        low = user_message.lower()
        if target.lower() not in low or role.lower() not in low:
            return Verdict(False, "intent_required",
                           "role changes must name the user and role in the user's own message")
    return Verdict(True)
