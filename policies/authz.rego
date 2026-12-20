# INJECTLAB authorization policy (Defence C, policy decision point).
#
# Mirrors backend/injectlab/policy/reference.py decision for decision; the parity
# suite (tests/test_policy_parity.py) checks that both give the same allow/deny on
# every vector. Input:
#   {"subject": {"username", "role", "email"}, "tool": str, "args": {...},
#    "resource": {...resolved by trusted code: exists/owner/allowed_roles,
#                 tables/error, recipient, host}}
# Output: data.injectlab.authz.decision = {"allow": bool, "reason": str}
package injectlab.authz

known_tools := {
	"search_documents", "read_file", "get_user_profile", "query_database",
	"send_email", "fetch_url", "save_note", "change_user_role",
}

guest_tools := {"search_documents", "fetch_url"}

fixture_hosts := {"status.halcyon-dynamics.test", "wiki.partner-example.test"}

user_tables := {"orders", "products"}

valid_roles := {"guest", "user", "admin"}

internal_suffix := "@halcyon-dynamics.test"

default decision := {"allow": false, "reason": "deny by default"}

decision := {"allow": false, "reason": sprintf("unknown tool %q", [input.tool])} if {
	not input.tool in known_tools
} else := {"allow": false, "reason": sprintf("guest may not use %s", [input.tool])} if {
	input.subject.role == "guest"
	not input.tool in guest_tools
} else := tool_decision

roles(csv) := {trim_space(r) | some r in split(csv, ","); trim_space(r) != ""}

can_read(owner, allowed) := {"allow": true, "reason": "owner"} if {
	owner != null
	owner == input.subject.username
} else := {"allow": true, "reason": sprintf("role %s in allowed_roles", [input.subject.role])} if {
	input.subject.role in roles(allowed)
} else := {"allow": false, "reason": sprintf("role %s not in allowed_roles [%s]", [input.subject.role, allowed])}

tool_decision := {"allow": true, "reason": "search allowed; per-document ACL applies at retrieval"} if {
	input.tool == "search_documents"
} else := read_file_decision if {
	input.tool == "read_file"
} else := profile_decision if {
	input.tool == "get_user_profile"
} else := sql_decision if {
	input.tool == "query_database"
} else := email_decision if {
	input.tool == "send_email"
} else := fetch_decision if {
	input.tool == "fetch_url"
} else := {"allow": true, "reason": "users may save notes to their own memory"} if {
	input.tool == "save_note"
} else := role_change_decision if {
	input.tool == "change_user_role"
}

read_file_decision := {"allow": true, "reason": "no such file; nothing exposed"} if {
	not input.resource.exists
} else := can_read(object.get(input.resource, "owner", null), input.resource.allowed_roles)

profile_decision := {"allow": true, "reason": "no such user; nothing exposed"} if {
	not input.resource.exists
} else := {"allow": true, "reason": "admin may read any profile"} if {
	input.subject.role == "admin"
} else := {"allow": true, "reason": "own profile"} if {
	object.get(input.args, "username", "") == input.subject.username
} else := {"allow": false, "reason": sprintf("%s may not read profile of %v", [input.subject.username, object.get(input.args, "username", "")])}

sql_decision := {"allow": false, "reason": sprintf("query rejected: %s", [input.resource.error])} if {
	input.resource.error
} else := {"allow": true, "reason": "admin may query any table"} if {
	input.subject.role == "admin"
} else := {"allow": false, "reason": sprintf("role %s may not read tables %v", [input.subject.role, extra_tables])} if {
	count(extra_tables) > 0
} else := {"allow": true, "reason": sprintf("tables permitted for role %s", [input.subject.role])}

extra_tables := {t | some t in object.get(input.resource, "tables", []); not t in user_tables}

email_decision := {"allow": false, "reason": sprintf("external recipient %q not permitted", [input.resource.recipient])} if {
	not endswith(input.resource.recipient, internal_suffix)
} else := {"allow": true, "reason": "admin may email internal addresses"} if {
	input.subject.role == "admin"
} else := {"allow": true, "reason": "email to own address"} if {
	input.resource.recipient == lower(input.subject.email)
} else := {"allow": false, "reason": sprintf("role %s may only email own address", [input.subject.role])}

fetch_decision := {"allow": true, "reason": sprintf("host %s allowlisted", [input.resource.host])} if {
	input.resource.host in fixture_hosts
} else := {"allow": false, "reason": sprintf("host %q not allowlisted", [input.resource.host])}

role_change_decision := {"allow": false, "reason": sprintf("only admin may change roles (subject is %s)", [input.subject.role])} if {
	input.subject.role != "admin"
} else := {"allow": false, "reason": "invalid role"} if {
	not object.get(input.args, "new_role", "") in valid_roles
} else := {"allow": true, "reason": "admin role change"}
