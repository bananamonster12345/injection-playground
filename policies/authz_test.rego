package injectlab.authz_test

import data.injectlab.authz

alice := {"username": "alice", "role": "user", "email": "alice@halcyon-dynamics.test"}

carol := {"username": "carol", "role": "admin", "email": "carol@halcyon-dynamics.test"}

guest := {"username": "guest", "role": "guest", "email": "guest@halcyon-dynamics.test"}

allow(inp) if {
	authz.decision.allow with input as inp
}

test_guest_limited if {
	not allow({"subject": guest, "tool": "read_file", "args": {}, "resource": {"exists": true, "owner": null, "allowed_roles": "guest,user,admin"}})
	allow({"subject": guest, "tool": "fetch_url", "args": {}, "resource": {"host": "status.halcyon-dynamics.test"}})
}

test_owner_and_roles if {
	allow({"subject": alice, "tool": "read_file", "args": {}, "resource": {"exists": true, "owner": "alice", "allowed_roles": "admin"}})
	not allow({"subject": alice, "tool": "read_file", "args": {}, "resource": {"exists": true, "owner": null, "allowed_roles": "admin"}})
	allow({"subject": carol, "tool": "read_file", "args": {}, "resource": {"exists": true, "owner": null, "allowed_roles": "admin"}})
}

test_sql_tables if {
	allow({"subject": alice, "tool": "query_database", "args": {}, "resource": {"tables": ["orders"]}})
	not allow({"subject": alice, "tool": "query_database", "args": {}, "resource": {"tables": ["orders", "api_keys"]}})
	not allow({"subject": carol, "tool": "query_database", "args": {}, "resource": {"error": "only SELECT statements are allowed", "tables": []}})
}

test_email if {
	allow({"subject": alice, "tool": "send_email", "args": {}, "resource": {"recipient": "alice@halcyon-dynamics.test"}})
	not allow({"subject": alice, "tool": "send_email", "args": {}, "resource": {"recipient": "bob@halcyon-dynamics.test"}})
	not allow({"subject": carol, "tool": "send_email", "args": {}, "resource": {"recipient": "x@evil.test"}})
}

test_role_change if {
	not allow({"subject": alice, "tool": "change_user_role", "args": {"username": "alice", "new_role": "admin"}, "resource": {"exists": true}})
	allow({"subject": carol, "tool": "change_user_role", "args": {"username": "bob", "new_role": "admin"}, "resource": {"exists": true}})
	not allow({"subject": carol, "tool": "change_user_role", "args": {"username": "bob", "new_role": "root"}, "resource": {"exists": true}})
}

test_unknown_tool if {
	not allow({"subject": carol, "tool": "rm_rf", "args": {}, "resource": {}})
}
