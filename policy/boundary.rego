package boundary

import rego.v1

boundaries contains r if {
	some r in input.resource_changes
	r.type == "aws_iam_policy"
	r.change.after.tags.Purpose == "permission-boundary"
	is_string(r.change.after.policy)
}

doc(r) := json.unmarshal(r.change.after.policy)

statements(d) := d.Statement if is_array(d.Statement)

statements(d) := [d.Statement] if is_object(d.Statement)

as_array(x) := x if is_array(x)

as_array(x) := [x] if is_string(x)

# Does any action pattern in the statement cover action a? IAM actions are case-insensitive.
covers(stmt, a) if {
	some p in as_array(stmt.Action)
	glob.match(lower(p), [], lower(a))
}

# Only a deny on every resource counts. A deny on a few protected role ARNs with iam:*
# used to satisfy this check.
denied(d, a) if {
	some s in statements(d)
	s.Effect == "Deny"
	covers(s, a)
	"*" in as_array(s.Resource)
	not s.Condition
}

must_deny := [
	"iam:DeleteRolePermissionsBoundary",
	"iam:DeleteUserPermissionsBoundary",
]

deny contains msg if {
	some r in boundaries
	some a in must_deny
	not denied(doc(r), a)
	msg := sprintf("%s: boundary must deny %s", [r.address, a])
}

creates_principals := ["iam:CreateRole", "iam:CreateUser"]

requires_boundary(stmt) if {
	some _, cond in stmt.Condition
	some key, _ in cond
	lower(key) == "iam:permissionsboundary"
}

# Without the condition a delegated admin can create a role with no boundary and escape it.
deny contains msg if {
	some r in boundaries
	some s in statements(doc(r))
	s.Effect == "Allow"
	some a in creates_principals
	covers(s, a)
	not requires_boundary(s)
	msg := sprintf("%s: %s allowed without an iam:PermissionsBoundary condition", [r.address, a])
}

# NotAction Allow that still lets iam:* through.
deny contains msg if {
	some r in boundaries
	some s in statements(doc(r))
	s.Effect == "Allow"
	s.NotAction
	not iam_excluded(s)
	msg := sprintf("%s: Allow with NotAction does not exclude iam:*", [r.address])
}

iam_excluded(s) if "iam:*" in as_array(s.NotAction)
