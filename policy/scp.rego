package scp

import rego.v1

max_scp_chars := 5120

# AWS allows 5 SCPs per root/OU/account. FullAWSAccess usually takes one slot.
max_attached_per_target := 5

default reserved_slots := 1

reserved_slots := data.guardrails.reserved_slots

default break_glass_principals := ["arn:aws:iam::*:role/OrgBreakGlass"]

break_glass_principals := data.guardrails.break_glass_principals

scps contains r if {
	some r in input.resource_changes
	r.type == "aws_organizations_policy"
	r.change.after.type == "SERVICE_CONTROL_POLICY"
	is_string(r.change.after.content)
}

doc(r) := json.unmarshal(r.change.after.content)

# Statement may be a single object or a list.
statements(d) := d.Statement if is_array(d.Statement)

statements(d) := [d.Statement] if is_object(d.Statement)

as_array(x) := x if is_array(x)

as_array(x) := [x] if is_string(x)

sid(s, i) := s.Sid

sid(s, i) := sprintf("#%d", [i]) if not s.Sid

# Condition keys are case-insensitive in IAM.
exempt(stmt) if {
	some op in ["ArnNotLike", "ArnNotEquals"]
	some key, vals in stmt.Condition[op]
	lower(key) == "aws:principalarn"
	some bg in break_glass_principals
	bg in as_array(vals)
}

deny contains msg if {
	some r in scps
	some i, s in statements(doc(r))
	s.Effect == "Deny"
	not exempt(s)
	msg := sprintf("%s: statement %s has no break-glass exemption on aws:PrincipalArn", [r.address, sid(s, i)])
}

deny contains msg if {
	some r in scps
	n := count(r.change.after.content)
	n > max_scp_chars
	msg := sprintf("%s: content is %d chars, SCP limit is %d", [r.address, n, max_scp_chars])
}

# Deny-list SCPs sit next to FullAWSAccess. An Allow in them does nothing useful and
# usually means someone confused SCPs with identity policies.
deny contains msg if {
	some r in scps
	r.change.after.tags.Strategy == "deny-list"
	some i, s in statements(doc(r))
	s.Effect == "Allow"
	msg := sprintf("%s: statement %s is an Allow in a deny-list SCP", [r.address, sid(s, i)])
}

warn contains msg if {
	some r in scps
	not r.change.after.tags.Strategy
	msg := sprintf("%s: no Strategy tag, skipping deny-list checks", [r.address])
}

warn contains msg if {
	some r in input.resource_changes
	r.type == "aws_organizations_policy"
	r.change.after_unknown.content
	msg := sprintf("%s: content unknown at plan time, not checked", [r.address])
}

attached(target) := [r |
	some r in input.resource_changes
	r.type == "aws_organizations_policy_attachment"
	r.change.after.target_id == target
	not "delete" in r.change.actions
]

# Only targets known at plan time. OUs created in the same plan have unknown IDs and are skipped.
deny contains msg if {
	targets := {t | some r in input.resource_changes; r.type == "aws_organizations_policy_attachment"; t := r.change.after.target_id}
	some t in targets
	n := count(attached(t)) + reserved_slots
	n > max_attached_per_target
	msg := sprintf("%s: %d SCPs attached (incl. %d reserved), limit is %d", [t, n, reserved_slots, max_attached_per_target])
}
