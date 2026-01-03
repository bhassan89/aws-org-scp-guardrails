package scp

import rego.v1

default break_glass_principals := ["arn:aws:iam::*:role/OrgBreakGlass"]

break_glass_principals := data.guardrails.break_glass_principals

scps contains r if {
	some r in input.resource_changes
	r.type == "aws_organizations_policy"
	r.change.after.type == "SERVICE_CONTROL_POLICY"
}

doc(r) := json.unmarshal(r.change.after.content)

# TODO single statement object, string values
exempt(stmt) if {
	some bg in break_glass_principals
	bg in stmt.Condition.ArnNotLike["aws:PrincipalArn"]
}

deny contains msg if {
	some r in scps
	some s in doc(r).Statement
	s.Effect == "Deny"
	not exempt(s)
	msg := sprintf("%s: statement %v has no break-glass exemption", [r.address, s.Sid])
}
