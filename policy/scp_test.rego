package scp_test

import rego.v1

import data.scp

bg := {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/OrgBreakGlass"]}}

plan(content, tags) := {"resource_changes": [{
	"address": "aws_organizations_policy.t",
	"type": "aws_organizations_policy",
	"change": {
		"actions": ["create"],
		"after": {"type": "SERVICE_CONTROL_POLICY", "content": content, "tags": tags},
		"after_unknown": {},
	},
}]}

scp_plan(statements) := plan(json.marshal({"Version": "2012-10-17", "Statement": statements}), {"Strategy": "deny-list"})

test_exempt_statement_passes if {
	count(scp.deny) == 0 with input as scp_plan([{"Sid": "A", "Effect": "Deny", "Action": "x:Y", "Resource": "*", "Condition": bg}])
}

test_missing_exemption_fails if {
	msgs := scp.deny with input as scp_plan([{"Sid": "A", "Effect": "Deny", "Action": "x:Y", "Resource": "*"}])
	msgs == {"aws_organizations_policy.t: statement A has no break-glass exemption on aws:PrincipalArn"}
}

test_exemption_as_string_and_other_case if {
	cond := {"ArnNotEquals": {"AWS:PrincipalARN": "arn:aws:iam::*:role/OrgBreakGlass"}}
	count(scp.deny) == 0 with input as scp_plan([{"Effect": "Deny", "Action": "x:Y", "Resource": "*", "Condition": cond}])
}

test_wrong_role_is_not_an_exemption if {
	cond := {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/Admin"]}}
	count(scp.deny) == 1 with input as scp_plan([{"Effect": "Deny", "Action": "x:Y", "Resource": "*", "Condition": cond}])
}

test_custom_break_glass_from_data if {
	cond := {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/Emergency"]}}
	count(scp.deny) == 0 with input as scp_plan([{"Effect": "Deny", "Action": "x:Y", "Resource": "*", "Condition": cond}])
		with data.guardrails.break_glass_principals as ["arn:aws:iam::*:role/Emergency"]
}

test_unnamed_statement_uses_index if {
	msgs := scp.deny with input as scp_plan([{"Effect": "Deny", "Action": "x:Y", "Resource": "*"}])
	msgs == {"aws_organizations_policy.t: statement #0 has no break-glass exemption on aws:PrincipalArn"}
}

test_single_statement_object if {
	content := json.marshal({"Version": "2012-10-17", "Statement": {"Sid": "S", "Effect": "Deny", "Action": "x:Y", "Resource": "*"}})
	count(scp.deny) == 1 with input as plan(content, {"Strategy": "deny-list"})
}

test_oversized_scp_fails if {
	actions := [sprintf("ec2:SomeVeryLongActionNameNumber%04d", [i]) | some i in numbers.range(1, 200)]
	msgs := scp.deny with input as scp_plan([{"Sid": "Big", "Effect": "Deny", "Action": actions, "Resource": "*", "Condition": bg}])
	some m in msgs
	contains(m, "SCP limit is 5120")
}

test_allow_in_deny_list_fails if {
	msgs := scp.deny with input as scp_plan([{"Sid": "Oops", "Effect": "Allow", "Action": "*", "Resource": "*"}])
	msgs == {"aws_organizations_policy.t: statement Oops is an Allow in a deny-list SCP"}
}

test_allow_ok_without_strategy_tag if {
	content := json.marshal({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
	count(scp.deny) == 0 with input as plan(content, {})
	count(scp.warn) == 1 with input as plan(content, {})
}

test_unknown_content_warns if {
	inp := {"resource_changes": [{
		"address": "aws_organizations_policy.u",
		"type": "aws_organizations_policy",
		"change": {"actions": ["create"], "after": {"type": "SERVICE_CONTROL_POLICY"}, "after_unknown": {"content": true}},
	}]}
	count(scp.deny) == 0 with input as inp
	scp.warn == {"aws_organizations_policy.u: content unknown at plan time, not checked"} with input as inp
}

attachment(i, target) := {
	"address": sprintf("aws_organizations_policy_attachment.a[%d]", [i]),
	"type": "aws_organizations_policy_attachment",
	"change": {"actions": ["create"], "after": {"target_id": target}, "after_unknown": {"policy_id": true}},
}

test_four_attachments_plus_full_access_ok if {
	inp := {"resource_changes": [attachment(i, "r-abcd") | some i in numbers.range(1, 4)]}
	count(scp.deny) == 0 with input as inp
}

test_five_attachments_plus_full_access_fails if {
	inp := {"resource_changes": [attachment(i, "r-abcd") | some i in numbers.range(1, 5)]}
	scp.deny == {"r-abcd: 6 SCPs attached (incl. 1 reserved), limit is 5"} with input as inp
}

test_reserved_slots_override if {
	inp := {"resource_changes": [attachment(i, "ou-ab12-cdef3456") | some i in numbers.range(1, 5)]}
	count(scp.deny) == 0 with input as inp with data.guardrails.reserved_slots as 0
}

test_unknown_targets_ignored if {
	inp := {"resource_changes": [{
		"address": "aws_organizations_policy_attachment.a",
		"type": "aws_organizations_policy_attachment",
		"change": {"actions": ["create"], "after": {}, "after_unknown": {"target_id": true}},
	}]}
	count(scp.deny) == 0 with input as inp
}

region_stmt(not_action) := {
	"Sid": "R",
	"Effect": "Deny",
	"NotAction": not_action,
	"Resource": "*",
	"Condition": object.union(bg, {"StringEquals": {"aws:RequestedRegion": ["us-east-1"]}}),
}

test_region_statement_with_exemptions if {
	count(scp.deny) == 0 with input as scp_plan([region_stmt(["iam:*", "organizations:*", "sts:*", "support:*", "route53:*"])])
}

test_region_statement_missing_sts if {
	scp.deny == {"aws_organizations_policy.t: region statement R does not exempt sts:*"} with input as scp_plan([region_stmt(["iam:*", "organizations:*", "support:*"])])
}

test_region_statement_with_action_instead_of_notaction if {
	s := object.remove(region_stmt([]), ["NotAction"])
	count(scp.deny) == 4 with input as scp_plan([object.union(s, {"Action": "ec2:*"})])
}
