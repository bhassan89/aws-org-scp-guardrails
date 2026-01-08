package boundary_test

import rego.v1

import data.boundary

plan(statements) := {"resource_changes": [{
	"address": "aws_iam_policy.b",
	"type": "aws_iam_policy",
	"change": {
		"actions": ["create"],
		"after": {
			"policy": json.marshal({"Version": "2012-10-17", "Statement": statements}),
			"tags": {"Purpose": "permission-boundary"},
		},
		"after_unknown": {},
	},
}]}

deny_removal := {"Effect": "Deny", "Action": ["iam:DeleteRolePermissionsBoundary", "iam:DeleteUserPermissionsBoundary"], "Resource": "*"}

create_with_boundary := {
	"Effect": "Allow",
	"Action": ["iam:CreateRole"],
	"Resource": "*",
	"Condition": {"StringLike": {"iam:PermissionsBoundary": "arn:aws:iam::*:policy/b"}},
}

test_good_boundary if {
	count(boundary.deny) == 0 with input as plan([deny_removal, create_with_boundary])
}

test_missing_removal_deny if {
	boundary.deny == {
		"aws_iam_policy.b: boundary must deny iam:DeleteRolePermissionsBoundary",
		"aws_iam_policy.b: boundary must deny iam:DeleteUserPermissionsBoundary",
	} with input as plan([create_with_boundary])
}

test_wildcard_deny_counts if {
	count(boundary.deny) == 0 with input as plan([{"Effect": "Deny", "Action": "iam:Delete*PermissionsBoundary", "Resource": "*"}])
}

test_create_role_without_condition if {
	msgs := boundary.deny with input as plan([deny_removal, {"Effect": "Allow", "Action": "iam:Create*", "Resource": "*"}])
	msgs == {
		"aws_iam_policy.b: iam:CreateRole allowed without an iam:PermissionsBoundary condition",
		"aws_iam_policy.b: iam:CreateUser allowed without an iam:PermissionsBoundary condition",
	}
}

test_notaction_must_exclude_iam if {
	msgs := boundary.deny with input as plan([deny_removal, {"Effect": "Allow", "NotAction": ["organizations:*"], "Resource": "*"}])
	msgs == {"aws_iam_policy.b: Allow with NotAction does not exclude iam:*"}
}

test_untagged_policy_ignored if {
	inp := {"resource_changes": [{
		"address": "aws_iam_policy.x",
		"type": "aws_iam_policy",
		"change": {"actions": ["create"], "after": {"policy": "{\"Statement\":[]}", "tags": {}}},
	}]}
	count(boundary.deny) == 0 with input as inp
}

test_resource_scoped_deny_does_not_count if {
	scoped := {"Effect": "Deny", "Action": "iam:*", "Resource": ["arn:aws:iam::*:role/OrgBreakGlass"]}
	count(boundary.deny) == 2 with input as plan([scoped, create_with_boundary])
}
