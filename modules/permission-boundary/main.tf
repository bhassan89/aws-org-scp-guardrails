locals {
  boundary_arn = "arn:aws:iam::${var.account_id}:policy${var.path}${var.name}"

  statements = [
    {
      Sid       = "AllowNonIamServices"
      Effect    = "Allow"
      NotAction = ["iam:*", "organizations:*", "account:*"]
      Resource  = "*"
    },
    {
      Sid      = "AllowIamRead"
      Effect   = "Allow"
      Action   = ["iam:Get*", "iam:List*", "iam:SimulatePrincipalPolicy"]
      Resource = "*"
    },
    {
      # New roles and users must carry this same boundary, otherwise a delegated admin
      # could mint an unbounded role and escape.
      Sid    = "AllowCreateWithBoundary"
      Effect = "Allow"
      Action = [
        "iam:CreateRole",
        "iam:CreateUser",
        "iam:PutRolePermissionsBoundary",
        "iam:PutUserPermissionsBoundary",
      ]
      Resource = "*"
      Condition = {
        StringLike = {
          "iam:PermissionsBoundary" = local.boundary_arn
        }
      }
    },
    {
      Sid    = "AllowManageDelegatedRoles"
      Effect = "Allow"
      Action = [
        "iam:AttachRolePolicy",
        "iam:DeleteRole",
        "iam:DeleteRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PassRole",
        "iam:PutRolePolicy",
        "iam:TagRole",
        "iam:UntagRole",
        "iam:UpdateAssumeRolePolicy",
        "iam:UpdateRole",
      ]
      Resource = "arn:aws:iam::${var.account_id}:role${var.path}*"
    },
    {
      Sid    = "DenyBoundaryRemoval"
      Effect = "Deny"
      Action = [
        "iam:DeleteRolePermissionsBoundary",
        "iam:DeleteUserPermissionsBoundary",
      ]
      Resource = "*"
    },
    {
      Sid    = "DenyBoundaryPolicyEdits"
      Effect = "Deny"
      Action = [
        "iam:CreatePolicyVersion",
        "iam:DeletePolicy",
        "iam:DeletePolicyVersion",
        "iam:SetDefaultPolicyVersion",
      ]
      Resource = local.boundary_arn
    },
    {
      # Belt and braces: the Allow above is path-scoped, but these roles must stay untouched
      # even if someone later widens it.
      Sid      = "DenyProtectedRoles"
      Effect   = "Deny"
      Action   = ["iam:*"]
      Resource = [for r in var.protected_role_names : "arn:aws:iam::*:role/${r}"]
    },
  ]
}

resource "aws_iam_policy" "this" {
  name        = var.name
  path        = var.path
  description = "Permission boundary for delegated IAM admins."
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.statements
  })

  tags = merge(var.tags, { Purpose = "permission-boundary" })
}
