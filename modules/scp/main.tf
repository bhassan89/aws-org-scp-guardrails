locals {
  # Every statement carries this so a break-glass role can still operate when an SCP misfires.
  break_glass = {
    ArnNotLike = {
      "aws:PrincipalArn" = var.break_glass_principal_arns
    }
  }

  documents = {
    deny-leave-org = {
      description = "Deny member accounts leaving the organization."
      statements = [
        {
          Sid       = "DenyLeaveOrganization"
          Effect    = "Deny"
          Action    = ["organizations:LeaveOrganization"]
          Resource  = "*"
          Condition = local.break_glass
        },
      ]
    }

    protect-cloudtrail = {
      description = "Deny stopping, deleting or reconfiguring CloudTrail."
      statements = [
        {
          Sid    = "DenyCloudTrailTamper"
          Effect = "Deny"
          Action = [
            "cloudtrail:DeleteTrail",
            "cloudtrail:PutEventSelectors",
            "cloudtrail:StopLogging",
            "cloudtrail:UpdateTrail",
          ]
          Resource  = "*"
          Condition = local.break_glass
        },
      ]
    }
  }
}

resource "aws_organizations_policy" "this" {
  for_each = local.documents

  name        = "${var.name_prefix}-${each.key}"
  description = each.value.description
  type        = "SERVICE_CONTROL_POLICY"
  content = jsonencode({
    Version   = "2012-10-17"
    Statement = each.value.statements
  })

  tags = var.tags
}
