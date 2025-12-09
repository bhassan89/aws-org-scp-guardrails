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

    protect-security-services = {
      description = "Deny disabling GuardDuty, AWS Config and Security Hub."
      statements = [
        {
          Sid    = "DenyGuardDutyDisable"
          Effect = "Deny"
          Action = [
            "guardduty:DeleteDetector",
            "guardduty:DeleteMembers",
            "guardduty:DisassociateFromAdministratorAccount",
            "guardduty:DisassociateFromMasterAccount",
            "guardduty:DisassociateMembers",
            "guardduty:StopMonitoringMembers",
            "guardduty:UpdateDetector",
          ]
          Resource  = "*"
          Condition = local.break_glass
        },
        {
          Sid    = "DenyConfigDisable"
          Effect = "Deny"
          Action = [
            "config:DeleteConfigurationRecorder",
            "config:DeleteDeliveryChannel",
            "config:DeleteRetentionConfiguration",
            "config:PutConfigurationRecorder",
            "config:StopConfigurationRecorder",
          ]
          Resource  = "*"
          Condition = local.break_glass
        },
        {
          Sid    = "DenySecurityHubDisable"
          Effect = "Deny"
          Action = [
            "securityhub:BatchDisableStandards",
            "securityhub:DeleteMembers",
            "securityhub:DisableSecurityHub",
            "securityhub:DisassociateFromAdministratorAccount",
            "securityhub:DisassociateFromMasterAccount",
            "securityhub:DisassociateMembers",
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
