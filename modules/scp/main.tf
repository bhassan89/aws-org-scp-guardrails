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

    require-imdsv2 = {
      description = "Require IMDSv2 on new instances and block downgrading it."
      statements = [
        {
          Sid      = "RequireImdsV2OnRunInstances"
          Effect   = "Deny"
          Action   = ["ec2:RunInstances"]
          Resource = "arn:aws:ec2:*:*:instance/*"
          Condition = merge(local.break_glass, {
            StringNotEquals = {
              "ec2:MetadataHttpTokens" = "required"
            }
          })
        },
        {
          # Hop limit 2 is what containers on EC2 need; anything higher lets the token cross more network hops.
          Sid      = "DenyHighImdsHopLimit"
          Effect   = "Deny"
          Action   = ["ec2:RunInstances"]
          Resource = "arn:aws:ec2:*:*:instance/*"
          Condition = merge(local.break_glass, {
            NumericGreaterThan = {
              "ec2:MetadataHttpPutResponseHopLimit" = tostring(var.imds_max_hop_limit)
            }
          })
        },
        {
          Sid       = "DenyImdsDowngrade"
          Effect    = "Deny"
          Action    = ["ec2:ModifyInstanceMetadataOptions"]
          Resource  = "*"
          Condition = local.break_glass
        },
      ]
    }

    s3-require-kms = {
      description = "Deny S3 PutObject that asks for anything other than SSE-KMS."
      statements = concat([
        {
          # IfExists: uploads without the header fall through to the bucket default encryption.
          Sid      = "DenyNonKmsPutObject"
          Effect   = "Deny"
          Action   = ["s3:PutObject"]
          Resource = "*"
          Condition = merge(local.break_glass, {
            StringNotEqualsIfExists = {
              "s3:x-amz-server-side-encryption" = ["aws:kms", "aws:kms:dsse"]
            }
          })
        },
        ], var.s3_require_sse_header ? [
        {
          Sid      = "DenyPutObjectWithoutSseHeader"
          Effect   = "Deny"
          Action   = ["s3:PutObject"]
          Resource = "*"
          Condition = merge(local.break_glass, {
            Null = {
              "s3:x-amz-server-side-encryption" = "true"
            }
          })
        },
      ] : [])
    }

    protect-kms-keys = {
      description = "Deny KMS key deletion outside the break-glass role."
      statements = [
        {
          Sid    = "DenyKmsKeyDeletion"
          Effect = "Deny"
          Action = [
            "kms:DeleteCustomKeyStore",
            "kms:DeleteImportedKeyMaterial",
            "kms:ScheduleKeyDeletion",
          ]
          Resource  = "*"
          Condition = local.break_glass
        },
      ]
    }

    region-deny = {
      description = "Deny API calls in regions on the deny list, except global services."
      statements = [
        {
          Sid       = "DenyListedRegions"
          Effect    = "Deny"
          NotAction = var.global_service_actions
          Resource  = "*"
          Condition = merge(local.break_glass, {
            StringEquals = {
              "aws:RequestedRegion" = var.denied_regions
            }
          })
        },
      ]
    }
  }
}

locals {
  enabled = {
    for k, v in local.documents : k => v
    if !contains(var.disabled_policies, k) && (k != "region-deny" || length(var.denied_regions) > 0)
  }

  attachments = merge([
    for policy, targets in var.attachments : {
      for i, target in targets : "${policy}/${i}" => {
        policy = policy
        target = target
      }
    }
  ]...)
}

resource "aws_organizations_policy" "this" {
  for_each = local.enabled

  name        = "${var.name_prefix}-${each.key}"
  description = each.value.description
  type        = "SERVICE_CONTROL_POLICY"
  content = jsonencode({
    Version   = "2012-10-17"
    Statement = each.value.statements
  })

  tags = merge(var.tags, { Strategy = "deny-list" })
}

resource "aws_organizations_policy_attachment" "this" {
  for_each = local.attachments

  policy_id = aws_organizations_policy.this[each.value.policy].id
  target_id = each.value.target
}
