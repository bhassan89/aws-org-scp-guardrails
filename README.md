# aws-org-scp-guardrails

Terraform modules for a baseline set of AWS Organizations service control policies (SCPs).

## Layout

```
modules/ou-structure   OUs under the org root (Security, Infrastructure, Workloads/{Prod,NonProd}, Sandbox, Suspended)
modules/scp            the SCPs
modules/permission-boundary
                       IAM permission boundary for delegated admins in member accounts
examples/org           wires the two together
```

## Usage

```hcl
module "ous" {
  source  = "github.com/bhassan89/aws-org-scp-guardrails//modules/ou-structure"
  root_id = "r-abcd"
}

module "scps" {
  source                     = "github.com/bhassan89/aws-org-scp-guardrails//modules/scp"
  break_glass_principal_arns = ["arn:aws:iam::*:role/OrgBreakGlass"]
}
```

Apply from the management account (or a delegated policy admin account).

## Policies

| key | denies |
|---|---|
| deny-leave-org | `organizations:LeaveOrganization` |
| protect-cloudtrail | stop, delete, update trail, change event selectors |
| protect-security-services | deleting/disassociating GuardDuty detectors, stopping Config recorders, disabling Security Hub |
| require-imdsv2 | `ec2:RunInstances` unless `ec2:MetadataHttpTokens = required`, and `ec2:ModifyInstanceMetadataOptions` |
| s3-require-kms | `s3:PutObject` that requests anything other than `aws:kms` / `aws:kms:dsse` |
| protect-kms-keys | `kms:ScheduleKeyDeletion`, `kms:DeleteImportedKeyMaterial`, `kms:DeleteCustomKeyStore` |
| region-deny | everything in `denied_regions` except `global_service_actions` (only created if the list is non-empty) |

Every statement excludes the break-glass principals via `ArnNotLike` on `aws:PrincipalArn`.
Skip a policy with `disabled_policies`. Attach with `attachments = { <key> = [target ids] }`.

## Permission boundary

`modules/permission-boundary` creates a managed policy meant to be set as the boundary on delegated admin roles.
Holders can use any non-IAM service, read IAM, and create roles or users only if the new principal carries the same boundary.
They cannot remove boundaries, edit the boundary policy, or touch the break-glass and `OrganizationAccountAccessRole` roles.
