# aws-org-scp-guardrails

Terraform modules for a baseline set of AWS Organizations service control policies (SCPs).

## Layout

```
modules/ou-structure   OUs under the org root (Security, Infrastructure, Workloads/{Prod,NonProd}, Sandbox, Suspended)
modules/scp            the SCPs
modules/permission-boundary
                       IAM permission boundary for delegated admins in member accounts
examples/org           wires the modules together
policy/                Rego checks run against `terraform show -json` output
fixtures/plan/         plan JSON used by the checks (example-org.json is a real plan of examples/org)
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
| require-imdsv2 | `ec2:RunInstances` unless `ec2:MetadataHttpTokens = required` and hop limit <= `imds_max_hop_limit` (2), and `ec2:ModifyInstanceMetadataOptions` |
| s3-require-kms | `s3:PutObject` that requests anything other than `aws:kms` / `aws:kms:dsse` |
| protect-kms-keys | `kms:ScheduleKeyDeletion`, `kms:DeleteImportedKeyMaterial`, `kms:DeleteCustomKeyStore` |
| region-deny | everything in `denied_regions` except `global_service_actions` (only created if the list is non-empty) |

Every statement excludes the break-glass principals via `ArnNotLike` on `aws:PrincipalArn`.
Skip a policy with `disabled_policies`. Attach with `attachments = { <key> = [target ids] }`.

## Permission boundary

`modules/permission-boundary` creates a managed policy meant to be set as the boundary on delegated admin roles.
Holders can use any non-IAM service, read IAM, and create roles or users only if the new principal carries the same boundary.
They cannot remove boundaries, edit the boundary policy, or touch the break-glass and `OrganizationAccountAccessRole` roles.

## Plan checks

`policy/` holds Conftest/OPA rules that run on plan JSON, so a bad SCP fails in CI before it reaches the org.

SCPs (`package scp`):

- every Deny statement exempts a break-glass principal via `ArnNotLike`/`ArnNotEquals` on `aws:PrincipalArn`
- rendered content is at most 5120 characters
- SCPs tagged `Strategy = deny-list` contain no Allow statements
- no more than 5 SCPs per target, counting one slot for FullAWSAccess

Permission boundaries (`package boundary`, `aws_iam_policy` tagged `Purpose = permission-boundary`):

- deny `iam:DeleteRolePermissionsBoundary` and `iam:DeleteUserPermissionsBoundary` on `*`
- any Allow covering `iam:CreateRole`/`iam:CreateUser` has an `iam:PermissionsBoundary` condition
- an Allow with `NotAction` excludes `iam:*`

```sh
terraform -chdir=examples/org plan -out=tfplan
terraform -chdir=examples/org show -json tfplan > plan.json
conftest test --all-namespaces -p policy plan.json
```

Override the break-glass list or reserved slots with a data file:

```sh
conftest test --all-namespaces -p policy --data guardrails.yaml plan.json
```

```yaml
guardrails:
  break_glass_principals:
    - arn:aws:iam::*:role/Emergency
  reserved_slots: 1
```

`scripts/plan-fixture.sh` regenerates `fixtures/plan/example-org.json` without AWS credentials. `bad-*.json` fixtures must fail; `scripts/check-fixtures.sh` enforces that.
