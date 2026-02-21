# aws-org-scp-guardrails

Terraform modules for a baseline set of AWS Organizations service control policies (SCPs), a permission boundary for delegated admins, and Rego checks that run on the plan before anything is applied.

## Threat model

Assumes an attacker (or a careless admin) with admin-level IAM in a member account. The SCPs stop them from:

- covering tracks: stopping CloudTrail, turning off GuardDuty, Config or Security Hub
- leaving the org to get out from under the SCPs
- destroying data by scheduling KMS key deletion
- stealing instance credentials through IMDSv1 or a high hop limit
- writing S3 objects with a non-KMS encryption choice
- working in regions nobody monitors

SCPs do not apply to the management account, so none of this protects it. Keep workloads out of it.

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

`make` runs fmt, validate, opa tests and the fixture checks. `make fixtures` (or `scripts/plan-fixture.sh`) regenerates `fixtures/plan/example-org.json` without AWS credentials. `bad-*.json` fixtures must fail; `scripts/check-fixtures.sh` enforces that.

## Trade-offs

- Deny-list SCPs with FullAWSAccess left attached, not an allow-list. Easier to reason about and a new AWS service is not blocked by default. The cost is that new dangerous actions are allowed until someone adds them.
- One break-glass condition on every statement. An SCP that misfires can be undone without the management account root user. The break-glass role is then the thing to protect: restrict its trust policy and alert on `AssumeRole` for it.
- `s3-require-kms` uses `StringNotEqualsIfExists`. Requests without the SSE header are allowed and get the bucket default. Set `s3_require_sse_header = true` to require the header, but many SDK clients and tools do not send it. AWS service principals writing to S3 (ALB logs, CloudTrail) are not affected either way, SCPs do not apply to them.
- Region deny is a deny list, so global services only matter if their signing region (us-east-1) is on it. The exemption list is kept anyway so the module is safe if someone adds us-east-1.
- The plan checks read `resource_changes`, so they see what Terraform will send, not what is already in AWS. Drift from console changes is not caught.

## Limitations

- SCP content that is unknown at plan time is skipped with a warning.
- The per-target count only sees targets known at plan time. OUs created in the same plan have unknown IDs and are not counted.
- Condition matching in the boundary checks is by key name only; it does not check the value points at the right policy.
- `ec2:MetadataHttpTokens` is only checked on RunInstances. Launch templates that set IMDSv1 fail at launch, not at template creation, which is confusing the first time.
- Org-wide data perimeter (aws:ResourceOrgID, VPC endpoint policies) is out of scope.
