# aws-org-scp-guardrails

Terraform modules for a baseline set of AWS Organizations service control policies (SCPs).

## Layout

```
modules/ou-structure   OUs under the org root (Security, Infrastructure, Workloads/{Prod,NonProd}, Sandbox, Suspended)
modules/scp            the SCPs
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

Every statement excludes the break-glass principals via `ArnNotLike` on `aws:PrincipalArn`.
