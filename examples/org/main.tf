provider "aws" {
  region = "us-east-1"
}

module "ous" {
  source = "../../modules/ou-structure"

  root_id = var.root_id
}

module "scps" {
  source = "../../modules/scp"

  break_glass_principal_arns = var.break_glass_principal_arns
}

resource "aws_organizations_policy_attachment" "root" {
  for_each = module.scps.policy_ids

  policy_id = each.value
  target_id = var.root_id
}
