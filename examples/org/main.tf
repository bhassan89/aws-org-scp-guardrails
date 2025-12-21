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
  denied_regions             = var.denied_regions

  attachments = {
    deny-leave-org            = [var.root_id]
    protect-cloudtrail        = [var.root_id]
    protect-security-services = [var.root_id]
    protect-kms-keys          = [var.root_id]
    require-imdsv2            = [module.ous.ou_ids["Workloads"], module.ous.ou_ids["Sandbox"]]
    s3-require-kms            = [module.ous.ou_ids["Workloads"]]
    region-deny               = [module.ous.ou_ids["Workloads"], module.ous.ou_ids["Sandbox"]]
  }
}

# Normally applied in each member account through a pipeline role. Shown here for the plan.
module "delegated_admin_boundary" {
  source = "../../modules/permission-boundary"
}
