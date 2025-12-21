output "ou_ids" {
  value = module.ous.ou_ids
}

output "scp_sizes" {
  value = module.scps.policy_sizes
}

output "boundary_arn" {
  value = module.delegated_admin_boundary.arn
}
