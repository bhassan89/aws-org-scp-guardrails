output "policy_ids" {
  description = "SCP IDs keyed by policy name (without prefix)."
  value       = { for k, p in aws_organizations_policy.this : k => p.id }
}
