output "policy_ids" {
  description = "SCP IDs keyed by policy name (without prefix)."
  value       = { for k, p in aws_organizations_policy.this : k => p.id }
}

output "policy_sizes" {
  description = "Rendered content length per SCP. AWS rejects anything over 5120."
  value       = { for k, p in aws_organizations_policy.this : k => length(p.content) }
}
