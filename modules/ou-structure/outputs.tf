output "ou_ids" {
  description = "OU IDs keyed by OU name."
  value = merge(
    { for k, ou in aws_organizations_organizational_unit.top : k => ou.id },
    { for k, ou in aws_organizations_organizational_unit.child : k => ou.id },
  )
}
