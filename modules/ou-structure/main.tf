resource "aws_organizations_organizational_unit" "top" {
  for_each = var.top_level_ous

  name      = each.value
  parent_id = var.root_id
  tags      = var.tags
}

# Two levels is enough for this layout. Deeper nesting makes SCP inheritance hard to reason about.
resource "aws_organizations_organizational_unit" "child" {
  for_each = var.child_ous

  name      = each.key
  parent_id = aws_organizations_organizational_unit.top[each.value].id
  tags      = var.tags
}
