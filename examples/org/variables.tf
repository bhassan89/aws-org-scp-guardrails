variable "root_id" {
  type = string
}

variable "break_glass_principal_arns" {
  type    = list(string)
  default = ["arn:aws:iam::*:role/OrgBreakGlass"]
}
