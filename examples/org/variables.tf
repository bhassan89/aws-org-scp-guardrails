variable "root_id" {
  type = string
}

variable "break_glass_principal_arns" {
  type    = list(string)
  default = ["arn:aws:iam::*:role/OrgBreakGlass"]
}

variable "denied_regions" {
  type    = list(string)
  default = ["af-south-1", "ap-east-1", "me-central-1", "sa-east-1"]
}
