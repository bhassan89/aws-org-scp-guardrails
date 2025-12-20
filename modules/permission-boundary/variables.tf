variable "name" {
  description = "Name of the boundary policy."
  type        = string
  default     = "DelegatedAdminBoundary"
}

variable "path" {
  description = "IAM path for the boundary policy and for roles delegated admins may manage."
  type        = string
  default     = "/delegated/"

  validation {
    condition     = can(regex("^/([A-Za-z0-9_+=,.@-]+/)*$", var.path))
    error_message = "path must start and end with /."
  }
}

variable "account_id" {
  description = "Account the boundary is created in. \"*\" works because a boundary must live in the same account as the role."
  type        = string
  default     = "*"
}

variable "tags" {
  type    = map(string)
  default = {}
}

variable "protected_role_names" {
  description = "Roles delegated admins can never modify (break-glass, org access)."
  type        = list(string)
  default     = ["OrgBreakGlass", "OrganizationAccountAccessRole"]
}
