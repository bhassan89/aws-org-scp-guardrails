variable "name_prefix" {
  description = "Prefix for SCP names."
  type        = string
  default     = "guardrail"
}

variable "break_glass_principal_arns" {
  description = "Principal ARN patterns exempt from every SCP. Wildcards allowed for the account ID."
  type        = list(string)
  default     = ["arn:aws:iam::*:role/OrgBreakGlass"]

  validation {
    condition     = length(var.break_glass_principal_arns) > 0
    error_message = "At least one break-glass principal is required."
  }
}

variable "tags" {
  description = "Tags applied to every policy."
  type        = map(string)
  default     = {}
}

variable "s3_require_sse_header" {
  description = "Also deny PutObject requests that omit the SSE header. Breaks clients that rely on bucket default encryption."
  type        = bool
  default     = false
}
