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

variable "denied_regions" {
  description = "Regions where everything outside global_service_actions is denied."
  type        = list(string)
  default     = []
}

variable "global_service_actions" {
  description = "Actions exempt from the region deny. Global services sign requests in us-east-1, so they need this if us-east-1 is denied."
  type        = list(string)
  default = [
    "account:*",
    "budgets:*",
    "ce:*",
    "cloudfront:*",
    "cur:*",
    "globalaccelerator:*",
    "health:*",
    "iam:*",
    "organizations:*",
    "pricing:*",
    "route53:*",
    "route53domains:*",
    "s3:GetAccountPublic*",
    "s3:ListAllMyBuckets",
    "s3:PutAccountPublic*",
    "shield:*",
    "sts:*",
    "support:*",
    "trustedadvisor:*",
    "waf:*",
    "wafv2:*",
  ]
}

variable "disabled_policies" {
  description = "Policy keys to skip, e.g. [\"s3-require-kms\"]."
  type        = set(string)
  default     = []
}

variable "attachments" {
  description = "Target IDs (root, OU or account) per policy key."
  type        = map(list(string))
  default     = {}
}

variable "imds_max_hop_limit" {
  description = "Highest IMDS PUT response hop limit allowed on RunInstances."
  type        = number
  default     = 2

  validation {
    condition     = var.imds_max_hop_limit >= 1 && var.imds_max_hop_limit <= 64
    error_message = "imds_max_hop_limit must be between 1 and 64."
  }
}
