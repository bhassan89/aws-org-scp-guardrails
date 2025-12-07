variable "root_id" {
  description = "Organization root ID (r-xxxx)."
  type        = string

  validation {
    condition     = can(regex("^r-[0-9a-z]{4,32}$", var.root_id))
    error_message = "root_id must look like r-xxxx."
  }
}

variable "top_level_ous" {
  description = "OUs created directly under the root."
  type        = set(string)
  default     = ["Security", "Infrastructure", "Workloads", "Sandbox", "Suspended"]
}

variable "child_ous" {
  description = "Second-level OUs, keyed by name, value is the parent top-level OU name."
  type        = map(string)
  default = {
    Prod    = "Workloads"
    NonProd = "Workloads"
  }

  validation {
    condition     = length(setintersection(keys(var.child_ous), ["Security", "Infrastructure", "Workloads", "Sandbox", "Suspended"])) == 0
    error_message = "Child OU names must not reuse the default top-level names."
  }
}

variable "tags" {
  description = "Tags applied to every OU."
  type        = map(string)
  default     = {}
}
