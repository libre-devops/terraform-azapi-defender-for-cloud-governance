variable "deployed_branch" {
  description = "Git branch the deployment came from, for the DeployedBranch tag."
  type        = string
  default     = ""
}

variable "deployed_repo" {
  description = "Repository URL the deployment came from, for the DeployedRepo tag."
  type        = string
  default     = ""
}

variable "exemption_expires_on" {
  description = "When the sandbox exemption and the scanner suppression rule lapse, as an RFC 3339 timestamp."
  type        = string
  default     = "2027-06-30T00:00:00Z"
}

variable "loc" {
  description = "Outfix: short Azure region code used in resource names."
  type        = string
  default     = "uks"
}

variable "managed_identity_client_id" {
  description = "Client id of the user-assigned managed identity Terraform signs in as. Null for a system-assigned identity."
  type        = string
  default     = null
}

variable "regions" {
  description = "Map of short region codes to Azure region slugs."
  type        = map(string)
  default = {
    uks = "uksouth"
    ukw = "ukwest"
    euw = "westeurope"
    eun = "northeurope"
  }
}

variable "scanner_ip_addresses" {
  description = "Source addresses of the authorised scanner whose alerts are suppressed. The default is a documentation address (RFC 5737)."
  type        = list(string)
  default     = ["192.0.2.10"]
}

variable "security_owner_email" {
  description = "Email address of the team that owns storage recommendations and the example's tags."
  type        = string
  default     = "secops@example.com"
}

variable "short" {
  description = "Infix: short product code used in resource names."
  type        = string
  default     = "ldo"
}

variable "storage_assessment_keys" {
  description = "Built-in recommendation keys for the standard. The defaults are \"Secure transfer to storage accounts should be enabled\" and \"Storage accounts should restrict network access using virtual network rules\" (from az security assessment-metadata list)."
  type        = list(string)
  default     = ["1c5de8e1-f68d-6a17-e0d2-ec259c42768c", "ad4f3ff1-30eb-5042-16ed-27198f640b8d"]
}

variable "suppressed_alert_type" {
  description = "The alert type the scanner rule suppresses. The default is the alert type in Microsoft's own API example; a rule only applies to alert types that have already fired."
  type        = string
  default     = "IpAnomaly"
}
