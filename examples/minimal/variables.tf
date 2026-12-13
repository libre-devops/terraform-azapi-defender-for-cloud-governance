variable "managed_identity_client_id" {
  description = "Client id of the user-assigned managed identity Terraform signs in as. Null for a system-assigned identity."
  type        = string
  default     = null
}

variable "storage_assessment_keys" {
  description = "Built-in recommendation keys for the standard. The defaults are \"Secure transfer to storage accounts should be enabled\" and \"Storage accounts should restrict network access using virtual network rules\" (from az security assessment-metadata list)."
  type        = list(string)
  default     = ["1c5de8e1-f68d-6a17-e0d2-ec259c42768c", "ad4f3ff1-30eb-5042-16ed-27198f640b8d"]
}
