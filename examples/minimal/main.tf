# Minimal call: a custom security standard of two built-in recommendations, assigned to the
# subscription Terraform runs in. Neither needs the paid Defender CSPM plan to be created.
data "azurerm_subscription" "current" {}

module "defender_governance" {
  source = "../../"

  security_standards = {
    storage-baseline = {
      scope_id        = data.azurerm_subscription.current.id
      display_name    = "Storage baseline"
      description     = "Built-in storage recommendations the estate is held to."
      cloud_providers = ["Azure"]
      assessment_keys = var.storage_assessment_keys
    }
  }

  standard_assignments = {
    storage-baseline = {
      scope_id     = data.azurerm_subscription.current.id
      display_name = "Storage baseline"
      standard_key = "storage-baseline"
    }
  }
}
