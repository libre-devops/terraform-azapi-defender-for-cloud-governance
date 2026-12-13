# Managed identity only, as on an agent running in Azure: no az login and no client secret. Leave
# managed_identity_client_id null for a system-assigned identity.
provider "azurerm" {
  features {}

  # azurerm 5 registers no resource providers by default. azapi registers Microsoft.Security itself
  # if a write meets MissingSubscriptionRegistration.
  resource_providers_to_register = []

  storage_use_azuread = true
  use_msi             = true
  use_cli             = false
  client_id           = var.managed_identity_client_id
}

# azapi writes the Defender for Cloud configuration: azurerm has no resource for any of it.
provider "azapi" {
  use_msi   = true
  use_cli   = false
  client_id = var.managed_identity_client_id
}
