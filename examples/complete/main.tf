# Complete call: a KQL custom recommendation in a custom standard with built-in recommendations, the
# standard assigned to the subscription, one recommendation exempted on a sandbox resource group,
# two governance rules and an alert suppression rule. The custom recommendation and the governance
# rules need the paid Defender CSPM plan on the subscription.
locals {
  location = lookup(var.regions, var.loc, "uksouth")
  rg_name  = "rg-${var.short}-${var.loc}-${terraform.workspace}-sandbox"
}

data "azurerm_subscription" "current" {}

module "tags" {
  source  = "libre-devops/tags/azurerm"
  version = "~> 4.0"

  cost_centre     = "1888/67"
  owner           = var.security_owner_email
  deployed_branch = var.deployed_branch
  deployed_repo   = var.deployed_repo
}

module "rg" {
  source  = "libre-devops/rg/azurerm"
  version = "~> 5.0"

  resource_groups = [{ name = local.rg_name, location = local.location, tags = module.tags.tags }]
}

module "defender_governance" {
  source = "../../"

  custom_recommendations = {
    storage-https = {
      scope_id        = data.azurerm_subscription.current.id
      display_name    = "Storage accounts should only accept HTTPS"
      cloud_providers = ["Azure"]
      severity        = "High"
      security_issue  = "TrafficEncryption"
      description     = "Storage accounts that accept HTTP expose data in transit."
      # Microsoft's "Storage HTTPS" query template.
      query                   = <<-KQL
        RawEntityMetadata
        | where Environment == 'Azure' and Identifiers.Type =~ 'Microsoft.Storage/storageAccounts'
        | extend condition = (Record.properties.supportsHttpsTrafficOnly != true)
        | extend HealthStatus = iff(condition, 'UNHEALTHY', 'HEALTHY')
        | project Id, Name, Environment, Identifiers, AdditionalData, Record, HealthStatus
      KQL
      remediation_description = "Set the storage account's supportsHttpsTrafficOnly property to true."
    }
  }

  security_standards = {
    estate = {
      scope_id                   = data.azurerm_subscription.current.id
      display_name               = "Estate baseline"
      description                = "Built-in and custom recommendations the estate is held to."
      cloud_providers            = ["Azure"]
      assessment_keys            = var.storage_assessment_keys
      custom_recommendation_keys = ["storage-https"]
    }
  }

  standard_assignments = {
    estate = {
      scope_id     = data.azurerm_subscription.current.id
      display_name = "Estate baseline"
      standard_key = "estate"
    }

    # The sandbox is not held to the network rules recommendation, until the exemption lapses.
    sandbox-network-rules = {
      scope_id     = module.rg.ids[local.rg_name]
      display_name = "Sandbox: network rules waived"
      description  = "Sandbox storage is short lived and holds no production data."
      standard_key = "estate"
      effect       = "Exempt"
      expires_on   = var.exemption_expires_on
      exemption = {
        category       = "waiver"
        assessment_key = var.storage_assessment_keys[1]
      }
    }
  }

  governance_rules = {
    high-severity = {
      scope_id              = data.azurerm_subscription.current.id
      display_name          = "High severity: seven days"
      description           = "Owners come from the Owner tag on each resource."
      priority              = 100
      remediation_timeframe = "7.00:00:00"
      grace_period          = true
      owner                 = { type = "ByTag", value = "Owner" }
      condition_sets = [
        { conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "High" }] },
      ]
    }

    storage = {
      scope_id              = data.azurerm_subscription.current.id
      display_name          = "Storage recommendations: thirty days"
      priority              = 200
      remediation_timeframe = "30.00:00:00"
      owner                 = { type = "Manually", value = var.security_owner_email }
      condition_sets = [
        { conditions = [{ property = "$.AssessmentKey", operator = "In", values = var.storage_assessment_keys }] },
      ]
    }
  }

  alerts_suppression_rules = {
    authorised-scanner = {
      scope_id            = data.azurerm_subscription.current.id
      alert_type          = var.suppressed_alert_type
      reason              = "FalsePositive"
      comment             = "The authorised vulnerability scanner."
      expiration_date_utc = var.exemption_expires_on
      conditions = [
        { field = "entities.ip.address", in = var.scanner_ip_addresses },
      ]
    }
  }
}
