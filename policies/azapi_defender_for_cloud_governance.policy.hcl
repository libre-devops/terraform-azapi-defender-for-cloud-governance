# Exceptions in Defender for Cloud that should not last for ever. In an HCP Terraform or Terraform Enterprise
# policy set they check every Microsoft.Security/alertsSuppressionRules and Microsoft.Security/standardAssignments
# written with azapi_resource, whichever module or resource block it comes from.
policy {
  required_providers {
    azapi = {
      source  = "Azure/azapi"
      version = ">= 2.6.1, < 3.0.0"
    }
  }
}

resource_policy "azapi_resource" "alert_suppression_rule_expires" {
  enforcement_level = "advisory"

  # Azure compares resource types without case.
  filter = core::startswith(core::lower(attrs.type), "microsoft.security/alertssuppressionrules@")

  locals {
    state     = core::try(attrs.body.properties.state, null)
    is_active = local.state != "Disabled" && local.state != "Expired"
    expires   = core::try(attrs.body.properties.expirationDateUtc, null) != null
  }

  enforce {
    condition     = local.is_active ? local.expires : true
    error_message = "Set expirationDateUtc, so that the rule does not go on dismissing alerts after the reason for it has passed. Without a date it never ends."
  }
}

resource_policy "azapi_resource" "security_standard_exemption_expires" {
  enforcement_level = "advisory"

  filter = core::startswith(core::lower(attrs.type), "microsoft.security/standardassignments@")

  locals {
    is_exemption = core::try(attrs.body.properties.effect, null) == "Exempt"
    expires      = core::try(attrs.body.properties.expiresOn, null) != null
  }

  enforce {
    condition     = local.is_exemption ? local.expires : true
    error_message = "Set expiresOn on an assignment with the effect Exempt, so that the exemption lapses instead of being forgotten."
  }
}
