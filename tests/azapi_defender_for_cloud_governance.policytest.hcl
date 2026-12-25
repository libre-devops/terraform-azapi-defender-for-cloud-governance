policytest {
  targets = ["azapi_defender_for_cloud_governance.policy.hcl"]
}

locals {
  suppression = "Microsoft.Security/alertsSuppressionRules@2019-01-01-preview"
  assignment  = "Microsoft.Security/standardAssignments@2024-08-01"
  standard    = "/providers/Microsoft.Security/securityStandards/00000000-0000-0000-0000-000000000000"
}

resource "azapi_resource" "suppression_with_expiry" {
  attrs = {
    type = local.suppression
    body = {
      properties = {
        alertType         = "IpAnomaly"
        reason            = "FalsePositive"
        state             = "Enabled"
        expirationDateUtc = "2099-12-31T00:00:00Z"
        suppressionAlertsScope = {
          allOf = [{ field = "entities.ip.address", in = ["192.0.2.10"] }]
        }
      }
    }
  }
}

resource "azapi_resource" "suppression_without_expiry" {
  expect_failure = true
  attrs = {
    type = local.suppression
    body = { properties = { alertType = "IpAnomaly", reason = "FalsePositive", state = "Enabled" } }
  }
}

resource "azapi_resource" "suppression_with_null_expiry" {
  expect_failure = true
  attrs = {
    type = local.suppression
    body = { properties = { alertType = "IpAnomaly", reason = "FalsePositive", state = "Enabled", expirationDateUtc = null } }
  }
}

# A rule that is off dismisses nothing.
resource "azapi_resource" "suppression_disabled" {
  attrs = {
    type = local.suppression
    body = { properties = { alertType = "IpAnomaly", reason = "FalsePositive", state = "Disabled" } }
  }
}

resource "azapi_resource" "suppression_expired" {
  attrs = {
    type = local.suppression
    body = { properties = { alertType = "IpAnomaly", reason = "FalsePositive", state = "Expired" } }
  }
}

# What the module builds for an assignment when only the required inputs are given.
resource "azapi_resource" "module_defaults" {
  attrs = {
    type = local.assignment
    body = {
      properties = {
        displayName      = "Example"
        assignedStandard = { id = local.standard }
        effect           = "Audit"
        excludedScopes   = []
      }
    }
  }
}

resource "azapi_resource" "exemption_with_expiry" {
  attrs = {
    type = local.assignment
    body = {
      properties = {
        displayName      = "Example"
        assignedStandard = { id = local.standard }
        effect           = "Exempt"
        expiresOn        = "2099-12-31T00:00:00Z"
      }
    }
  }
}

resource "azapi_resource" "exemption_without_expiry" {
  expect_failure = true
  attrs = {
    type = local.assignment
    body = {
      properties = {
        displayName      = "Example"
        assignedStandard = { id = local.standard }
        effect           = "Exempt"
      }
    }
  }
}

resource "azapi_resource" "waiver_without_expiry" {
  expect_failure = true
  attrs = {
    type = local.assignment
    body = {
      properties = {
        displayName      = "Example"
        assignedStandard = { id = local.standard }
        effect           = "Exempt"
        exemptionData    = { exemptionCategory = "waiver" }
      }
    }
  }
}

# An exemption because the aim is met another way does not have to end.
resource "azapi_resource" "aim_met_another_way" {
  attrs = {
    type = local.assignment
    body = {
      properties = {
        displayName      = "Example"
        assignedStandard = { id = local.standard }
        effect           = "Exempt"
        exemptionData    = { exemptionCategory = "mitigated" }
      }
    }
  }
}

# Azure Policy writes the category with a capital letter.
resource "azapi_resource" "category_with_a_capital" {
  attrs = {
    type = local.assignment
    body = { properties = { effect = "Exempt", exemptionData = { exemptionCategory = "Mitigated" } } }
  }
}

resource "azapi_resource" "effect_in_lower_case" {
  expect_failure = true
  attrs = {
    type = local.assignment
    body = { properties = { effect = "exempt" } }
  }
}

# Azure takes the type in any case, and so does the policy.
resource "azapi_resource" "suppression_type_in_lower_case" {
  expect_failure = true
  attrs = {
    type = "microsoft.security/alertssuppressionrules@2019-01-01-preview"
    body = { properties = { state = "Enabled" } }
  }
}

resource "azapi_resource" "assignment_type_in_lower_case" {
  expect_failure = true
  attrs = {
    type = "microsoft.security/standardassignments@2024-08-01"
    body = { properties = { effect = "Exempt" } }
  }
}

# Other azapi resources are left alone.
resource "azapi_resource" "something_else" {
  attrs = {
    type = "Microsoft.Security/governanceRules@2022-01-01-preview"
    body = { properties = { effect = "Exempt", state = "Enabled" } }
  }
}
