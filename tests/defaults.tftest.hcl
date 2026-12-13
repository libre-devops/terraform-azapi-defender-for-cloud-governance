# Plan-time tests with a mocked azapi provider: no cloud, no credentials, nothing billed.
#   terraform init -backend=false && terraform test
#
# They pin the request bodies of all five resource types, the scopes each accepts, the derived GUID
# names, the api-version variables, every input validation and every check.
#
# Needs Terraform 1.11 or later to run (override_during); consuming the module does not.

mock_provider "azapi" {
  # Standards read each custom recommendation's generated assessment key, and a check reads it too.
  # Supplying outputs during plan lets both evaluate here instead of being "known after apply".
  override_during = plan

  mock_resource "azapi_resource" {
    defaults = {
      # Assignments put a standard's id in their body.
      id = "/subscriptions/00000000-0000-0000-0000-000000000000/providers/Microsoft.Security/securityStandards/8bb8be0a-6010-4789-812f-e4d661c4ed0e"
      output = {
        assessment_key = "d5f442f7-7e77-4bcf-a450-a9c1b9a94eeb"
      }
    }
  }
}

# A complete configuration at subscription scope. Runs below override what they test.
variables {
  custom_recommendations = {
    storage-https = {
      scope_id                = "/subscriptions/00000000-0000-0000-0000-000000000000"
      display_name            = "Storage accounts should only accept HTTPS"
      query                   = "RawEntityMetadata | where Environment == 'Azure' and Identifiers.Type =~ 'Microsoft.Storage/storageAccounts' | extend condition = (Record.properties.supportsHttpsTrafficOnly != true) | extend HealthStatus = iff(condition, 'UNHEALTHY', 'HEALTHY') | project Id, Name, Environment, Identifiers, AdditionalData, Record, HealthStatus"
      cloud_providers         = ["Azure"]
      severity                = "High"
      security_issue          = "TrafficEncryption"
      description             = "Accounts that accept HTTP expose data in transit."
      remediation_description = "Set supportsHttpsTrafficOnly to true."
    }
  }

  security_standards = {
    estate = {
      scope_id                   = "/subscriptions/00000000-0000-0000-0000-000000000000"
      display_name               = "Estate baseline"
      description                = "Built-in and custom recommendations the estate is held to."
      cloud_providers            = ["Azure"]
      assessment_keys            = ["1C5DE8E1-F68D-6A17-E0D2-EC259C42768C", "ad4f3ff1-30eb-5042-16ed-27198f640b8d"]
      custom_recommendation_keys = ["storage-https"]
    }
  }

  standard_assignments = {
    estate = {
      scope_id     = "/subscriptions/00000000-0000-0000-0000-000000000000"
      display_name = "Estate baseline"
      standard_key = "estate"
    }
  }

  governance_rules = {
    high-severity = {
      scope_id              = "/subscriptions/00000000-0000-0000-0000-000000000000"
      display_name          = "High severity within seven days"
      priority              = 100
      remediation_timeframe = "7.00:00:00"
      grace_period          = true
      owner                 = { type = "ByTag", value = "Owner" }
      condition_sets = [
        { conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "High" }] },
      ]
    }
  }

  alerts_suppression_rules = {
    dismiss-scanner = {
      scope_id            = "/subscriptions/00000000-0000-0000-0000-000000000000"
      alert_type          = "IpAnomaly"
      reason              = "FalsePositive"
      comment             = "Authorised vulnerability scanner."
      expiration_date_utc = "2099-12-31T00:00:00Z"
      conditions = [
        { field = "entities.ip.address", in = ["192.0.2.10", "192.0.2.11"] },
        { field = "entities.process.commandline", contains = "scanner.exe" },
      ]
    }
  }
}

run "nothing_by_default" {
  command = plan

  variables {
    custom_recommendations   = {}
    security_standards       = {}
    standard_assignments     = {}
    governance_rules         = {}
    alerts_suppression_rules = {}
  }

  assert {
    condition     = length(azapi_resource.custom_recommendation) + length(azapi_resource.security_standard) + length(azapi_resource.standard_assignment) + length(azapi_resource.governance_rule) + length(azapi_resource.alerts_suppression_rule) == 0
    error_message = "With no inputs the module must create nothing."
  }
}

run "custom_recommendation_body" {
  command = plan

  assert {
    condition     = azapi_resource.custom_recommendation["storage-https"].type == "Microsoft.Security/customRecommendations@2024-08-01"
    error_message = "Custom recommendations must use Microsoft.Security/customRecommendations@2024-08-01 by default."
  }

  assert {
    condition     = azapi_resource.custom_recommendation["storage-https"].parent_id == "/subscriptions/00000000-0000-0000-0000-000000000000"
    error_message = "The recommendation must sit under its scope_id."
  }

  assert {
    condition     = can(regex("^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$", azapi_resource.custom_recommendation["storage-https"].name))
    error_message = "The derived name must be a lower-case GUID."
  }

  assert {
    condition     = azapi_resource.custom_recommendation["storage-https"].name == uuidv5("url", "https://registry.terraform.io/modules/libre-devops/defender-for-cloud-governance/azapi/customRecommendations//subscriptions/00000000-0000-0000-0000-000000000000/storage-https")
    error_message = "The derived name must be uuidv5 of the type, lower-cased scope and key, so it never changes by itself."
  }

  assert {
    condition = jsonencode(azapi_resource.custom_recommendation["storage-https"].body.properties) == jsonencode({
      displayName            = "Storage accounts should only accept HTTPS"
      query                  = "RawEntityMetadata | where Environment == 'Azure' and Identifiers.Type =~ 'Microsoft.Storage/storageAccounts' | extend condition = (Record.properties.supportsHttpsTrafficOnly != true) | extend HealthStatus = iff(condition, 'UNHEALTHY', 'HEALTHY') | project Id, Name, Environment, Identifiers, AdditionalData, Record, HealthStatus"
      cloudProviders         = ["Azure"]
      severity               = "High"
      securityIssue          = "TrafficEncryption"
      description            = "Accounts that accept HTTP expose data in transit."
      remediationDescription = "Set supportsHttpsTrafficOnly to true."
    })
    error_message = "The custom recommendation body must carry every field in the API's names."
  }

  assert {
    condition     = output.custom_recommendation_assessment_keys["storage-https"] == "d5f442f7-7e77-4bcf-a450-a9c1b9a94eeb"
    error_message = "The generated assessment key must be exported."
  }
}

run "custom_recommendation_defaults_and_omissions" {
  command = plan

  variables {
    custom_recommendations = {
      minimal = {
        scope_id        = "/subscriptions/00000000-0000-0000-0000-000000000000"
        display_name    = "Minimal"
        query           = "RawEntityMetadata | extend HealthStatus = 'HEALTHY' | project Id, Name, Environment, Identifiers, AdditionalData, Record, HealthStatus"
        cloud_providers = ["Azure", "AWS"]
      }
    }
    security_standards   = {}
    standard_assignments = {}
  }

  assert {
    condition     = azapi_resource.custom_recommendation["minimal"].body.properties.severity == "Low" && azapi_resource.custom_recommendation["minimal"].body.properties.securityIssue == "BestPractices"
    error_message = "severity and security_issue must default to the API's defaults, Low and BestPractices."
  }

  assert {
    condition     = !contains(keys(azapi_resource.custom_recommendation["minimal"].body.properties), "description") && !contains(keys(azapi_resource.custom_recommendation["minimal"].body.properties), "remediationDescription")
    error_message = "Empty description and remediation_description must be left out of the body."
  }
}

run "security_standard_body" {
  command = plan

  assert {
    condition     = azapi_resource.security_standard["estate"].type == "Microsoft.Security/securityStandards@2024-08-01"
    error_message = "Standards must use Microsoft.Security/securityStandards@2024-08-01 by default."
  }

  assert {
    condition = jsonencode(azapi_resource.security_standard["estate"].body.properties.assessments) == jsonencode([
      { assessmentKey = "1c5de8e1-f68d-6a17-e0d2-ec259c42768c" },
      { assessmentKey = "ad4f3ff1-30eb-5042-16ed-27198f640b8d" },
      { assessmentKey = "d5f442f7-7e77-4bcf-a450-a9c1b9a94eeb" },
    ])
    error_message = "A standard must list its built-in keys (lower-cased) and then each custom recommendation's generated assessment key."
  }

  assert {
    condition     = azapi_resource.security_standard["estate"].body.properties.displayName == "Estate baseline" && jsonencode(azapi_resource.security_standard["estate"].body.properties.cloudProviders) == jsonencode(["Azure"]) && azapi_resource.security_standard["estate"].body.properties.description == "Built-in and custom recommendations the estate is held to."
    error_message = "The standard's display name, clouds and description must reach the body."
  }

  assert {
    condition     = !contains(keys(azapi_resource.security_standard["estate"].body.properties), "policySetDefinitionId")
    error_message = "An unset policy_set_definition_id must be left out of the body."
  }
}

run "security_standard_policy_set" {
  command = plan

  variables {
    security_standards = {
      estate = {
        scope_id                 = "/subscriptions/00000000-0000-0000-0000-000000000000"
        display_name             = "Estate baseline"
        cloud_providers          = ["Azure"]
        assessment_keys          = ["1195afff-c881-495e-9bc5-1486211ae03f"]
        policy_set_definition_id = "/subscriptions/00000000-0000-0000-0000-000000000000/providers/Microsoft.Authorization/policySetDefinitions/ldo-estate-baseline"
      }
    }
  }

  assert {
    condition     = azapi_resource.security_standard["estate"].body.properties.policySetDefinitionId == "/subscriptions/00000000-0000-0000-0000-000000000000/providers/Microsoft.Authorization/policySetDefinitions/ldo-estate-baseline"
    error_message = "policy_set_definition_id must reach the body as policySetDefinitionId."
  }
}

run "standard_assignment_audit" {
  command = plan

  assert {
    condition     = azapi_resource.standard_assignment["estate"].type == "Microsoft.Security/standardAssignments@2024-08-01"
    error_message = "Assignments must use Microsoft.Security/standardAssignments@2024-08-01 by default."
  }

  assert {
    condition = jsonencode(azapi_resource.standard_assignment["estate"].body.properties) == jsonencode({
      displayName      = "Estate baseline"
      assignedStandard = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/providers/Microsoft.Security/securityStandards/8bb8be0a-6010-4789-812f-e4d661c4ed0e" }
      effect           = "Audit"
      excludedScopes   = []
    })
    error_message = "An Audit assignment by standard_key must reference the module's standard and carry no exemption or attestation data."
  }
}

run "standard_assignment_exempt_and_attest" {
  command = plan

  variables {
    standard_assignments = {
      exempt-vm = {
        scope_id     = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-ldo-euw-tst-001/providers/Microsoft.Compute/virtualMachines/vm-ldo-euw-tst-001"
        display_name = "Patched out of band"
        description  = "Vulnerabilities handled by the appliance vendor."
        standard_id  = "/providers/Microsoft.Security/securityStandards/1f3afdf9-d0c9-4c3d-847f-89da613e70a8"
        effect       = "Exempt"
        expires_on   = "2099-06-30T00:00:00Z"
        exemption    = { category = "mitigated", assessment_key = "1195AFFF-C881-495E-9BC5-1486211AE03F" }
      }
      attest-backup = {
        scope_id     = "/subscriptions/00000000-0000-0000-0000-000000000000"
        display_name = "Backups tested quarterly"
        standard_key = "estate"
        effect       = "Attest"
        attestation = {
          compliance_state = "compliant"
          assessment_key   = "ad4f3ff1-30eb-5042-16ed-27198f640b8d"
          evidence         = [{ description = "Restore test record", source_url = "https://example.com/evidence/restore-test" }]
        }
      }
      estate = {
        scope_id     = "/subscriptions/00000000-0000-0000-0000-000000000000"
        display_name = "Estate baseline"
        standard_key = "estate"
      }
    }
  }

  assert {
    condition = jsonencode(azapi_resource.standard_assignment["exempt-vm"].body.properties) == jsonencode({
      displayName      = "Patched out of band"
      description      = "Vulnerabilities handled by the appliance vendor."
      assignedStandard = { id = "/providers/Microsoft.Security/securityStandards/1f3afdf9-d0c9-4c3d-847f-89da613e70a8" }
      effect           = "Exempt"
      excludedScopes   = []
      expiresOn        = "2099-06-30T00:00:00Z"
      exemptionData = {
        exemptionCategory  = "mitigated"
        assignedAssessment = { assessmentKey = "1195afff-c881-495e-9bc5-1486211ae03f" }
      }
    })
    error_message = "An Exempt assignment must carry exemptionData and expiresOn, with the standard_id passed through."
  }

  assert {
    condition     = azapi_resource.standard_assignment["exempt-vm"].parent_id == "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-ldo-euw-tst-001/providers/Microsoft.Compute/virtualMachines/vm-ldo-euw-tst-001"
    error_message = "An assignment must be able to sit on a single resource."
  }

  assert {
    condition = jsonencode(azapi_resource.standard_assignment["attest-backup"].body.properties.attestationData) == jsonencode({
      complianceState    = "compliant"
      assignedAssessment = { assessmentKey = "ad4f3ff1-30eb-5042-16ed-27198f640b8d" }
      evidence           = [{ description = "Restore test record", sourceUrl = "https://example.com/evidence/restore-test" }]
    })
    error_message = "An Attest assignment must carry attestationData with its evidence."
  }

  assert {
    condition     = !contains(keys(azapi_resource.standard_assignment["attest-backup"].body.properties), "exemptionData")
    error_message = "An Attest assignment must not carry exemptionData."
  }
}

run "governance_rule_body" {
  command = plan

  assert {
    condition     = azapi_resource.governance_rule["high-severity"].type == "Microsoft.Security/governanceRules@2022-01-01-preview"
    error_message = "Governance rules must use Microsoft.Security/governanceRules@2022-01-01-preview by default."
  }

  assert {
    condition = jsonencode(azapi_resource.governance_rule["high-severity"].body.properties) == jsonencode({
      displayName                 = "High severity within seven days"
      rulePriority                = 100
      ruleType                    = "Integrated"
      sourceResourceType          = "Assessments"
      isDisabled                  = false
      isGracePeriod               = true
      excludedScopes              = []
      remediationTimeframe        = "7.00:00:00"
      ownerSource                 = { type = "ByTag", value = "Owner" }
      governanceEmailNotification = { disableManagerEmailNotification = false, disableOwnerEmailNotification = false }
      conditionSets               = [{ conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "High" }] }]
    })
    error_message = "The governance rule body must match the API's shape, with unset optional fields left out."
  }
}

run "governance_rule_values_and_management_scope" {
  command = plan

  variables {
    governance_rules = {
      platform = {
        scope_id                           = "/providers/Microsoft.Management/managementGroups/mg-ldo-platform"
        display_name                       = "Platform recommendations"
        description                        = "Named recommendations, owned by the platform team."
        priority                           = 10
        include_member_scopes              = true
        excluded_scopes                    = ["/subscriptions/11111111-1111-1111-1111-111111111111"]
        disable_manager_email_notification = true
        owner                              = { type = "Manually", value = "platform@example.com" }
        condition_sets = [
          { conditions = [{ property = "$.AssessmentKey", operator = "In", values = ["1c5de8e1-f68d-6a17-e0d2-ec259c42768c", "ad4f3ff1-30eb-5042-16ed-27198f640b8d"] }] },
        ]
      }
    }
  }

  assert {
    condition     = azapi_resource.governance_rule["platform"].body.properties.conditionSets[0].conditions[0].value == "[\"1c5de8e1-f68d-6a17-e0d2-ec259c42768c\",\"ad4f3ff1-30eb-5042-16ed-27198f640b8d\"]"
    error_message = "values must be sent as a JSON array string, the form the In operator takes."
  }

  assert {
    condition     = azapi_resource.governance_rule["platform"].body.properties.includeMemberScopes == true && jsonencode(azapi_resource.governance_rule["platform"].body.properties.excludedScopes) == jsonencode(["/subscriptions/11111111-1111-1111-1111-111111111111"])
    error_message = "include_member_scopes and excluded_scopes must reach the body."
  }

  assert {
    condition     = !contains(keys(azapi_resource.governance_rule["platform"].body.properties), "remediationTimeframe")
    error_message = "An unset remediation_timeframe must be left out of the body."
  }

  assert {
    condition     = azapi_resource.governance_rule["platform"].parent_id == "/providers/Microsoft.Management/managementGroups/mg-ldo-platform"
    error_message = "A governance rule must be able to sit on a management group."
  }
}

run "alerts_suppression_rule_body" {
  command = plan

  assert {
    condition     = azapi_resource.alerts_suppression_rule["dismiss-scanner"].type == "Microsoft.Security/alertsSuppressionRules@2019-01-01-preview"
    error_message = "Suppression rules must use Microsoft.Security/alertsSuppressionRules@2019-01-01-preview by default."
  }

  assert {
    condition     = azapi_resource.alerts_suppression_rule["dismiss-scanner"].name == "dismiss-scanner"
    error_message = "A suppression rule is named by its key."
  }

  assert {
    condition = jsonencode(azapi_resource.alerts_suppression_rule["dismiss-scanner"].body.properties) == jsonencode({
      alertType         = "IpAnomaly"
      reason            = "FalsePositive"
      state             = "Enabled"
      comment           = "Authorised vulnerability scanner."
      expirationDateUtc = "2099-12-31T00:00:00Z"
      suppressionAlertsScope = {
        allOf = [
          { field = "entities.ip.address", in = ["192.0.2.10", "192.0.2.11"] },
          { field = "entities.process.commandline", contains = "scanner.exe" },
        ]
      }
    })
    error_message = "The suppression rule body must match Microsoft's example shape."
  }
}

run "alerts_suppression_rule_without_conditions" {
  command = plan

  variables {
    alerts_suppression_rules = {
      all-of-type = {
        scope_id   = "/subscriptions/00000000-0000-0000-0000-000000000000"
        alert_type = "*"
        reason     = "Other"
      }
    }
  }

  assert {
    condition     = jsonencode(keys(azapi_resource.alerts_suppression_rule["all-of-type"].body.properties)) == jsonencode(["alertType", "reason", "state"])
    error_message = "A rule without conditions, comment or expiry must send only alertType, reason and state."
  }
}

run "connector_and_management_group_scopes" {
  command = plan

  variables {
    custom_recommendations = {
      aws-mfa = {
        scope_id        = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-ldo-euw-tst-001/providers/Microsoft.Security/securityConnectors/aws-ldo-tst"
        display_name    = "IAM users should have MFA"
        query           = "RawEntityMetadata | where Environment == 'AWS' | extend HealthStatus = 'HEALTHY' | project Id, Name, Environment, Identifiers, AdditionalData, Record, HealthStatus"
        cloud_providers = ["AWS"]
      }
    }
    security_standards = {
      platform = {
        scope_id        = "/providers/Microsoft.Management/managementGroups/mg-ldo-platform"
        display_name    = "Platform"
        cloud_providers = ["Azure", "AWS", "GCP"]
        assessment_keys = ["1195afff-c881-495e-9bc5-1486211ae03f"]
      }
    }
    standard_assignments = {
      platform = {
        scope_id     = "/providers/Microsoft.Management/managementGroups/mg-ldo-platform"
        display_name = "Platform"
        standard_key = "platform"
      }
    }
  }

  assert {
    condition     = azapi_resource.custom_recommendation["aws-mfa"].parent_id == "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-ldo-euw-tst-001/providers/Microsoft.Security/securityConnectors/aws-ldo-tst"
    error_message = "A custom recommendation must be able to sit on a security connector."
  }

  assert {
    condition     = azapi_resource.security_standard["platform"].parent_id == "/providers/Microsoft.Management/managementGroups/mg-ldo-platform" && azapi_resource.standard_assignment["platform"].parent_id == "/providers/Microsoft.Management/managementGroups/mg-ldo-platform"
    error_message = "Standards and assignments must be able to sit on a management group."
  }
}

run "explicit_names_are_lower_cased" {
  command = plan

  variables {
    security_standards = {
      estate = {
        scope_id        = "/subscriptions/00000000-0000-0000-0000-000000000000"
        display_name    = "Estate baseline"
        cloud_providers = ["Azure"]
        assessment_keys = ["1195afff-c881-495e-9bc5-1486211ae03f"]
        name            = "8BB8BE0A-6010-4789-812F-E4D661C4ED0E"
      }
    }
  }

  assert {
    condition     = azapi_resource.security_standard["estate"].name == "8bb8be0a-6010-4789-812f-e4d661c4ed0e"
    error_message = "An explicit name must be used, lower-cased."
  }
}

run "api_versions_are_variables" {
  command = plan

  variables {
    custom_recommendation_api_version   = "2099-01-01"
    security_standard_api_version       = "2099-01-01"
    standard_assignment_api_version     = "2099-01-01"
    governance_rule_api_version         = "2099-01-01-preview"
    alerts_suppression_rule_api_version = "2099-01-01-preview"
    # azapi refuses api-versions its embedded schema does not know.
    schema_validation_enabled = false
  }

  assert {
    condition = (
      azapi_resource.custom_recommendation["storage-https"].type == "Microsoft.Security/customRecommendations@2099-01-01" &&
      azapi_resource.security_standard["estate"].type == "Microsoft.Security/securityStandards@2099-01-01" &&
      azapi_resource.standard_assignment["estate"].type == "Microsoft.Security/standardAssignments@2099-01-01" &&
      azapi_resource.governance_rule["high-severity"].type == "Microsoft.Security/governanceRules@2099-01-01-preview" &&
      azapi_resource.alerts_suppression_rule["dismiss-scanner"].type == "Microsoft.Security/alertsSuppressionRules@2099-01-01-preview"
    )
    error_message = "Every api-version must come from its variable."
  }

  assert {
    condition     = azapi_resource.security_standard["estate"].schema_validation_enabled == false && azapi_resource.alerts_suppression_rule["dismiss-scanner"].schema_validation_enabled == false
    error_message = "schema_validation_enabled must reach every resource."
  }
}

run "retries_default_and_off" {
  command = plan

  assert {
    condition     = jsonencode(azapi_resource.governance_rule["high-severity"].retry.error_message_regex) == jsonencode(["(?i)MissingSubscriptionRegistration", "(?i)SubscriptionNotRegistered", "(?i)too many requests"])
    error_message = "The default retry set must reach the resources."
  }
}

run "retries_off" {
  command = plan

  variables {
    retry_error_message_regex = null
  }

  assert {
    condition     = azapi_resource.governance_rule["high-severity"].retry == null
    error_message = "retry_error_message_regex = null must turn retries off."
  }
}

# --- checks -------------------------------------------------------------------------------------

run "check_unassigned_standard_warns" {
  command = plan

  variables {
    standard_assignments = {}
  }

  expect_failures = [check.security_standards_assigned]
}

run "check_empty_standard_warns" {
  command = plan

  variables {
    security_standards = {
      estate = {
        scope_id        = "/subscriptions/00000000-0000-0000-0000-000000000000"
        display_name    = "Empty"
        cloud_providers = ["Azure"]
      }
    }
  }

  expect_failures = [check.security_standards_not_empty]
}

run "check_query_columns_warns" {
  command = plan

  variables {
    custom_recommendations = {
      storage-https = {
        scope_id        = "/subscriptions/00000000-0000-0000-0000-000000000000"
        display_name    = "No projection"
        query           = "RawEntityMetadata | where Environment == 'Azure'"
        cloud_providers = ["Azure"]
      }
    }
  }

  expect_failures = [check.custom_recommendation_query_columns]
}

run "check_missing_assessment_key_warns" {
  command = plan

  override_resource {
    target          = azapi_resource.custom_recommendation
    override_during = plan
    values = {
      output = { assessment_key = null }
    }
  }

  expect_failures = [check.custom_recommendation_assessment_keys_reported]
}

run "check_expired_assignment_warns" {
  command = plan

  variables {
    standard_assignments = {
      estate = {
        scope_id     = "/subscriptions/00000000-0000-0000-0000-000000000000"
        display_name = "Estate baseline"
        standard_key = "estate"
        expires_on   = "2020-01-01T00:00:00Z"
      }
    }
  }

  expect_failures = [check.standard_assignments_not_expired]
}

run "check_expired_suppression_rule_warns" {
  command = plan

  variables {
    alerts_suppression_rules = {
      old = {
        scope_id            = "/subscriptions/00000000-0000-0000-0000-000000000000"
        alert_type          = "*"
        reason              = "FalsePositive"
        expiration_date_utc = "2020-01-01T00:00:00Z"
      }
    }
  }

  expect_failures = [check.alerts_suppression_rules_not_expired]
}

# --- validations --------------------------------------------------------------------------------

run "rejects_recommendation_on_resource_group" {
  command = plan
  variables {
    custom_recommendations = {
      storage-https = {
        scope_id        = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-ldo-euw-tst-001"
        display_name    = "x"
        query           = "q"
        cloud_providers = ["Azure"]
      }
    }
  }
  expect_failures = [var.custom_recommendations]
}

run "rejects_recommendation_empty_query" {
  command = plan
  variables {
    custom_recommendations = {
      storage-https = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", query = " ", cloud_providers = ["Azure"] }
    }
  }
  expect_failures = [var.custom_recommendations]
}

run "rejects_recommendation_unknown_cloud" {
  command = plan
  variables {
    custom_recommendations = {
      storage-https = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", query = "q", cloud_providers = ["OCI"] }
    }
  }
  expect_failures = [var.custom_recommendations]
}

run "rejects_recommendation_duplicate_cloud" {
  command = plan
  variables {
    custom_recommendations = {
      storage-https = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", query = "q", cloud_providers = ["Azure", "Azure"] }
    }
  }
  expect_failures = [var.custom_recommendations]
}

run "rejects_recommendation_bad_severity" {
  command = plan
  variables {
    custom_recommendations = {
      storage-https = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", query = "q", cloud_providers = ["Azure"], severity = "Critical" }
    }
  }
  expect_failures = [var.custom_recommendations]
}

run "rejects_recommendation_bad_security_issue" {
  command = plan
  variables {
    custom_recommendations = {
      storage-https = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", query = "q", cloud_providers = ["Azure"], security_issue = "Misconfiguration" }
    }
  }
  expect_failures = [var.custom_recommendations]
}

run "rejects_recommendation_non_guid_name" {
  command = plan
  variables {
    custom_recommendations = {
      storage-https = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", query = "q", cloud_providers = ["Azure"], name = "storage-https" }
    }
  }
  expect_failures = [var.custom_recommendations]
}

run "rejects_standard_bad_scope" {
  command = plan
  variables {
    security_standards = {
      estate = { scope_id = "/subscriptions/not-a-guid", display_name = "x", cloud_providers = ["Azure"], assessment_keys = ["1195afff-c881-495e-9bc5-1486211ae03f"] }
    }
  }
  expect_failures = [var.security_standards]
}

run "rejects_standard_empty_display_name" {
  command = plan
  variables {
    security_standards = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "", cloud_providers = ["Azure"], assessment_keys = ["1195afff-c881-495e-9bc5-1486211ae03f"] }
    }
  }
  expect_failures = [var.security_standards]
}

run "rejects_standard_no_clouds" {
  command = plan
  variables {
    security_standards = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", cloud_providers = [], assessment_keys = ["1195afff-c881-495e-9bc5-1486211ae03f"] }
    }
  }
  expect_failures = [var.security_standards]
}

run "rejects_standard_non_guid_assessment_key" {
  command = plan
  variables {
    security_standards = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", cloud_providers = ["Azure"], assessment_keys = ["storage-https"] }
    }
  }
  expect_failures = [var.security_standards]
}

run "rejects_standard_duplicate_assessment_key" {
  command = plan
  variables {
    security_standards = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", cloud_providers = ["Azure"], assessment_keys = ["1195afff-c881-495e-9bc5-1486211ae03f", "1195AFFF-C881-495E-9BC5-1486211AE03F"] }
    }
  }
  expect_failures = [var.security_standards]
}

run "rejects_standard_unknown_custom_recommendation_key" {
  command = plan
  variables {
    security_standards = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", cloud_providers = ["Azure"], custom_recommendation_keys = ["missing"] }
    }
  }
  expect_failures = [var.security_standards]
}

run "rejects_standard_bad_policy_set_id" {
  command = plan
  variables {
    security_standards = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", cloud_providers = ["Azure"], assessment_keys = ["1195afff-c881-495e-9bc5-1486211ae03f"], policy_set_definition_id = "/subscriptions/00000000-0000-0000-0000-000000000000/providers/Microsoft.Authorization/policyDefinitions/one" }
    }
  }
  expect_failures = [var.security_standards]
}

run "rejects_standard_non_guid_name" {
  command = plan
  variables {
    security_standards = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", cloud_providers = ["Azure"], assessment_keys = ["1195afff-c881-495e-9bc5-1486211ae03f"], name = "estate" }
    }
  }
  expect_failures = [var.security_standards]
}

run "rejects_assignment_bad_scope" {
  command = plan
  variables {
    standard_assignments = {
      estate = { scope_id = "subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", standard_key = "estate" }
    }
  }
  expect_failures = [var.standard_assignments]
}

run "rejects_assignment_empty_display_name" {
  command = plan
  variables {
    standard_assignments = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = " ", standard_key = "estate" }
    }
  }
  expect_failures = [var.standard_assignments]
}

run "rejects_assignment_both_standard_refs" {
  command = plan
  variables {
    standard_assignments = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", standard_key = "estate", standard_id = "/providers/Microsoft.Security/securityStandards/1f3afdf9-d0c9-4c3d-847f-89da613e70a8" }
    }
  }
  expect_failures = [var.standard_assignments]
}

run "rejects_assignment_no_standard_ref" {
  command = plan
  variables {
    standard_assignments = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x" }
    }
  }
  expect_failures = [var.standard_assignments]
}

run "rejects_assignment_unknown_standard_key" {
  command = plan
  variables {
    standard_assignments = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", standard_key = "missing" }
    }
  }
  expect_failures = [var.standard_assignments]
}

run "rejects_assignment_bad_standard_id" {
  command = plan
  variables {
    standard_assignments = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", standard_id = "/providers/Microsoft.Security/securityStandards/asc-default" }
    }
  }
  expect_failures = [var.standard_assignments]
}

run "rejects_assignment_bad_effect" {
  command = plan
  variables {
    standard_assignments = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", standard_key = "estate", effect = "Deny" }
    }
  }
  expect_failures = [var.standard_assignments]
}

run "rejects_exempt_without_exemption" {
  command = plan
  variables {
    standard_assignments = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", standard_key = "estate", effect = "Exempt" }
    }
  }
  expect_failures = [var.standard_assignments]
}

run "rejects_audit_with_exemption" {
  command = plan
  variables {
    standard_assignments = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", standard_key = "estate", exemption = { category = "waiver", assessment_key = "1195afff-c881-495e-9bc5-1486211ae03f" } }
    }
  }
  expect_failures = [var.standard_assignments]
}

run "rejects_bad_exemption_category" {
  command = plan
  variables {
    standard_assignments = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", standard_key = "estate", effect = "Exempt", exemption = { category = "accepted", assessment_key = "1195afff-c881-495e-9bc5-1486211ae03f" } }
    }
  }
  expect_failures = [var.standard_assignments]
}

run "rejects_bad_attestation_state" {
  command = plan
  variables {
    standard_assignments = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", standard_key = "estate", effect = "Attest", attestation = { compliance_state = "Compliant", assessment_key = "1195afff-c881-495e-9bc5-1486211ae03f" } }
    }
  }
  expect_failures = [var.standard_assignments]
}

run "rejects_non_guid_exemption_key" {
  command = plan
  variables {
    standard_assignments = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", standard_key = "estate", effect = "Exempt", exemption = { category = "waiver", assessment_key = "mfa" } }
    }
  }
  expect_failures = [var.standard_assignments]
}

run "rejects_non_url_evidence" {
  command = plan
  variables {
    standard_assignments = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", standard_key = "estate", effect = "Attest", attestation = { compliance_state = "compliant", assessment_key = "1195afff-c881-495e-9bc5-1486211ae03f", evidence = [{ source_url = "file://c:/evidence.pdf" }] } }
    }
  }
  expect_failures = [var.standard_assignments]
}

run "rejects_bad_expires_on" {
  command = plan
  variables {
    standard_assignments = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", standard_key = "estate", expires_on = "30/06/2027" }
    }
  }
  expect_failures = [var.standard_assignments]
}

run "rejects_assignment_bad_excluded_scope" {
  command = plan
  variables {
    standard_assignments = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", standard_key = "estate", excluded_scopes = ["rg-ldo-euw-tst-001"] }
    }
  }
  expect_failures = [var.standard_assignments]
}

run "rejects_assignment_non_guid_name" {
  command = plan
  variables {
    standard_assignments = {
      estate = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", standard_key = "estate", name = "estate" }
    }
  }
  expect_failures = [var.standard_assignments]
}

run "rejects_governance_bad_scope" {
  command = plan
  variables {
    governance_rules = {
      high-severity = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-ldo-euw-tst-001", display_name = "x", priority = 1, owner = { type = "ByTag", value = "Owner" }, condition_sets = [{ conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "High" }] }] }
    }
  }
  expect_failures = [var.governance_rules]
}

run "rejects_governance_empty_display_name" {
  command = plan
  variables {
    governance_rules = {
      high-severity = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "", priority = 1, owner = { type = "ByTag", value = "Owner" }, condition_sets = [{ conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "High" }] }] }
    }
  }
  expect_failures = [var.governance_rules]
}

run "rejects_governance_priority_out_of_range" {
  command = plan
  variables {
    governance_rules = {
      high-severity = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", priority = 1001, owner = { type = "ByTag", value = "Owner" }, condition_sets = [{ conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "High" }] }] }
    }
  }
  expect_failures = [var.governance_rules]
}

run "rejects_governance_fractional_priority" {
  command = plan
  variables {
    governance_rules = {
      high-severity = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", priority = 1.5, owner = { type = "ByTag", value = "Owner" }, condition_sets = [{ conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "High" }] }] }
    }
  }
  expect_failures = [var.governance_rules]
}

run "rejects_governance_shared_priority" {
  command = plan
  variables {
    governance_rules = {
      one = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", priority = 5, owner = { type = "ByTag", value = "Owner" }, condition_sets = [{ conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "High" }] }] }
      two = { scope_id = "/SUBSCRIPTIONS/00000000-0000-0000-0000-000000000000", display_name = "y", priority = 5, owner = { type = "ByTag", value = "Owner" }, condition_sets = [{ conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "Low" }] }] }
    }
  }
  expect_failures = [var.governance_rules]
}

run "rejects_governance_bad_rule_type" {
  command = plan
  variables {
    governance_rules = {
      high-severity = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", priority = 1, rule_type = "Jira", owner = { type = "ByTag", value = "Owner" }, condition_sets = [{ conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "High" }] }] }
    }
  }
  expect_failures = [var.governance_rules]
}

run "rejects_governance_bad_timeframe" {
  command = plan
  variables {
    governance_rules = {
      high-severity = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", priority = 1, remediation_timeframe = "7d", owner = { type = "ByTag", value = "Owner" }, condition_sets = [{ conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "High" }] }] }
    }
  }
  expect_failures = [var.governance_rules]
}

run "rejects_governance_grace_period_without_timeframe" {
  command = plan
  variables {
    governance_rules = {
      high-severity = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", priority = 1, grace_period = true, owner = { type = "ByTag", value = "Owner" }, condition_sets = [{ conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "High" }] }] }
    }
  }
  expect_failures = [var.governance_rules]
}

run "rejects_governance_bad_owner_type" {
  command = plan
  variables {
    governance_rules = {
      high-severity = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", priority = 1, owner = { type = "ByGroup", value = "Owner" }, condition_sets = [{ conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "High" }] }] }
    }
  }
  expect_failures = [var.governance_rules]
}

run "rejects_governance_manual_owner_without_email" {
  command = plan
  variables {
    governance_rules = {
      high-severity = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", priority = 1, owner = { type = "Manually", value = "platform team" }, condition_sets = [{ conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "High" }] }] }
    }
  }
  expect_failures = [var.governance_rules]
}

run "rejects_governance_no_conditions" {
  command = plan
  variables {
    governance_rules = {
      high-severity = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", priority = 1, owner = { type = "ByTag", value = "Owner" }, condition_sets = [{ conditions = [] }] }
    }
  }
  expect_failures = [var.governance_rules]
}

run "rejects_governance_condition_with_value_and_values" {
  command = plan
  variables {
    governance_rules = {
      high-severity = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", priority = 1, owner = { type = "ByTag", value = "Owner" }, condition_sets = [{ conditions = [{ property = "$.AssessmentKey", operator = "In", value = "x", values = ["y"] }] }] }
    }
  }
  expect_failures = [var.governance_rules]
}

run "rejects_governance_property_without_path" {
  command = plan
  variables {
    governance_rules = {
      high-severity = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", priority = 1, owner = { type = "ByTag", value = "Owner" }, condition_sets = [{ conditions = [{ property = "Severity", operator = "Equals", value = "High" }] }] }
    }
  }
  expect_failures = [var.governance_rules]
}

run "rejects_governance_bad_excluded_scope" {
  command = plan
  variables {
    governance_rules = {
      high-severity = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", priority = 1, excluded_scopes = ["sub-ldo-dev"], owner = { type = "ByTag", value = "Owner" }, condition_sets = [{ conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "High" }] }] }
    }
  }
  expect_failures = [var.governance_rules]
}

run "rejects_governance_non_guid_name" {
  command = plan
  variables {
    governance_rules = {
      high-severity = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", display_name = "x", priority = 1, name = "high", owner = { type = "ByTag", value = "Owner" }, condition_sets = [{ conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "High" }] }] }
    }
  }
  expect_failures = [var.governance_rules]
}

run "rejects_suppression_bad_name" {
  command = plan
  variables {
    alerts_suppression_rules = {
      "-starts-with-dash" = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", alert_type = "*", reason = "Other" }
    }
  }
  expect_failures = [var.alerts_suppression_rules]
}

run "rejects_suppression_on_management_group" {
  command = plan
  variables {
    alerts_suppression_rules = {
      dismiss = { scope_id = "/providers/Microsoft.Management/managementGroups/mg-ldo-platform", alert_type = "*", reason = "Other" }
    }
  }
  expect_failures = [var.alerts_suppression_rules]
}

run "rejects_suppression_empty_reason" {
  command = plan
  variables {
    alerts_suppression_rules = {
      dismiss = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", alert_type = "*", reason = "" }
    }
  }
  expect_failures = [var.alerts_suppression_rules]
}

run "rejects_suppression_bad_state" {
  command = plan
  variables {
    alerts_suppression_rules = {
      dismiss = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", alert_type = "*", reason = "Other", state = "On" }
    }
  }
  expect_failures = [var.alerts_suppression_rules]
}

run "rejects_suppression_bad_expiry" {
  command = plan
  variables {
    alerts_suppression_rules = {
      dismiss = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", alert_type = "*", reason = "Other", expiration_date_utc = "next year" }
    }
  }
  expect_failures = [var.alerts_suppression_rules]
}

run "rejects_suppression_condition_with_both_operators" {
  command = plan
  variables {
    alerts_suppression_rules = {
      dismiss = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", alert_type = "*", reason = "Other", conditions = [{ field = "entities.ip.address", in = ["192.0.2.1"], contains = "192.0.2" }] }
    }
  }
  expect_failures = [var.alerts_suppression_rules]
}

run "rejects_suppression_condition_empty_in" {
  command = plan
  variables {
    alerts_suppression_rules = {
      dismiss = { scope_id = "/subscriptions/00000000-0000-0000-0000-000000000000", alert_type = "*", reason = "Other", conditions = [{ field = "entities.ip.address", in = [] }] }
    }
  }
  expect_failures = [var.alerts_suppression_rules]
}

run "rejects_bad_api_version" {
  command = plan
  variables {
    governance_rule_api_version = "latest"
  }
  expect_failures = [var.governance_rule_api_version]
}
