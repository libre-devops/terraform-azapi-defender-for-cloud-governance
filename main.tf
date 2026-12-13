# Defender for Cloud compliance and governance through azapi. azurerm has no resource for any of
# these five types:
#
# - Microsoft.Security/customRecommendations  KQL recommendations         2024-08-01
# - Microsoft.Security/securityStandards      custom standards            2024-08-01
# - Microsoft.Security/standardAssignments    audit, exempt or attest     2024-08-01
# - Microsoft.Security/governanceRules        owners and due dates        2022-01-01-preview
# - Microsoft.Security/alertsSuppressionRules automatic alert dismissal   2019-01-01-preview
#
# All five are proxy resources (no location, no tags) that sit under a scope passed in by id. The
# first four need a GUID as their name, so the module derives a stable one from the entry's key and
# scope unless the entry sets name.

locals {
  # uuidv5 is deterministic: the same key and scope always give the same name, so a plan never
  # renames anything by itself. Changing an entry's key or scope_id gives a new name, which
  # replaces the resource.
  name_namespace = "https://registry.terraform.io/modules/libre-devops/defender-for-cloud-governance/azapi"

  retry = var.retry_error_message_regex == null ? null : { error_message_regex = var.retry_error_message_regex }

  custom_recommendation_names = {
    for k, r in var.custom_recommendations : k => lower(coalesce(r.name, uuidv5("url", "${local.name_namespace}/customRecommendations/${lower(r.scope_id)}/${k}")))
  }
  security_standard_names = {
    for k, s in var.security_standards : k => lower(coalesce(s.name, uuidv5("url", "${local.name_namespace}/securityStandards/${lower(s.scope_id)}/${k}")))
  }
  standard_assignment_names = {
    for k, a in var.standard_assignments : k => lower(coalesce(a.name, uuidv5("url", "${local.name_namespace}/standardAssignments/${lower(a.scope_id)}/${k}")))
  }
  governance_rule_names = {
    for k, r in var.governance_rules : k => lower(coalesce(r.name, uuidv5("url", "${local.name_namespace}/governanceRules/${lower(r.scope_id)}/${k}")))
  }
}

resource "azapi_resource" "custom_recommendation" {
  for_each = var.custom_recommendations

  type      = "Microsoft.Security/customRecommendations@${var.custom_recommendation_api_version}"
  name      = local.custom_recommendation_names[each.key]
  parent_id = each.value.scope_id

  body = {
    properties = merge(
      {
        displayName    = each.value.display_name
        query          = each.value.query
        cloudProviders = each.value.cloud_providers
        severity       = each.value.severity
        securityIssue  = each.value.security_issue
      },
      each.value.description == "" ? {} : { description = each.value.description },
      each.value.remediation_description == "" ? {} : { remediationDescription = each.value.remediation_description },
    )
  }

  # Azure generates the assessment key a standard needs to include this recommendation. It is not
  # the resource name.
  response_export_values = {
    assessment_key = "properties.assessmentKey"
  }

  schema_validation_enabled = var.schema_validation_enabled
  retry                     = local.retry

  timeouts {
    create = var.timeouts.create
    read   = var.timeouts.read
    update = var.timeouts.update
    delete = var.timeouts.delete
  }
}

resource "azapi_resource" "security_standard" {
  for_each = var.security_standards

  type      = "Microsoft.Security/securityStandards@${var.security_standard_api_version}"
  name      = local.security_standard_names[each.key]
  parent_id = each.value.scope_id

  body = {
    properties = merge(
      {
        displayName    = each.value.display_name
        cloudProviders = each.value.cloud_providers
        assessments = [
          for key in concat(
            [for k in each.value.assessment_keys : lower(k)],
            [for k in each.value.custom_recommendation_keys : azapi_resource.custom_recommendation[k].output.assessment_key],
          ) : { assessmentKey = key }
        ]
      },
      each.value.description == "" ? {} : { description = each.value.description },
      each.value.policy_set_definition_id == null ? {} : { policySetDefinitionId = each.value.policy_set_definition_id },
    )
  }

  schema_validation_enabled = var.schema_validation_enabled
  retry                     = local.retry

  timeouts {
    create = var.timeouts.create
    read   = var.timeouts.read
    update = var.timeouts.update
    delete = var.timeouts.delete
  }
}

resource "azapi_resource" "standard_assignment" {
  for_each = var.standard_assignments

  type      = "Microsoft.Security/standardAssignments@${var.standard_assignment_api_version}"
  name      = local.standard_assignment_names[each.key]
  parent_id = each.value.scope_id

  body = {
    properties = merge(
      {
        displayName      = each.value.display_name
        assignedStandard = { id = each.value.standard_key != null ? azapi_resource.security_standard[each.value.standard_key].id : each.value.standard_id }
        effect           = each.value.effect
        excludedScopes   = each.value.excluded_scopes
      },
      each.value.description == "" ? {} : { description = each.value.description },
      each.value.expires_on == null ? {} : { expiresOn = each.value.expires_on },
      each.value.exemption == null ? {} : {
        exemptionData = {
          exemptionCategory  = each.value.exemption.category
          assignedAssessment = { assessmentKey = lower(each.value.exemption.assessment_key) }
        }
      },
      each.value.attestation == null ? {} : {
        attestationData = {
          complianceState    = each.value.attestation.compliance_state
          assignedAssessment = { assessmentKey = lower(each.value.attestation.assessment_key) }
          evidence           = [for e in each.value.attestation.evidence : { description = e.description, sourceUrl = e.source_url }]
        }
      },
    )
  }

  schema_validation_enabled = var.schema_validation_enabled
  retry                     = local.retry

  timeouts {
    create = var.timeouts.create
    read   = var.timeouts.read
    update = var.timeouts.update
    delete = var.timeouts.delete
  }
}

resource "azapi_resource" "governance_rule" {
  for_each = var.governance_rules

  type      = "Microsoft.Security/governanceRules@${var.governance_rule_api_version}"
  name      = local.governance_rule_names[each.key]
  parent_id = each.value.scope_id

  body = {
    properties = merge(
      {
        displayName  = each.value.display_name
        rulePriority = each.value.priority
        ruleType     = each.value.rule_type
        # The only value the API defines: governance rules act on recommendations (assessments).
        sourceResourceType = "Assessments"
        isDisabled         = each.value.disabled
        isGracePeriod      = each.value.grace_period
        excludedScopes     = each.value.excluded_scopes
        ownerSource        = { type = each.value.owner.type, value = each.value.owner.value }
        governanceEmailNotification = {
          disableManagerEmailNotification = each.value.disable_manager_email_notification
          disableOwnerEmailNotification   = each.value.disable_owner_email_notification
        }
        # A condition's value is a string in the API. values is sent as a JSON array string, the
        # form Microsoft's examples use with the In operator.
        conditionSets = [
          for s in each.value.condition_sets : {
            conditions = [
              for c in s.conditions : {
                property = c.property
                operator = c.operator
                value    = c.values != null ? jsonencode(c.values) : c.value
              }
            ]
          }
        ]
      },
      each.value.description == "" ? {} : { description = each.value.description },
      each.value.remediation_timeframe == null ? {} : { remediationTimeframe = each.value.remediation_timeframe },
      each.value.include_member_scopes == null ? {} : { includeMemberScopes = each.value.include_member_scopes },
    )
  }

  schema_validation_enabled = var.schema_validation_enabled
  retry                     = local.retry

  timeouts {
    create = var.timeouts.create
    read   = var.timeouts.read
    update = var.timeouts.update
    delete = var.timeouts.delete
  }
}

resource "azapi_resource" "alerts_suppression_rule" {
  for_each = var.alerts_suppression_rules

  type      = "Microsoft.Security/alertsSuppressionRules@${var.alerts_suppression_rule_api_version}"
  name      = each.key
  parent_id = each.value.scope_id

  body = {
    properties = merge(
      {
        alertType = each.value.alert_type
        reason    = each.value.reason
        state     = each.value.state
      },
      each.value.comment == null ? {} : { comment = each.value.comment },
      each.value.expiration_date_utc == null ? {} : { expirationDateUtc = each.value.expiration_date_utc },
      length(each.value.conditions) == 0 ? {} : {
        suppressionAlertsScope = {
          # Each condition is a field plus exactly one operator, as in Microsoft's example.
          allOf = [
            for c in each.value.conditions : merge(
              { field = c.field },
              c.in == null ? {} : { in = c.in },
              c.contains == null ? {} : { contains = c.contains },
            )
          ]
        }
      },
    )
  }

  schema_validation_enabled = var.schema_validation_enabled
  retry                     = local.retry

  timeouts {
    create = var.timeouts.create
    read   = var.timeouts.read
    update = var.timeouts.update
    delete = var.timeouts.delete
  }
}
