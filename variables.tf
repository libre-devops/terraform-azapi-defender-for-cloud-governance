variable "alerts_suppression_rule_api_version" {
  description = "api-version for Microsoft.Security/alertsSuppressionRules. PREVIEW: 2019-01-01-preview is the only version the resource provider offers. Bump it here from the root module when Microsoft publishes another."
  type        = string
  default     = "2019-01-01-preview"

  validation {
    condition     = can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}(-preview)?$", var.alerts_suppression_rule_api_version))
    error_message = "alerts_suppression_rule_api_version must be an Azure api-version such as 2019-01-01-preview."
  }
}

variable "alerts_suppression_rules" {
  description = <<DESC
PREVIEW API (2019-01-01-preview). Alert suppression rules, keyed by rule name. A matching alert is
dismissed automatically: it stays in the alerts list but stops notifying. Rules exist per
subscription only; Microsoft suppresses alerts for a management group through Azure Policy instead.
A rule only applies to alert types that have already fired at least once.

- scope_id: the subscription id, /subscriptions/<guid>.
- alert_type: the alert type to suppress, or "*" for every type.
- reason: why the alerts are dismissed. Microsoft publishes no list of values; its own example uses
  "FalsePositive".
- state: Enabled (default), Disabled or Expired.
- comment: free text.
- expiration_date_utc: when the rule stops applying, as an RFC 3339 timestamp. Omit for no expiry.
- conditions: entity conditions that must all match, each a field (such as entities.ip.address)
  with either an in list or a contains string. Omit to suppress every alert of the type.

The key is the rule name: 2 to 50 characters, starting with a letter or digit, using only letters,
digits, dashes and underscores.
DESC
  type = map(object({
    scope_id            = string
    alert_type          = string
    reason              = string
    state               = optional(string, "Enabled")
    comment             = optional(string)
    expiration_date_utc = optional(string)
    conditions = optional(list(object({
      field    = string
      in       = optional(list(string))
      contains = optional(string)
    })), [])
  }))
  default  = {}
  nullable = false

  validation {
    condition     = alltrue([for name in keys(var.alerts_suppression_rules) : can(regex("^[A-Za-z0-9][A-Za-z0-9_-]{1,49}$", name))])
    error_message = "Each alerts_suppression_rules key is the rule name: 2 to 50 characters, starting with a letter or digit, using only letters, digits, dashes and underscores."
  }

  validation {
    condition     = alltrue([for r in values(var.alerts_suppression_rules) : can(regex("(?i)^/subscriptions/[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$", r.scope_id))])
    error_message = "alerts_suppression_rules scope_id must be a subscription id (/subscriptions/<guid>). Suppression rules exist per subscription only."
  }

  validation {
    condition     = alltrue([for r in values(var.alerts_suppression_rules) : length(trimspace(r.alert_type)) > 0 && length(trimspace(r.reason)) > 0])
    error_message = "Each alerts_suppression_rules entry needs a non-empty alert_type (\"*\" for every type) and reason."
  }

  validation {
    condition     = alltrue([for r in values(var.alerts_suppression_rules) : contains(["Enabled", "Disabled", "Expired"], r.state)])
    error_message = "alerts_suppression_rules state must be Enabled, Disabled or Expired."
  }

  validation {
    condition     = alltrue([for r in values(var.alerts_suppression_rules) : r.expiration_date_utc == null || can(timeadd(r.expiration_date_utc, "0s"))])
    error_message = "alerts_suppression_rules expiration_date_utc must be an RFC 3339 timestamp such as 2027-06-30T00:00:00Z."
  }

  validation {
    condition = alltrue(flatten([
      for r in values(var.alerts_suppression_rules) : [
        for c in r.conditions : length(trimspace(c.field)) > 0 && ((c.in == null) != (c.contains == null)) && try(length(c.in), 1) > 0
      ]
    ]))
    error_message = "Each alerts_suppression_rules condition needs a field and exactly one of in (a non-empty list) or contains."
  }
}

variable "custom_recommendation_api_version" {
  description = "api-version for Microsoft.Security/customRecommendations. 2024-08-01 is the newest the resource provider offers; bump it here from the root module when Microsoft publishes another."
  type        = string
  default     = "2024-08-01"

  validation {
    condition     = can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}(-preview)?$", var.custom_recommendation_api_version))
    error_message = "custom_recommendation_api_version must be an Azure api-version such as 2024-08-01."
  }
}

variable "custom_recommendations" {
  description = <<DESC
Custom recommendations, keyed by a name you choose. Each is a KQL query that Defender for Cloud runs
over its inventory of Azure, AWS and GCP resources; resources the query marks UNHEALTHY become
findings. KQL custom recommendations need the paid Defender CSPM plan on the scope.

- scope_id: where the recommendation lives: a subscription (/subscriptions/<guid>), a management
  group (/providers/Microsoft.Management/managementGroups/<name>) or a security connector
  (.../providers/Microsoft.Security/securityConnectors/<name>, for AWS and GCP).
- display_name: the recommendation's name in the portal.
- query: the KQL. Microsoft requires it to return Id, Name, Environment, Identifiers,
  AdditionalData, Record and HealthStatus, with HealthStatus set to 'UNHEALTHY' or 'HEALTHY' for
  every resource in scope (see the README).
- cloud_providers: which clouds it covers: any of Azure, AWS and GCP.
- severity: High, Medium or Low (default Low, the API's default).
- security_issue: Vulnerability, ExcessivePermissions, AnonymousAccess, NetworkExposure,
  TrafficEncryption or BestPractices (default BestPractices, the API's default).
- description and remediation_description: shown with the findings.
- name: the resource name, a GUID. Leave it unset and the module derives a stable one from the key
  and scope; set it to adopt an existing recommendation.

Add a recommendation to a custom standard through that standard's custom_recommendation_keys.
DESC
  type = map(object({
    scope_id                = string
    display_name            = string
    query                   = string
    cloud_providers         = list(string)
    severity                = optional(string, "Low")
    security_issue          = optional(string, "BestPractices")
    description             = optional(string, "")
    remediation_description = optional(string, "")
    name                    = optional(string)
  }))
  default  = {}
  nullable = false

  validation {
    condition = alltrue([
      for r in values(var.custom_recommendations) : can(regex(
        "(?i)^(/subscriptions/[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}|/providers/Microsoft\\.Management/managementGroups/[^/]+|/subscriptions/[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}/resourceGroups/[^/]+/providers/Microsoft\\.Security/securityConnectors/[^/]+)$",
        r.scope_id
      ))
    ])
    error_message = "custom_recommendations scope_id must be a subscription, management group or security connector id."
  }

  validation {
    condition     = alltrue([for r in values(var.custom_recommendations) : length(trimspace(r.display_name)) > 0 && length(trimspace(r.query)) > 0])
    error_message = "Each custom_recommendations entry needs a non-empty display_name and query."
  }

  validation {
    condition = alltrue([
      for r in values(var.custom_recommendations) :
      length(r.cloud_providers) > 0 && length(distinct(r.cloud_providers)) == length(r.cloud_providers) && alltrue([for c in r.cloud_providers : contains(["Azure", "AWS", "GCP"], c)])
    ])
    error_message = "custom_recommendations cloud_providers must list one or more of Azure, AWS and GCP, each once."
  }

  validation {
    condition     = alltrue([for r in values(var.custom_recommendations) : contains(["High", "Medium", "Low"], r.severity)])
    error_message = "custom_recommendations severity must be High, Medium or Low."
  }

  validation {
    condition     = alltrue([for r in values(var.custom_recommendations) : contains(["Vulnerability", "ExcessivePermissions", "AnonymousAccess", "NetworkExposure", "TrafficEncryption", "BestPractices"], r.security_issue)])
    error_message = "custom_recommendations security_issue must be Vulnerability, ExcessivePermissions, AnonymousAccess, NetworkExposure, TrafficEncryption or BestPractices."
  }

  validation {
    condition     = alltrue([for r in values(var.custom_recommendations) : r.name == null || can(regex("(?i)^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$", r.name))])
    error_message = "custom_recommendations name, when set, must be a GUID: the API requires one."
  }
}

variable "governance_rule_api_version" {
  description = "api-version for Microsoft.Security/governanceRules. PREVIEW: 2022-01-01-preview is the only version the resource provider offers. Bump it here from the root module when Microsoft publishes another."
  type        = string
  default     = "2022-01-01-preview"

  validation {
    condition     = can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}(-preview)?$", var.governance_rule_api_version))
    error_message = "governance_rule_api_version must be an Azure api-version such as 2022-01-01-preview."
  }
}

variable "governance_rules" {
  description = <<DESC
PREVIEW API (2022-01-01-preview). Governance rules, keyed by a name you choose. A rule assigns an
owner and a due date to the recommendations it matches, so remediation has an owner and an SLA.
Governance rules need the paid Defender CSPM plan.

- scope_id: a subscription, management group or security connector id. Rules on a management scope
  apply before rules on a single subscription, account or project.
- display_name and description.
- priority: 0 to 1000; the lower number wins when several rules match one recommendation. Two rules
  on the same scope cannot share a priority.
- rule_type: Integrated (default) or ServiceNow.
- remediation_timeframe: time from a recommendation being matched to its due date, as
  days.hh:mm:ss (7.00:00:00 is seven days). The portal offers 7, 14, 30 and 90 days.
- grace_period: keep matched resources out of the secure score until they are overdue. Needs a
  remediation_timeframe.
- disabled: keep the rule but stop it acting.
- excluded_scopes: ids under a management scope to leave out. The portal cannot set these.
- include_member_scopes: the API's includeMemberScopes flag, which Microsoft describes only as
  defining whether the rule is a management scope rule. Left out of the request when unset.
- owner: who is responsible. type Manually with an email address as value, or ByTag with the tag
  key (such as Owner) that holds the owner on the resource.
- disable_manager_email_notification and disable_owner_email_notification: turn off the weekly
  emails to owners and to their managers.
- condition_sets: which recommendations the rule matches (see the README). Each condition has a
  property (such as $.AssessmentKey or $.Metadata.Severity), an operator (such as In or Equals),
  and either value (sent as given) or values (sent as a JSON array string, the form In takes).
- name: the resource name, a GUID. Leave it unset for a stable derived one; set it to adopt an
  existing rule.
DESC
  type = map(object({
    scope_id                           = string
    display_name                       = string
    description                        = optional(string, "")
    priority                           = number
    rule_type                          = optional(string, "Integrated")
    remediation_timeframe              = optional(string)
    grace_period                       = optional(bool, false)
    disabled                           = optional(bool, false)
    excluded_scopes                    = optional(list(string), [])
    include_member_scopes              = optional(bool)
    disable_manager_email_notification = optional(bool, false)
    disable_owner_email_notification   = optional(bool, false)
    owner = object({
      type  = string
      value = string
    })
    condition_sets = list(object({
      conditions = list(object({
        property = string
        operator = string
        value    = optional(string)
        values   = optional(list(string))
      }))
    }))
    name = optional(string)
  }))
  default  = {}
  nullable = false

  validation {
    condition = alltrue([
      for r in values(var.governance_rules) : can(regex(
        "(?i)^(/subscriptions/[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}|/providers/Microsoft\\.Management/managementGroups/[^/]+|/subscriptions/[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}/resourceGroups/[^/]+/providers/Microsoft\\.Security/securityConnectors/[^/]+)$",
        r.scope_id
      ))
    ])
    error_message = "governance_rules scope_id must be a subscription, management group or security connector id."
  }

  validation {
    condition     = alltrue([for r in values(var.governance_rules) : length(trimspace(r.display_name)) > 0])
    error_message = "Each governance_rules entry needs a non-empty display_name."
  }

  validation {
    condition     = alltrue([for r in values(var.governance_rules) : r.priority >= 0 && r.priority <= 1000 && floor(r.priority) == r.priority])
    error_message = "governance_rules priority must be a whole number from 0 to 1000."
  }

  validation {
    condition     = length(distinct([for r in values(var.governance_rules) : "${lower(r.scope_id)}|${r.priority}"])) == length(var.governance_rules)
    error_message = "Two governance_rules on the same scope share a priority. The API refuses rules with the same priority on one scope."
  }

  validation {
    condition     = alltrue([for r in values(var.governance_rules) : contains(["Integrated", "ServiceNow"], r.rule_type)])
    error_message = "governance_rules rule_type must be Integrated or ServiceNow."
  }

  validation {
    condition     = alltrue([for r in values(var.governance_rules) : r.remediation_timeframe == null || can(regex("^[0-9]+\\.[0-9]{2}:[0-9]{2}:[0-9]{2}$", coalesce(r.remediation_timeframe, "x")))])
    error_message = "governance_rules remediation_timeframe must be days.hh:mm:ss, such as 7.00:00:00 for seven days."
  }

  validation {
    condition     = alltrue([for r in values(var.governance_rules) : !r.grace_period || r.remediation_timeframe != null])
    error_message = "A governance rule with grace_period = true needs a remediation_timeframe: the grace period lasts until the due date."
  }

  validation {
    condition     = alltrue([for r in values(var.governance_rules) : contains(["Manually", "ByTag"], r.owner.type) && length(trimspace(r.owner.value)) > 0])
    error_message = "governance_rules owner type must be Manually or ByTag, with a non-empty value (an email address, or the tag key)."
  }

  validation {
    condition     = alltrue([for r in values(var.governance_rules) : r.owner.type != "Manually" || can(regex("^[^@\\s]+@[^@\\s]+$", r.owner.value))])
    error_message = "A governance rule owner of type Manually takes an email address as its value."
  }

  validation {
    condition = alltrue([
      for r in values(var.governance_rules) :
      length(r.condition_sets) > 0 && alltrue([for s in r.condition_sets : length(s.conditions) > 0])
    ])
    error_message = "Each governance rule needs at least one condition set, and each set at least one condition."
  }

  validation {
    condition = alltrue(flatten([
      for r in values(var.governance_rules) : [
        for s in r.condition_sets : [
          for c in s.conditions :
          startswith(c.property, "$.") && length(trimspace(c.operator)) > 0 && ((c.value == null) != (c.values == null))
        ]
      ]
    ]))
    error_message = "Each governance rule condition needs a property starting with $. (such as $.AssessmentKey), an operator, and exactly one of value or values."
  }

  validation {
    condition = alltrue(flatten([
      for r in values(var.governance_rules) : [for s in r.excluded_scopes : can(regex("(?i)^/(subscriptions|providers)/", s))]
    ]))
    error_message = "governance_rules excluded_scopes must be Azure resource ids, starting /subscriptions/ or /providers/."
  }

  validation {
    condition     = alltrue([for r in values(var.governance_rules) : r.name == null || can(regex("(?i)^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$", r.name))])
    error_message = "governance_rules name, when set, must be a GUID: the API requires one."
  }
}

variable "retry_error_message_regex" {
  description = <<DESC
Regular expressions azapi retries on when a write fails. The default covers the transient cases
only: a resource provider registration that has not reached the region yet, and throttling. Set
null to turn retries off.
DESC
  type        = list(string)
  default     = ["(?i)MissingSubscriptionRegistration", "(?i)SubscriptionNotRegistered", "(?i)too many requests"]
}

variable "schema_validation_enabled" {
  description = <<DESC
Validate request bodies against the schema embedded in the azapi provider at plan. That schema only
knows the api-versions the installed azapi release shipped with (as of azapi 2.14: 2024-08-01 for
securityStandards, standardAssignments and customRecommendations, 2022-01-01-preview for
governanceRules and 2019-01-01-preview for alertsSuppressionRules), and azapi refuses any other.
When you bump an api-version past what your azapi knows, either upgrade azapi or set this to false,
and ARM validates the body on the PUT instead.
DESC
  type        = bool
  default     = true
  nullable    = false
}

variable "security_standard_api_version" {
  description = "api-version for Microsoft.Security/securityStandards. 2024-08-01 is the newest the resource provider offers; bump it here from the root module when Microsoft publishes another."
  type        = string
  default     = "2024-08-01"

  validation {
    condition     = can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}(-preview)?$", var.security_standard_api_version))
    error_message = "security_standard_api_version must be an Azure api-version such as 2024-08-01."
  }
}

variable "security_standards" {
  description = <<DESC
Custom security standards, keyed by a name you choose. A standard is a named set of recommendations
(built-in or custom) that Defender for Cloud assesses together and reports in the regulatory
compliance dashboard. Creating one does nothing until it is assigned (standard_assignments).

- scope_id: a subscription, management group or security connector id.
- display_name and description.
- cloud_providers: which clouds the standard covers: any of Azure, AWS and GCP.
- assessment_keys: recommendation keys (GUIDs) to include, such as built-in ones from
  az security assessment-metadata list.
- custom_recommendation_keys: keys of entries in custom_recommendations to include. The module
  resolves each to the recommendation's assessment key, which Azure generates.
- policy_set_definition_id: an Azure Policy initiative to associate with the standard.
- name: the resource name, a GUID. Leave it unset for a stable derived one; set it to adopt an
  existing standard.
DESC
  type = map(object({
    scope_id                   = string
    display_name               = string
    description                = optional(string, "")
    cloud_providers            = list(string)
    assessment_keys            = optional(list(string), [])
    custom_recommendation_keys = optional(list(string), [])
    policy_set_definition_id   = optional(string)
    name                       = optional(string)
  }))
  default  = {}
  nullable = false

  validation {
    condition = alltrue([
      for s in values(var.security_standards) : can(regex(
        "(?i)^(/subscriptions/[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}|/providers/Microsoft\\.Management/managementGroups/[^/]+|/subscriptions/[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}/resourceGroups/[^/]+/providers/Microsoft\\.Security/securityConnectors/[^/]+)$",
        s.scope_id
      ))
    ])
    error_message = "security_standards scope_id must be a subscription, management group or security connector id."
  }

  validation {
    condition     = alltrue([for s in values(var.security_standards) : length(trimspace(s.display_name)) > 0])
    error_message = "Each security_standards entry needs a non-empty display_name."
  }

  validation {
    condition = alltrue([
      for s in values(var.security_standards) :
      length(s.cloud_providers) > 0 && length(distinct(s.cloud_providers)) == length(s.cloud_providers) && alltrue([for c in s.cloud_providers : contains(["Azure", "AWS", "GCP"], c)])
    ])
    error_message = "security_standards cloud_providers must list one or more of Azure, AWS and GCP, each once."
  }

  validation {
    condition = alltrue(flatten([
      for s in values(var.security_standards) : [for k in s.assessment_keys : can(regex("(?i)^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$", k))]
    ]))
    error_message = "security_standards assessment_keys must be recommendation keys (GUIDs)."
  }

  validation {
    condition = alltrue([
      for s in values(var.security_standards) : length(distinct([for k in s.assessment_keys : lower(k)])) == length(s.assessment_keys) && length(distinct(s.custom_recommendation_keys)) == length(s.custom_recommendation_keys)
    ])
    error_message = "A security standard lists the same assessment key or custom recommendation key twice."
  }

  validation {
    condition = alltrue(flatten([
      for s in values(var.security_standards) : [for k in s.custom_recommendation_keys : contains(keys(var.custom_recommendations), k)]
    ]))
    error_message = "A security_standards custom_recommendation_keys entry names a key that is not in custom_recommendations."
  }

  validation {
    condition     = alltrue([for s in values(var.security_standards) : s.policy_set_definition_id == null || can(regex("(?i)/providers/Microsoft\\.Authorization/policySetDefinitions/[^/]+$", coalesce(s.policy_set_definition_id, "x")))])
    error_message = "security_standards policy_set_definition_id must be an Azure Policy initiative id (.../providers/Microsoft.Authorization/policySetDefinitions/<name>)."
  }

  validation {
    condition     = alltrue([for s in values(var.security_standards) : s.name == null || can(regex("(?i)^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$", s.name))])
    error_message = "security_standards name, when set, must be a GUID: the API requires one."
  }
}

variable "standard_assignment_api_version" {
  description = "api-version for Microsoft.Security/standardAssignments. 2024-08-01 is the newest the resource provider offers; bump it here from the root module when Microsoft publishes another."
  type        = string
  default     = "2024-08-01"

  validation {
    condition     = can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}(-preview)?$", var.standard_assignment_api_version))
    error_message = "standard_assignment_api_version must be an Azure api-version such as 2024-08-01."
  }
}

variable "standard_assignments" {
  description = <<DESC
Standard assignments, keyed by a name you choose. An assignment applies a standard to a scope with
an effect:

- Audit: assess the scope against the standard. This is what turns a standard on.
- Exempt: exempt one recommendation in the standard on this scope, with a category of waiver or
  mitigated (exemption block).
- Attest: record a manual compliance state, with optional evidence links, for one recommendation
  in the standard (attestation block).

Fields:

- scope_id: any Azure resource id: a management group, subscription, resource group, a single
  resource (the usual scope for an exemption) or a security connector.
- display_name and description.
- standard_key or standard_id (exactly one): a key in security_standards, or the id of an existing
  standard, such as a built-in one (/providers/Microsoft.Security/securityStandards/<guid>).
- effect: Audit (default), Exempt or Attest.
- excluded_scopes: ids under a management scope to leave out.
- expires_on: when the assignment lapses, as an RFC 3339 timestamp.
- exemption: { category = waiver or mitigated, assessment_key }. Required for Exempt only.
- attestation: { compliance_state = unknown, compliant or nonCompliant, assessment_key, evidence =
  [{ description, source_url }] }. Required for Attest only.
- name: the resource name, a GUID. Leave it unset for a stable derived one; set it to adopt an
  existing assignment.
DESC
  type = map(object({
    scope_id        = string
    display_name    = string
    description     = optional(string, "")
    standard_key    = optional(string)
    standard_id     = optional(string)
    effect          = optional(string, "Audit")
    excluded_scopes = optional(list(string), [])
    expires_on      = optional(string)
    exemption = optional(object({
      category       = string
      assessment_key = string
    }))
    attestation = optional(object({
      compliance_state = string
      assessment_key   = string
      evidence = optional(list(object({
        description = optional(string, "")
        source_url  = string
      })), [])
    }))
    name = optional(string)
  }))
  default  = {}
  nullable = false

  validation {
    condition     = alltrue([for a in values(var.standard_assignments) : can(regex("(?i)^/(subscriptions/[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}|providers/Microsoft\\.Management/managementGroups/[^/]+)(/.*)?$", a.scope_id))])
    error_message = "standard_assignments scope_id must be an Azure resource id under a subscription or management group."
  }

  validation {
    condition     = alltrue([for a in values(var.standard_assignments) : length(trimspace(a.display_name)) > 0])
    error_message = "Each standard_assignments entry needs a non-empty display_name."
  }

  validation {
    condition     = alltrue([for a in values(var.standard_assignments) : (a.standard_key == null) != (a.standard_id == null)])
    error_message = "Each standard_assignments entry needs exactly one of standard_key (a key in security_standards) or standard_id."
  }

  validation {
    condition     = alltrue([for a in values(var.standard_assignments) : a.standard_key == null || contains(keys(var.security_standards), coalesce(a.standard_key, "-"))])
    error_message = "A standard_assignments standard_key names a key that is not in security_standards."
  }

  validation {
    condition     = alltrue([for a in values(var.standard_assignments) : a.standard_id == null || can(regex("(?i)/providers/Microsoft\\.Security/securityStandards/[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$", coalesce(a.standard_id, "x")))])
    error_message = "standard_assignments standard_id must be a security standard id ending /providers/Microsoft.Security/securityStandards/<guid>."
  }

  validation {
    condition     = alltrue([for a in values(var.standard_assignments) : contains(["Audit", "Exempt", "Attest"], a.effect)])
    error_message = "standard_assignments effect must be Audit, Exempt or Attest."
  }

  validation {
    condition = alltrue([
      for a in values(var.standard_assignments) :
      a.effect == "Exempt" ? (a.exemption != null && a.attestation == null) : a.effect == "Attest" ? (a.attestation != null && a.exemption == null) : (a.exemption == null && a.attestation == null)
    ])
    error_message = "standard_assignments: effect Exempt needs an exemption block, Attest needs an attestation block, and Audit takes neither."
  }

  validation {
    condition     = alltrue([for a in values(var.standard_assignments) : a.exemption == null || contains(["waiver", "mitigated"], try(a.exemption.category, ""))])
    error_message = "standard_assignments exemption category must be waiver or mitigated."
  }

  validation {
    condition     = alltrue([for a in values(var.standard_assignments) : a.attestation == null || contains(["unknown", "compliant", "nonCompliant"], try(a.attestation.compliance_state, ""))])
    error_message = "standard_assignments attestation compliance_state must be unknown, compliant or nonCompliant."
  }

  validation {
    condition = alltrue([
      for a in values(var.standard_assignments) : alltrue([
        for k in compact([try(a.exemption.assessment_key, null), try(a.attestation.assessment_key, null)]) : can(regex("(?i)^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$", k))
      ])
    ])
    error_message = "standard_assignments exemption and attestation assessment_key must be a recommendation key (GUID)."
  }

  validation {
    condition = alltrue(flatten([
      for a in values(var.standard_assignments) : [for e in try(a.attestation.evidence, []) : can(regex("^https?://", e.source_url))]
    ]))
    error_message = "standard_assignments attestation evidence source_url must be an http or https URL."
  }

  validation {
    condition     = alltrue([for a in values(var.standard_assignments) : a.expires_on == null || can(timeadd(coalesce(a.expires_on, "x"), "0s"))])
    error_message = "standard_assignments expires_on must be an RFC 3339 timestamp such as 2027-06-30T00:00:00Z."
  }

  validation {
    condition = alltrue(flatten([
      for a in values(var.standard_assignments) : [for s in a.excluded_scopes : can(regex("(?i)^/(subscriptions|providers)/", s))]
    ]))
    error_message = "standard_assignments excluded_scopes must be Azure resource ids, starting /subscriptions/ or /providers/."
  }

  validation {
    condition     = alltrue([for a in values(var.standard_assignments) : a.name == null || can(regex("(?i)^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$", a.name))])
    error_message = "standard_assignments name, when set, must be a GUID: the API requires one."
  }
}

variable "timeouts" {
  description = "azapi operation timeouts for every resource the module manages, as durations such as \"30m\". Any left unset keep the provider's default."
  type = object({
    create = optional(string)
    read   = optional(string)
    update = optional(string)
    delete = optional(string)
  })
  default  = {}
  nullable = false
}
