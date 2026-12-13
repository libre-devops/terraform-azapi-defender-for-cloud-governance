# check blocks warn, without blocking, about configurations that deploy cleanly and then do nothing.

# A custom standard is assessed only once something assigns it with the Audit effect.
check "security_standards_assigned" {
  assert {
    condition = alltrue([
      for k in keys(var.security_standards) : anytrue([for a in values(var.standard_assignments) : a.standard_key == k && a.effect == "Audit"])
    ])
    error_message = "One or more security_standards have no Audit entry in standard_assignments. A standard is not assessed until it is assigned; ignore this if another configuration assigns it."
  }
}

# A standard with no recommendations in it assesses nothing.
check "security_standards_not_empty" {
  assert {
    condition     = alltrue([for s in values(var.security_standards) : length(s.assessment_keys) + length(s.custom_recommendation_keys) > 0])
    error_message = "One or more security_standards list no assessment_keys and no custom_recommendation_keys, so they assess nothing."
  }
}

# Microsoft requires these seven output columns; a query without them produces no findings.
check "custom_recommendation_query_columns" {
  assert {
    condition = alltrue([
      for r in values(var.custom_recommendations) : alltrue([
        for column in ["Id", "Name", "Environment", "Identifiers", "AdditionalData", "Record", "HealthStatus"] : can(regex("\\b${column}\\b", r.query))
      ])
    ])
    error_message = "One or more custom_recommendations queries do not mention all of Id, Name, Environment, Identifiers, AdditionalData, Record and HealthStatus. Microsoft requires the query to end with | project Id, Name, Environment, Identifiers, AdditionalData, Record, HealthStatus."
  }
}

# Standards include a custom recommendation by the assessment key Azure generates for it.
check "custom_recommendation_assessment_keys_reported" {
  assert {
    condition     = alltrue([for r in azapi_resource.custom_recommendation : try(r.output.assessment_key, null) != null])
    error_message = "Azure did not report an assessment key for one or more custom recommendations, so a standard that includes them would include nothing."
  }
}

# An assignment past its expiry no longer applies.
check "standard_assignments_not_expired" {
  assert {
    condition     = alltrue([for a in values(var.standard_assignments) : a.expires_on == null || timecmp(coalesce(a.expires_on, plantimestamp()), plantimestamp()) > 0])
    error_message = "One or more standard_assignments have an expires_on in the past, so they no longer apply."
  }
}

# A rule past its expiry no longer suppresses anything.
check "alerts_suppression_rules_not_expired" {
  assert {
    condition = alltrue([
      for r in values(var.alerts_suppression_rules) : r.state != "Enabled" || r.expiration_date_utc == null || timecmp(coalesce(r.expiration_date_utc, plantimestamp()), plantimestamp()) > 0
    ])
    error_message = "One or more alerts_suppression_rules are Enabled with an expiration_date_utc in the past, so they suppress nothing."
  }
}
