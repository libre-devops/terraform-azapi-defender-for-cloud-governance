output "alerts_suppression_rule_ids" {
  description = "Alert suppression rule resource ids, keyed by rule name."
  value       = { for k, r in azapi_resource.alerts_suppression_rule : k => r.id }
}

output "custom_recommendation_assessment_keys" {
  description = "The assessment key Azure generated for each custom recommendation, keyed as in custom_recommendations. Use it to add a recommendation to a standard managed elsewhere, or to target it in a governance rule or exemption."
  value       = { for k, r in azapi_resource.custom_recommendation : k => try(r.output.assessment_key, null) }
}

output "custom_recommendation_ids" {
  description = "Custom recommendation resource ids, keyed as in custom_recommendations."
  value       = { for k, r in azapi_resource.custom_recommendation : k => r.id }
}

output "governance_rule_ids" {
  description = "Governance rule resource ids, keyed as in governance_rules."
  value       = { for k, r in azapi_resource.governance_rule : k => r.id }
}

output "security_standard_ids" {
  description = "Security standard resource ids, keyed as in security_standards. Pass one as standard_id to assign the standard from another module call."
  value       = { for k, r in azapi_resource.security_standard : k => r.id }
}

output "standard_assignment_ids" {
  description = "Standard assignment resource ids, keyed as in standard_assignments."
  value       = { for k, r in azapi_resource.standard_assignment : k => r.id }
}
