output "alerts_suppression_rule_ids" {
  description = "Resource ids of the alert suppression rules."
  value       = module.defender_governance.alerts_suppression_rule_ids
}

output "custom_recommendation_assessment_keys" {
  description = "The assessment keys Azure generated for the custom recommendations."
  value       = module.defender_governance.custom_recommendation_assessment_keys
}

output "governance_rule_ids" {
  description = "Resource ids of the governance rules."
  value       = module.defender_governance.governance_rule_ids
}

output "security_standard_ids" {
  description = "Resource ids of the custom security standards."
  value       = module.defender_governance.security_standard_ids
}

output "standard_assignment_ids" {
  description = "Resource ids of the standard assignments."
  value       = module.defender_governance.standard_assignment_ids
}
