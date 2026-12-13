output "security_standard_ids" {
  description = "Resource ids of the custom security standards."
  value       = module.defender_governance.security_standard_ids
}

output "standard_assignment_ids" {
  description = "Resource ids of the standard assignments."
  value       = module.defender_governance.standard_assignment_ids
}
