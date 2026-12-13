<!--
  Header for the minimal example README. Edit this file, then run `just docs`
  (or ./Sort-LdoTerraform.ps1 -IncludeExamples) to regenerate the section between the markers.
  The example's main.tf is embedded into the README automatically (see .terraform-docs.yml).
-->
<div align="center">
  <a href="https://libredevops.org">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://libredevops.org/assets/libre-devops-white.png">
      <img alt="Libre DevOps" src="https://libredevops.org/assets/libre-devops-black.png" width="200">
    </picture>
  </a>
</div>


# Minimal example

A custom security standard of two built-in storage recommendations, assigned with the `Audit`
effect to the subscription Terraform runs in. A standard does nothing until it is assigned, so the
pair is the smallest useful call.

Neither resource needs the paid Defender CSPM plan to be created. Applying the example writes real
Defender for Cloud configuration, so `just e2e minimal` needs `DEFENDER_ACCEPT_BILLING=yes`, and
always destroys what it applied.

[![Terraform Registry](https://img.shields.io/badge/registry-libre--devops-7B42BC?logo=terraform&logoColor=white)](https://registry.terraform.io/namespaces/libre-devops)

<!-- BEGIN_TF_DOCS -->
## Example configuration

```hcl
# Minimal call: a custom security standard of two built-in recommendations, assigned to the
# subscription Terraform runs in. Neither needs the paid Defender CSPM plan to be created.
data "azurerm_subscription" "current" {}

module "defender_governance" {
  source = "../../"

  security_standards = {
    storage-baseline = {
      scope_id        = data.azurerm_subscription.current.id
      display_name    = "Storage baseline"
      description     = "Built-in storage recommendations the estate is held to."
      cloud_providers = ["Azure"]
      assessment_keys = var.storage_assessment_keys
    }
  }

  standard_assignments = {
    storage-baseline = {
      scope_id     = data.azurerm_subscription.current.id
      display_name = "Storage baseline"
      standard_key = "storage-baseline"
    }
  }
}
```

## Requirements

| Name | Version |
| ---- | ------- |
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.9.0, < 2.0.0 |
| <a name="requirement_azapi"></a> [azapi](#requirement\_azapi) | >= 2.6.1, < 3.0.0 |
| <a name="requirement_azurerm"></a> [azurerm](#requirement\_azurerm) | >= 5.0.0, < 6.0.0 |

## Providers

| Name | Version |
| ---- | ------- |
| <a name="provider_azurerm"></a> [azurerm](#provider\_azurerm) | >= 5.0.0, < 6.0.0 |

## Modules

| Name | Source | Version |
| ---- | ------ | ------- |
| <a name="module_defender_governance"></a> [defender\_governance](#module\_defender\_governance) | ../../ | n/a |

## Resources

| Name | Type |
| ---- | ---- |
| [azurerm_subscription.current](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/data-sources/subscription) | data source |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_managed_identity_client_id"></a> [managed\_identity\_client\_id](#input\_managed\_identity\_client\_id) | Client id of the user-assigned managed identity Terraform signs in as. Null for a system-assigned identity. | `string` | `null` | no |
| <a name="input_storage_assessment_keys"></a> [storage\_assessment\_keys](#input\_storage\_assessment\_keys) | Built-in recommendation keys for the standard. The defaults are "Secure transfer to storage accounts should be enabled" and "Storage accounts should restrict network access using virtual network rules" (from az security assessment-metadata list). | `list(string)` | <pre>[<br/>  "1c5de8e1-f68d-6a17-e0d2-ec259c42768c",<br/>  "ad4f3ff1-30eb-5042-16ed-27198f640b8d"<br/>]</pre> | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_security_standard_ids"></a> [security\_standard\_ids](#output\_security\_standard\_ids) | Resource ids of the custom security standards. |
| <a name="output_standard_assignment_ids"></a> [standard\_assignment\_ids](#output\_standard\_assignment\_ids) | Resource ids of the standard assignments. |
<!-- END_TF_DOCS -->
