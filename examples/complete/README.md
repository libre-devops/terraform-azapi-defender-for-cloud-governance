<!--
  Header for the complete example README. Edit this file, then run `just docs`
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


# Complete example

Every resource type the module manages, at the subscription Terraform runs in:

- a KQL custom recommendation (Microsoft's "Storage HTTPS" query template);
- a custom standard of that recommendation and two built-in ones, assigned with `Audit`;
- an exemption of one recommendation on a sandbox resource group, which lapses on a date;
- two governance rules, one by severity with owners from the `Owner` tag, one for named
  recommendations with a fixed owner;
- an alert suppression rule for an authorised scanner's address (a documentation address from
  RFC 5737), which also lapses.

The custom recommendation and the governance rules need the paid **Defender CSPM** plan on the
subscription. `just e2e complete` needs `DEFENDER_ACCEPT_BILLING=yes`, and always destroys what it
applied.

[![Terraform Registry](https://img.shields.io/badge/registry-libre--devops-7B42BC?logo=terraform&logoColor=white)](https://registry.terraform.io/namespaces/libre-devops)

<!-- BEGIN_TF_DOCS -->
## Example configuration

```hcl
# Complete call: a KQL custom recommendation in a custom standard with built-in recommendations, the
# standard assigned to the subscription, one recommendation exempted on a sandbox resource group,
# two governance rules and an alert suppression rule. The custom recommendation and the governance
# rules need the paid Defender CSPM plan on the subscription.
locals {
  location = lookup(var.regions, var.loc, "uksouth")
  rg_name  = "rg-${var.short}-${var.loc}-${terraform.workspace}-sandbox"
}

data "azurerm_subscription" "current" {}

module "tags" {
  source  = "libre-devops/tags/azurerm"
  version = "~> 4.0"

  cost_centre     = "1888/67"
  owner           = var.security_owner_email
  deployed_branch = var.deployed_branch
  deployed_repo   = var.deployed_repo
}

module "rg" {
  source  = "libre-devops/rg/azurerm"
  version = "~> 5.0"

  resource_groups = [{ name = local.rg_name, location = local.location, tags = module.tags.tags }]
}

module "defender_governance" {
  source = "../../"

  custom_recommendations = {
    storage-https = {
      scope_id        = data.azurerm_subscription.current.id
      display_name    = "Storage accounts should only accept HTTPS"
      cloud_providers = ["Azure"]
      severity        = "High"
      security_issue  = "TrafficEncryption"
      description     = "Storage accounts that accept HTTP expose data in transit."
      # Microsoft's "Storage HTTPS" query template.
      query                   = <<-KQL
        RawEntityMetadata
        | where Environment == 'Azure' and Identifiers.Type =~ 'Microsoft.Storage/storageAccounts'
        | extend condition = (Record.properties.supportsHttpsTrafficOnly != true)
        | extend HealthStatus = iff(condition, 'UNHEALTHY', 'HEALTHY')
        | project Id, Name, Environment, Identifiers, AdditionalData, Record, HealthStatus
      KQL
      remediation_description = "Set the storage account's supportsHttpsTrafficOnly property to true."
    }
  }

  security_standards = {
    estate = {
      scope_id                   = data.azurerm_subscription.current.id
      display_name               = "Estate baseline"
      description                = "Built-in and custom recommendations the estate is held to."
      cloud_providers            = ["Azure"]
      assessment_keys            = var.storage_assessment_keys
      custom_recommendation_keys = ["storage-https"]
    }
  }

  standard_assignments = {
    estate = {
      scope_id     = data.azurerm_subscription.current.id
      display_name = "Estate baseline"
      standard_key = "estate"
    }

    # The sandbox is not held to the network rules recommendation, until the exemption lapses.
    sandbox-network-rules = {
      scope_id     = module.rg.ids[local.rg_name]
      display_name = "Sandbox: network rules waived"
      description  = "Sandbox storage is short lived and holds no production data."
      standard_key = "estate"
      effect       = "Exempt"
      expires_on   = var.exemption_expires_on
      exemption = {
        category       = "waiver"
        assessment_key = var.storage_assessment_keys[1]
      }
    }
  }

  governance_rules = {
    high-severity = {
      scope_id              = data.azurerm_subscription.current.id
      display_name          = "High severity: seven days"
      description           = "Owners come from the Owner tag on each resource."
      priority              = 100
      remediation_timeframe = "7.00:00:00"
      grace_period          = true
      owner                 = { type = "ByTag", value = "Owner" }
      condition_sets = [
        { conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "High" }] },
      ]
    }

    storage = {
      scope_id              = data.azurerm_subscription.current.id
      display_name          = "Storage recommendations: thirty days"
      priority              = 200
      remediation_timeframe = "30.00:00:00"
      owner                 = { type = "Manually", value = var.security_owner_email }
      condition_sets = [
        { conditions = [{ property = "$.AssessmentKey", operator = "In", values = var.storage_assessment_keys }] },
      ]
    }
  }

  alerts_suppression_rules = {
    authorised-scanner = {
      scope_id            = data.azurerm_subscription.current.id
      alert_type          = var.suppressed_alert_type
      reason              = "FalsePositive"
      comment             = "The authorised vulnerability scanner."
      expiration_date_utc = var.exemption_expires_on
      conditions = [
        { field = "entities.ip.address", in = var.scanner_ip_addresses },
      ]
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
| <a name="module_rg"></a> [rg](#module\_rg) | libre-devops/rg/azurerm | ~> 5.0 |
| <a name="module_tags"></a> [tags](#module\_tags) | libre-devops/tags/azurerm | ~> 4.0 |

## Resources

| Name | Type |
| ---- | ---- |
| [azurerm_subscription.current](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/data-sources/subscription) | data source |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_deployed_branch"></a> [deployed\_branch](#input\_deployed\_branch) | Git branch the deployment came from, for the DeployedBranch tag. | `string` | `""` | no |
| <a name="input_deployed_repo"></a> [deployed\_repo](#input\_deployed\_repo) | Repository URL the deployment came from, for the DeployedRepo tag. | `string` | `""` | no |
| <a name="input_exemption_expires_on"></a> [exemption\_expires\_on](#input\_exemption\_expires\_on) | When the sandbox exemption and the scanner suppression rule lapse, as an RFC 3339 timestamp. | `string` | `"2027-06-30T00:00:00Z"` | no |
| <a name="input_loc"></a> [loc](#input\_loc) | Outfix: short Azure region code used in resource names. | `string` | `"uks"` | no |
| <a name="input_managed_identity_client_id"></a> [managed\_identity\_client\_id](#input\_managed\_identity\_client\_id) | Client id of the user-assigned managed identity Terraform signs in as. Null for a system-assigned identity. | `string` | `null` | no |
| <a name="input_regions"></a> [regions](#input\_regions) | Map of short region codes to Azure region slugs. | `map(string)` | <pre>{<br/>  "eun": "northeurope",<br/>  "euw": "westeurope",<br/>  "uks": "uksouth",<br/>  "ukw": "ukwest"<br/>}</pre> | no |
| <a name="input_scanner_ip_addresses"></a> [scanner\_ip\_addresses](#input\_scanner\_ip\_addresses) | Source addresses of the authorised scanner whose alerts are suppressed. The default is a documentation address (RFC 5737). | `list(string)` | <pre>[<br/>  "192.0.2.10"<br/>]</pre> | no |
| <a name="input_security_owner_email"></a> [security\_owner\_email](#input\_security\_owner\_email) | Email address of the team that owns storage recommendations and the example's tags. | `string` | `"secops@example.com"` | no |
| <a name="input_short"></a> [short](#input\_short) | Infix: short product code used in resource names. | `string` | `"ldo"` | no |
| <a name="input_storage_assessment_keys"></a> [storage\_assessment\_keys](#input\_storage\_assessment\_keys) | Built-in recommendation keys for the standard. The defaults are "Secure transfer to storage accounts should be enabled" and "Storage accounts should restrict network access using virtual network rules" (from az security assessment-metadata list). | `list(string)` | <pre>[<br/>  "1c5de8e1-f68d-6a17-e0d2-ec259c42768c",<br/>  "ad4f3ff1-30eb-5042-16ed-27198f640b8d"<br/>]</pre> | no |
| <a name="input_suppressed_alert_type"></a> [suppressed\_alert\_type](#input\_suppressed\_alert\_type) | The alert type the scanner rule suppresses. The default is the alert type in Microsoft's own API example; a rule only applies to alert types that have already fired. | `string` | `"IpAnomaly"` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_alerts_suppression_rule_ids"></a> [alerts\_suppression\_rule\_ids](#output\_alerts\_suppression\_rule\_ids) | Resource ids of the alert suppression rules. |
| <a name="output_custom_recommendation_assessment_keys"></a> [custom\_recommendation\_assessment\_keys](#output\_custom\_recommendation\_assessment\_keys) | The assessment keys Azure generated for the custom recommendations. |
| <a name="output_governance_rule_ids"></a> [governance\_rule\_ids](#output\_governance\_rule\_ids) | Resource ids of the governance rules. |
| <a name="output_security_standard_ids"></a> [security\_standard\_ids](#output\_security\_standard\_ids) | Resource ids of the custom security standards. |
| <a name="output_standard_assignment_ids"></a> [standard\_assignment\_ids](#output\_standard\_assignment\_ids) | Resource ids of the standard assignments. |
<!-- END_TF_DOCS -->
