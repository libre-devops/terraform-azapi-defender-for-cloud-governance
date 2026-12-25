<!--
  Keep the title and badges OUTSIDE the centered <div>: the Terraform Registry's markdown renderer
  does not parse markdown inside an HTML block, so a # heading or [![badge]] in the div renders as
  literal text on the registry. Only the logo (HTML) goes in the div.
-->
<div align="center">
  <a href="https://libredevops.org">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://libredevops.org/assets/libre-devops-white.png">
      <img alt="Libre DevOps" src="https://libredevops.org/assets/libre-devops-black.png" width="300">
    </picture>
  </a>
</div>

# Terraform AzAPI Defender for Cloud Governance

Microsoft Defender for Cloud compliance and governance as code, through the
[Azure/azapi](https://registry.terraform.io/providers/Azure/azapi/latest) provider: KQL custom
recommendations, custom security standards and their assignments (audit, exemption and
attestation), governance rules that give recommendations an owner and a due date, and alert
suppression rules.

[![CI](https://github.com/libre-devops/terraform-azapi-defender-for-cloud-governance/actions/workflows/ci.yml/badge.svg)](https://github.com/libre-devops/terraform-azapi-defender-for-cloud-governance/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/libre-devops/terraform-azapi-defender-for-cloud-governance?sort=semver&label=release)](https://github.com/libre-devops/terraform-azapi-defender-for-cloud-governance/releases/latest)
[![Terraform Registry](https://img.shields.io/badge/registry-libre--devops-7B42BC?logo=terraform&logoColor=white)](https://registry.terraform.io/namespaces/libre-devops)
[![License](https://img.shields.io/github/license/libre-devops/terraform-azapi-defender-for-cloud-governance)](./LICENSE)

---

## What it manages

azurerm has no resource for any of these, so the module uses azapi throughout.

| Input | Resource type | api-version | Scopes | Needs |
|---|---|---|---|---|
| `custom_recommendations` | `Microsoft.Security/customRecommendations` | `2024-08-01` | subscription, management group, security connector | Defender CSPM, Security Admin |
| `security_standards` | `Microsoft.Security/securityStandards` | `2024-08-01` | subscription, management group, security connector | Owner |
| `standard_assignments` | `Microsoft.Security/standardAssignments` | `2024-08-01` | any resource id (management group down to a single resource) | Owner or Policy Contributor |
| `governance_rules` | `Microsoft.Security/governanceRules` | `2022-01-01-preview` (**preview**) | subscription, management group, security connector | Defender CSPM; Contributor, Security Admin or Owner |
| `alerts_suppression_rules` | `Microsoft.Security/alertsSuppressionRules` | `2019-01-01-preview` (**preview**) | subscription only | Security Admin or Owner |

The scopes are the ones in Microsoft's API specification and examples; the module refuses any
other at plan. Governance rules and alert suppression rules have only ever had preview
api-versions, so Microsoft can change them without notice.

Microsoft now offers posture policies in the Microsoft Defender portal (in preview) alongside these
Azure security standards. Its guidance for environments managed in Defender is to manage policies
there, and to keep Azure security standards for what Defender cannot do yet, such as custom
recommendations and policies that need a Deny effect. Microsoft documents no ARM API for posture
policies, so this module does not manage them.

## Plans and cost

Nothing here is billed by itself, but most of it only does anything with a paid plan enabled:

- **Custom recommendations** written in KQL need the **Defender CSPM** plan. (Custom
  recommendations built from Azure Policy do not, but those are the legacy route and this module
  does not manage them.)
- **Governance rules** need the **Defender CSPM** plan.
- **Regulatory compliance standards** (Microsoft's built-in industry and regulatory frameworks)
  need any Defender for Cloud plan except Defender for Servers Plan 1 and Defender for APIs Plan 1.
- **Alert suppression rules**: Microsoft lists no plan requirement for the rules themselves; there
  is only something to suppress where a Defender plan raises alerts.
- Microsoft says the Defender portal has no free Foundational CSPM plan: environments managed in
  Defender only receive posture recommendations with Defender CSPM enabled.

Enable plans with `terraform-azurerm-defender-for-cloud`. CI runs offline gates only (there is no
live self-test job and no deploy workflow), and `just apply` and `just e2e` refuse to run unless
`DEFENDER_ACCEPT_BILLING=yes` is set.

## Usage

```hcl
data "azurerm_subscription" "current" {}

module "defender_governance" {
  source  = "libre-devops/defender-for-cloud-governance/azapi"
  version = "~> 4.0"

  custom_recommendations = {
    storage-https = {
      scope_id        = data.azurerm_subscription.current.id
      display_name    = "Storage accounts should only accept HTTPS"
      cloud_providers = ["Azure"]
      severity        = "High"
      security_issue  = "TrafficEncryption"
      query           = file("${path.module}/kql/storage-https.kql")
    }
  }

  security_standards = {
    estate = {
      scope_id                   = data.azurerm_subscription.current.id
      display_name               = "Estate baseline"
      cloud_providers            = ["Azure"]
      assessment_keys            = var.builtin_assessment_keys
      custom_recommendation_keys = ["storage-https"]
    }
  }

  standard_assignments = {
    estate = {
      scope_id     = data.azurerm_subscription.current.id
      display_name = "Estate baseline"
      standard_key = "estate"
    }
  }

  governance_rules = {
    high-severity = {
      scope_id              = data.azurerm_management_group.platform.id
      display_name          = "High severity: seven days"
      priority              = 100
      remediation_timeframe = "7.00:00:00"
      owner                 = { type = "ByTag", value = "Owner" }
      condition_sets = [
        { conditions = [{ property = "$.Metadata.Severity", operator = "Equals", value = "High" }] },
      ]
    }
  }
}
```

Every scope is passed by id, from a data source or another module's output. See
[`examples/complete`](./examples/complete) for exemptions, attestation and suppression rules.

## Custom recommendations

A custom recommendation is a KQL query over Defender for Cloud's inventory of Azure, AWS and GCP
resources (the `RawEntityMetadata` table). Microsoft requires the query to:

- return every resource in scope, not only the failing ones (a missing resource counts as no data,
  not as healthy);
- set `HealthStatus` to exactly `'UNHEALTHY'` or `'HEALTHY'`, conventionally with
  `| extend HealthStatus = iff(condition, 'UNHEALTHY', 'HEALTHY')`;
- end with `| project Id, Name, Environment, Identifiers, AdditionalData, Record, HealthStatus`.

A check warns when a query does not mention all seven columns. Test queries in the portal's query
editor first: the module cannot run KQL at plan.

Azure generates an **assessment key** for each custom recommendation, separate from its resource
name. A standard includes the recommendation by that key, which the module wires up for you through
`custom_recommendation_keys`; the `custom_recommendation_assessment_keys` output exposes it for
standards, governance rules or exemptions managed elsewhere.

## Standards and assignments

A **security standard** is a named list of recommendations (by assessment key) that Defender for
Cloud assesses together and reports in the regulatory compliance dashboard. Creating one does
nothing on its own: it applies once a **standard assignment** with the `Audit` effect points at it
on a scope. A check warns about standards in the module with no `Audit` assignment.

An assignment's effect decides what it means:

| `effect` | Meaning | Extra block |
|---|---|---|
| `Audit` (default) | Assess the scope against the standard | none |
| `Exempt` | Leave one recommendation out on this scope, as a `waiver` or because it is `mitigated` | `exemption` |
| `Attest` | Record a manual compliance state (`unknown`, `compliant`, `nonCompliant`) with optional evidence links | `attestation` |

Exemptions usually sit on a narrow scope (a resource group or a single resource) and should carry
`expires_on`, so they lapse rather than being forgotten. A check warns about assignments past their
expiry.

`standard_key` points at a standard in the same call; `standard_id` takes any other standard's id,
including Microsoft's built-in ones (`/providers/Microsoft.Security/securityStandards/<guid>`).
Built-in recommendation keys come from `az security assessment-metadata list`.

## Governance rules

A governance rule gives every recommendation it matches an owner and a due date, and emails owners
(and their managers, for overdue items) weekly. Where several rules match one recommendation, the
lowest `priority` number wins, and rules on a management scope apply before rules on a single
subscription, account or project.

`condition_sets` choose the recommendations. The API leaves the condition schema untyped ("see
examples"), so these are the forms Microsoft's own examples use:

| Matches | `property` | `operator` | value |
|---|---|---|---|
| Specific recommendations | `$.AssessmentKey` | `In` | `values = [<assessment keys>]`, sent as a JSON array string |
| A severity | `$.Metadata.Severity` | `Equals` | `value = "High"` (or `Medium`, `Low`) |

The portal also offers risk level and recommendation category, but Microsoft does not document the
property names those use. The module passes any `$.` property and operator through, so they can be
used once known.

Other behaviour worth knowing:

- `remediation_timeframe` is `days.hh:mm:ss`; the portal offers 7, 14, 30 and 90 days.
  `grace_period` keeps matched resources out of the secure score until they are overdue, and needs
  a timeframe.
- Owners are `Manually` (an email address) or `ByTag` (the tag key holding the owner). With a tag,
  the owner is looked for on the resource, its resource group and its subscription, and shows as
  unspecified when none of them has the tag.
- A new rule applies to recommendations raised after it exists. Microsoft offers a rerun through
  the portal or the API (`.../governanceRules/{id}/execute`) to apply it to existing ones; the
  module does not call it.
- Disabling or deleting a rule leaves the owners and due dates it already assigned in place.

## Alert suppression rules

A suppression rule dismisses matching alerts automatically: they stay in the alerts list but stop
notifying. Rules exist per subscription; Microsoft's route for a management group is Azure Policy.

- `alert_type` is one alert type, or `"*"` for every type. A rule only applies to alert types that
  have already fired at least once.
- `conditions` narrow the rule by alert entity, each a `field` (such as `entities.ip.address`) with
  an `in` list or a `contains` string, as in Microsoft's example. Leave them out to suppress every
  alert of the type.
- `reason` is free text to the API, and Microsoft publishes no list of values; its example uses
  `FalsePositive`.
- Set `expiration_date_utc` so a rule lapses. A check warns about enabled rules past their expiry.
- Deleting a rule does not reopen the alerts it already dismissed.

## Names

The first four resource types need a GUID as their name. The module derives one with
`uuidv5` from the type, the scope and the entry's key, so it never changes by itself; changing an
entry's key or `scope_id` replaces the resource. To bring an existing object under Terraform, set
its `name` and import it. Suppression rules are named by their key.

## What the module does not do

- **Enable Defender plans.** Use `terraform-azurerm-defender-for-cloud` for Defender CSPM and the
  workload plans these features depend on.
- **Posture policies in the Microsoft Defender portal**, for which Microsoft documents no ARM API.
- **Legacy custom standards built from Azure Policy initiatives** (with `"ASC": "true"` metadata).
  Microsoft calls these legacy; manage the initiative with `terraform-azurerm-policy` if you still
  need one.
- **Governance assignments** (`assessments/governanceAssignments`), the owner and due date on a
  single recommendation, which the rules here create for you.
- **Rerun a governance rule** against existing recommendations, or **suppress alerts for a
  management group** (Azure Policy).

## API versions

Every api-version is a variable, so a root module can move one without waiting for a module release.

| Variable | Default |
|---|---|
| `custom_recommendation_api_version` | `2024-08-01` |
| `security_standard_api_version` | `2024-08-01` |
| `standard_assignment_api_version` | `2024-08-01` |
| `governance_rule_api_version` | `2022-01-01-preview` (the only version) |
| `alerts_suppression_rule_api_version` | `2019-01-01-preview` (the only version) |

azapi validates bodies at plan against a schema embedded in the provider, and that schema only
knows the api-versions its release shipped with: as of azapi 2.14, exactly the defaults above. Any
other version is refused at plan. When you move to one your azapi does not know, upgrade azapi or
set `schema_validation_enabled = false`, and ARM validates the body on the PUT instead. The embedded
schema does not check enum values (it accepted an invalid `securityIssue` in testing), which is why
the module validates them itself.

## What the module enforces

At plan: each type's scopes, GUID names, non-empty display names, the enums (clouds, severity,
security issue, effect, exemption category, attestation state, rule type, owner type, rule state),
no cloud or assessment key listed twice, that `custom_recommendation_keys` and `standard_key` name
entries that exist, exactly one of `standard_key` and `standard_id`, the extra block each effect
needs and no other, RFC 3339 timestamps, the remediation timeframe format, a timeframe for a grace
period, an email address for a manual owner, no two governance rules sharing a priority on one
scope, a `$.` property and exactly one of `value` and `values` per governance condition, the
suppression rule name format, and exactly one of `in` and `contains` per suppression condition.

Six `check` blocks warn after plan and apply: a standard with no `Audit` assignment, a standard
with no recommendations, a KQL query missing a required column, a custom recommendation Azure
reported no assessment key for, an expired assignment, and an enabled suppression rule past its
expiry.

## Terraform policy

[`policies`](./policies) holds [Terraform policies](https://developer.hashicorp.com/terraform/policy) for
the resources this module manages. In an HCP Terraform or Terraform Enterprise policy set they check
every plan, whichever module or resource block a resource comes from.

| Policy | Resource | What it asks for |
|--------|----------|------------------|
| `alert_suppression_rule_expires` | `azapi_resource` | Set `expirationDateUtc`, so that the rule does not go on dismissing alerts after the reason for it has passed. Without a date it never ends. Ignore this if the rule is meant to stay and somebody looks at what it dismisses. |
| `security_standard_exemption_expires` | `azapi_resource` | Set `expiresOn` on an assignment with the effect Exempt, so that the exemption lapses instead of being forgotten. Set `exemptionCategory` to mitigated in `exemptionData` when the standard's aim is met another way. |

They warn and never stop a run, and the module works the same without them. To use them, copy the
folder at a release tag into the repository behind your policy set, and raise `enforcement_level` on
the ones that should stop a run. They need Terraform 1.17 or later. `just policy` checks them with
[`tfpolicy`](https://developer.hashicorp.com/terraform/policy/install), and the
[Terraform policy standards](https://libredevops.org/docs/documents/terraform-policy-standards) say how
they are written.

## Developing

Local work needs **PowerShell 7+** and **[`just`](https://github.com/casey/just)**, because the recipes
wrap the [LibreDevOpsHelpers](https://www.powershellgallery.com/packages/LibreDevOpsHelpers)
PowerShell module, and **[uv](https://docs.astral.sh/uv/)** for the schema coverage check. Run `just`
to list recipes. The ones that need no cloud access:

- `just validate`: format check, validate, tflint and Trivy over the module and both examples.
- `just test`: the Terraform tests, against a mocked azapi provider.
- `just schema-coverage`: every azapi argument is set or excluded with a reason in
  `.schema-coverage.yaml`.
- `just docs`: regenerate this README from `HEADER.md`.

`just plan`, `just apply`, `just destroy` and `just e2e` mirror the `libre-devops/terraform-azure`
action against the remote state; the two that apply need `DEFENDER_ACCEPT_BILLING=yes` (see Plans
and cost). Releasing is `just increment-release [patch|minor|major]`, and the Terraform Registry
picks up the tag.

## Security scan exceptions

This module is scanned with [Trivy](https://github.com/aquasecurity/trivy); HIGH and CRITICAL
findings fail the build. Any waiver is a deliberate, reviewed decision, never a way to quiet a
finding that should be fixed. Waivers live in [`.trivyignore.yaml`](./.trivyignore.yaml) (the
machine-applied source of truth, passed to Trivy with `--ignorefile`) and are mirrored in the table
below so the reason is auditable.

| Trivy ID | Resource | Finding | Justification |
|----------|----------|---------|---------------|
| _None_   |          |         |               |

## Reference

The Requirements, Providers, Inputs, Outputs, and Resources below are generated by `terraform-docs`.

<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
| ---- | ------- |
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.9.0, < 2.0.0 |
| <a name="requirement_azapi"></a> [azapi](#requirement\_azapi) | >= 2.6.1, < 3.0.0 |

## Providers

| Name | Version |
| ---- | ------- |
| <a name="provider_azapi"></a> [azapi](#provider\_azapi) | >= 2.6.1, < 3.0.0 |

## Modules

No modules.

## Resources

| Name | Type |
| ---- | ---- |
| [azapi_resource.alerts_suppression_rule](https://registry.terraform.io/providers/Azure/azapi/latest/docs/resources/resource) | resource |
| [azapi_resource.custom_recommendation](https://registry.terraform.io/providers/Azure/azapi/latest/docs/resources/resource) | resource |
| [azapi_resource.governance_rule](https://registry.terraform.io/providers/Azure/azapi/latest/docs/resources/resource) | resource |
| [azapi_resource.security_standard](https://registry.terraform.io/providers/Azure/azapi/latest/docs/resources/resource) | resource |
| [azapi_resource.standard_assignment](https://registry.terraform.io/providers/Azure/azapi/latest/docs/resources/resource) | resource |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_alerts_suppression_rule_api_version"></a> [alerts\_suppression\_rule\_api\_version](#input\_alerts\_suppression\_rule\_api\_version) | api-version for Microsoft.Security/alertsSuppressionRules. PREVIEW: 2019-01-01-preview is the only version the resource provider offers. Bump it here from the root module when Microsoft publishes another. | `string` | `"2019-01-01-preview"` | no |
| <a name="input_alerts_suppression_rules"></a> [alerts\_suppression\_rules](#input\_alerts\_suppression\_rules) | PREVIEW API (2019-01-01-preview). Alert suppression rules, keyed by rule name. A matching alert is<br/>dismissed automatically: it stays in the alerts list but stops notifying. Rules exist per<br/>subscription only; Microsoft suppresses alerts for a management group through Azure Policy instead.<br/>A rule only applies to alert types that have already fired at least once.<br/><br/>- scope\_id: the subscription id, /subscriptions/<guid>.<br/>- alert\_type: the alert type to suppress, or "*" for every type.<br/>- reason: why the alerts are dismissed. Microsoft publishes no list of values; its own example uses<br/>  "FalsePositive".<br/>- state: Enabled (default), Disabled or Expired.<br/>- comment: free text.<br/>- expiration\_date\_utc: when the rule stops applying, as an RFC 3339 timestamp. Omit for no expiry.<br/>- conditions: entity conditions that must all match, each a field (such as entities.ip.address)<br/>  with either an in list or a contains string. Omit to suppress every alert of the type.<br/><br/>The key is the rule name: 2 to 50 characters, starting with a letter or digit, using only letters,<br/>digits, dashes and underscores. | <pre>map(object({<br/>    scope_id            = string<br/>    alert_type          = string<br/>    reason              = string<br/>    state               = optional(string, "Enabled")<br/>    comment             = optional(string)<br/>    expiration_date_utc = optional(string)<br/>    conditions = optional(list(object({<br/>      field    = string<br/>      in       = optional(list(string))<br/>      contains = optional(string)<br/>    })), [])<br/>  }))</pre> | `{}` | no |
| <a name="input_custom_recommendation_api_version"></a> [custom\_recommendation\_api\_version](#input\_custom\_recommendation\_api\_version) | api-version for Microsoft.Security/customRecommendations. 2024-08-01 is the newest the resource provider offers; bump it here from the root module when Microsoft publishes another. | `string` | `"2024-08-01"` | no |
| <a name="input_custom_recommendations"></a> [custom\_recommendations](#input\_custom\_recommendations) | Custom recommendations, keyed by a name you choose. Each is a KQL query that Defender for Cloud runs<br/>over its inventory of Azure, AWS and GCP resources; resources the query marks UNHEALTHY become<br/>findings. KQL custom recommendations need the paid Defender CSPM plan on the scope.<br/><br/>- scope\_id: where the recommendation lives: a subscription (/subscriptions/<guid>), a management<br/>  group (/providers/Microsoft.Management/managementGroups/<name>) or a security connector<br/>  (.../providers/Microsoft.Security/securityConnectors/<name>, for AWS and GCP).<br/>- display\_name: the recommendation's name in the portal.<br/>- query: the KQL. Microsoft requires it to return Id, Name, Environment, Identifiers,<br/>  AdditionalData, Record and HealthStatus, with HealthStatus set to 'UNHEALTHY' or 'HEALTHY' for<br/>  every resource in scope (see the README).<br/>- cloud\_providers: which clouds it covers: any of Azure, AWS and GCP.<br/>- severity: High, Medium or Low (default Low, the API's default).<br/>- security\_issue: Vulnerability, ExcessivePermissions, AnonymousAccess, NetworkExposure,<br/>  TrafficEncryption or BestPractices (default BestPractices, the API's default).<br/>- description and remediation\_description: shown with the findings.<br/>- name: the resource name, a GUID. Leave it unset and the module derives a stable one from the key<br/>  and scope; set it to adopt an existing recommendation.<br/><br/>Add a recommendation to a custom standard through that standard's custom\_recommendation\_keys. | <pre>map(object({<br/>    scope_id                = string<br/>    display_name            = string<br/>    query                   = string<br/>    cloud_providers         = list(string)<br/>    severity                = optional(string, "Low")<br/>    security_issue          = optional(string, "BestPractices")<br/>    description             = optional(string, "")<br/>    remediation_description = optional(string, "")<br/>    name                    = optional(string)<br/>  }))</pre> | `{}` | no |
| <a name="input_governance_rule_api_version"></a> [governance\_rule\_api\_version](#input\_governance\_rule\_api\_version) | api-version for Microsoft.Security/governanceRules. PREVIEW: 2022-01-01-preview is the only version the resource provider offers. Bump it here from the root module when Microsoft publishes another. | `string` | `"2022-01-01-preview"` | no |
| <a name="input_governance_rules"></a> [governance\_rules](#input\_governance\_rules) | PREVIEW API (2022-01-01-preview). Governance rules, keyed by a name you choose. A rule assigns an<br/>owner and a due date to the recommendations it matches, so remediation has an owner and an SLA.<br/>Governance rules need the paid Defender CSPM plan.<br/><br/>- scope\_id: a subscription, management group or security connector id. Rules on a management scope<br/>  apply before rules on a single subscription, account or project.<br/>- display\_name and description.<br/>- priority: 0 to 1000; the lower number wins when several rules match one recommendation. Two rules<br/>  on the same scope cannot share a priority.<br/>- rule\_type: Integrated (default) or ServiceNow.<br/>- remediation\_timeframe: time from a recommendation being matched to its due date, as<br/>  days.hh:mm:ss (7.00:00:00 is seven days). The portal offers 7, 14, 30 and 90 days.<br/>- grace\_period: keep matched resources out of the secure score until they are overdue. Needs a<br/>  remediation\_timeframe.<br/>- disabled: keep the rule but stop it acting.<br/>- excluded\_scopes: ids under a management scope to leave out. The portal cannot set these.<br/>- include\_member\_scopes: the API's includeMemberScopes flag, which Microsoft describes only as<br/>  defining whether the rule is a management scope rule. Left out of the request when unset.<br/>- owner: who is responsible. type Manually with an email address as value, or ByTag with the tag<br/>  key (such as Owner) that holds the owner on the resource.<br/>- disable\_manager\_email\_notification and disable\_owner\_email\_notification: turn off the weekly<br/>  emails to owners and to their managers.<br/>- condition\_sets: which recommendations the rule matches (see the README). Each condition has a<br/>  property (such as $.AssessmentKey or $.Metadata.Severity), an operator (such as In or Equals),<br/>  and either value (sent as given) or values (sent as a JSON array string, the form In takes).<br/>- name: the resource name, a GUID. Leave it unset for a stable derived one; set it to adopt an<br/>  existing rule. | <pre>map(object({<br/>    scope_id                           = string<br/>    display_name                       = string<br/>    description                        = optional(string, "")<br/>    priority                           = number<br/>    rule_type                          = optional(string, "Integrated")<br/>    remediation_timeframe              = optional(string)<br/>    grace_period                       = optional(bool, false)<br/>    disabled                           = optional(bool, false)<br/>    excluded_scopes                    = optional(list(string), [])<br/>    include_member_scopes              = optional(bool)<br/>    disable_manager_email_notification = optional(bool, false)<br/>    disable_owner_email_notification   = optional(bool, false)<br/>    owner = object({<br/>      type  = string<br/>      value = string<br/>    })<br/>    condition_sets = list(object({<br/>      conditions = list(object({<br/>        property = string<br/>        operator = string<br/>        value    = optional(string)<br/>        values   = optional(list(string))<br/>      }))<br/>    }))<br/>    name = optional(string)<br/>  }))</pre> | `{}` | no |
| <a name="input_retry_error_message_regex"></a> [retry\_error\_message\_regex](#input\_retry\_error\_message\_regex) | Regular expressions azapi retries on when a write fails. The default covers the transient cases<br/>only: a resource provider registration that has not reached the region yet, and throttling. Set<br/>null to turn retries off. | `list(string)` | <pre>[<br/>  "(?i)MissingSubscriptionRegistration",<br/>  "(?i)SubscriptionNotRegistered",<br/>  "(?i)too many requests"<br/>]</pre> | no |
| <a name="input_schema_validation_enabled"></a> [schema\_validation\_enabled](#input\_schema\_validation\_enabled) | Validate request bodies against the schema embedded in the azapi provider at plan. That schema only<br/>knows the api-versions the installed azapi release shipped with (as of azapi 2.14: 2024-08-01 for<br/>securityStandards, standardAssignments and customRecommendations, 2022-01-01-preview for<br/>governanceRules and 2019-01-01-preview for alertsSuppressionRules), and azapi refuses any other.<br/>When you bump an api-version past what your azapi knows, either upgrade azapi or set this to false,<br/>and ARM validates the body on the PUT instead. | `bool` | `true` | no |
| <a name="input_security_standard_api_version"></a> [security\_standard\_api\_version](#input\_security\_standard\_api\_version) | api-version for Microsoft.Security/securityStandards. 2024-08-01 is the newest the resource provider offers; bump it here from the root module when Microsoft publishes another. | `string` | `"2024-08-01"` | no |
| <a name="input_security_standards"></a> [security\_standards](#input\_security\_standards) | Custom security standards, keyed by a name you choose. A standard is a named set of recommendations<br/>(built-in or custom) that Defender for Cloud assesses together and reports in the regulatory<br/>compliance dashboard. Creating one does nothing until it is assigned (standard\_assignments).<br/><br/>- scope\_id: a subscription, management group or security connector id.<br/>- display\_name and description.<br/>- cloud\_providers: which clouds the standard covers: any of Azure, AWS and GCP.<br/>- assessment\_keys: recommendation keys (GUIDs) to include, such as built-in ones from<br/>  az security assessment-metadata list.<br/>- custom\_recommendation\_keys: keys of entries in custom\_recommendations to include. The module<br/>  resolves each to the recommendation's assessment key, which Azure generates.<br/>- policy\_set\_definition\_id: an Azure Policy initiative to associate with the standard.<br/>- name: the resource name, a GUID. Leave it unset for a stable derived one; set it to adopt an<br/>  existing standard. | <pre>map(object({<br/>    scope_id                   = string<br/>    display_name               = string<br/>    description                = optional(string, "")<br/>    cloud_providers            = list(string)<br/>    assessment_keys            = optional(list(string), [])<br/>    custom_recommendation_keys = optional(list(string), [])<br/>    policy_set_definition_id   = optional(string)<br/>    name                       = optional(string)<br/>  }))</pre> | `{}` | no |
| <a name="input_standard_assignment_api_version"></a> [standard\_assignment\_api\_version](#input\_standard\_assignment\_api\_version) | api-version for Microsoft.Security/standardAssignments. 2024-08-01 is the newest the resource provider offers; bump it here from the root module when Microsoft publishes another. | `string` | `"2024-08-01"` | no |
| <a name="input_standard_assignments"></a> [standard\_assignments](#input\_standard\_assignments) | Standard assignments, keyed by a name you choose. An assignment applies a standard to a scope with<br/>an effect:<br/><br/>- Audit: assess the scope against the standard. This is what turns a standard on.<br/>- Exempt: exempt one recommendation in the standard on this scope, with a category of waiver or<br/>  mitigated (exemption block).<br/>- Attest: record a manual compliance state, with optional evidence links, for one recommendation<br/>  in the standard (attestation block).<br/><br/>Fields:<br/><br/>- scope\_id: any Azure resource id: a management group, subscription, resource group, a single<br/>  resource (the usual scope for an exemption) or a security connector.<br/>- display\_name and description.<br/>- standard\_key or standard\_id (exactly one): a key in security\_standards, or the id of an existing<br/>  standard, such as a built-in one (/providers/Microsoft.Security/securityStandards/<guid>).<br/>- effect: Audit (default), Exempt or Attest.<br/>- excluded\_scopes: ids under a management scope to leave out.<br/>- expires\_on: when the assignment lapses, as an RFC 3339 timestamp.<br/>- exemption: { category = waiver or mitigated, assessment\_key }. Required for Exempt only.<br/>- attestation: { compliance\_state = unknown, compliant or nonCompliant, assessment\_key, evidence =<br/>  [{ description, source\_url }] }. Required for Attest only.<br/>- name: the resource name, a GUID. Leave it unset for a stable derived one; set it to adopt an<br/>  existing assignment. | <pre>map(object({<br/>    scope_id        = string<br/>    display_name    = string<br/>    description     = optional(string, "")<br/>    standard_key    = optional(string)<br/>    standard_id     = optional(string)<br/>    effect          = optional(string, "Audit")<br/>    excluded_scopes = optional(list(string), [])<br/>    expires_on      = optional(string)<br/>    exemption = optional(object({<br/>      category       = string<br/>      assessment_key = string<br/>    }))<br/>    attestation = optional(object({<br/>      compliance_state = string<br/>      assessment_key   = string<br/>      evidence = optional(list(object({<br/>        description = optional(string, "")<br/>        source_url  = string<br/>      })), [])<br/>    }))<br/>    name = optional(string)<br/>  }))</pre> | `{}` | no |
| <a name="input_timeouts"></a> [timeouts](#input\_timeouts) | azapi operation timeouts for every resource the module manages, as durations such as "30m". Any left unset keep the provider's default. | <pre>object({<br/>    create = optional(string)<br/>    read   = optional(string)<br/>    update = optional(string)<br/>    delete = optional(string)<br/>  })</pre> | `{}` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_alerts_suppression_rule_ids"></a> [alerts\_suppression\_rule\_ids](#output\_alerts\_suppression\_rule\_ids) | Alert suppression rule resource ids, keyed by rule name. |
| <a name="output_custom_recommendation_assessment_keys"></a> [custom\_recommendation\_assessment\_keys](#output\_custom\_recommendation\_assessment\_keys) | The assessment key Azure generated for each custom recommendation, keyed as in custom\_recommendations. Use it to add a recommendation to a standard managed elsewhere, or to target it in a governance rule or exemption. |
| <a name="output_custom_recommendation_ids"></a> [custom\_recommendation\_ids](#output\_custom\_recommendation\_ids) | Custom recommendation resource ids, keyed as in custom\_recommendations. |
| <a name="output_governance_rule_ids"></a> [governance\_rule\_ids](#output\_governance\_rule\_ids) | Governance rule resource ids, keyed as in governance\_rules. |
| <a name="output_security_standard_ids"></a> [security\_standard\_ids](#output\_security\_standard\_ids) | Security standard resource ids, keyed as in security\_standards. Pass one as standard\_id to assign the standard from another module call. |
| <a name="output_standard_assignment_ids"></a> [standard\_assignment\_ids](#output\_standard\_assignment\_ids) | Standard assignment resource ids, keyed as in standard\_assignments. |
<!-- END_TF_DOCS -->
