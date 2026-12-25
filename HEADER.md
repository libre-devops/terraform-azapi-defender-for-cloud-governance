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
