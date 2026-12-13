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
