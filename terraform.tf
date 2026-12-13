terraform {
  required_version = ">= 1.9.0, < 2.0.0"

  required_providers {
    # 2.6.1 fixes the default retry regression in 2.6.0.
    azapi = {
      source  = "Azure/azapi"
      version = ">= 2.6.1, < 3.0.0"
    }
  }
}
