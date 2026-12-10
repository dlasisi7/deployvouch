---
description: How to run Terraform or OpenTofu changes so DeployVouch can check them. Use before running terraform apply, destroy, import or state commands.
---

The DeployVouch plugin checks Terraform commands before they run. Work this way so the check can do its job:

1. Save the plan: `terraform plan -out=tfplan` (for a teardown, `terraform plan -destroy -out=tfplan`).
2. Apply that saved plan as its own command: `terraform apply tfplan`. Do not chain it after another command in the same line.
3. If DeployVouch blocks the plan, read the findings, change the configuration and plan again. Do not edit `deployvouch.yaml` to get past a finding; that is for a person to decide.
4. If DeployVouch asks for approval, the person decides. Do not try another way to run the same change.

Never run `terraform apply -auto-approve` without a saved plan, `terraform destroy`, or Terraform inside a script to avoid the check.
