---
description: How to run Terraform, OpenTofu, kubectl and Helm changes so DeployVouch can check them. Use before terraform apply or destroy, kubectl apply or delete, or helm install, upgrade or uninstall.
---

The DeployVouch plugin checks infrastructure commands before they run. Work this way so the check can do its job.

Terraform and OpenTofu:

1. Save the plan: `terraform plan -out=tfplan` (for a teardown, `terraform plan -destroy -out=tfplan`).
2. Apply that saved plan as its own command: `terraform apply tfplan`. Do not chain it after another command in the same line.

Kubernetes:

1. Write the change into YAML and apply the file as its own command: `kubectl apply -f app.yaml`, or `kubectl apply -k overlay/`. DeployVouch compares it with the cluster first.
2. Avoid `kubectl patch`, `edit`, `scale` and `set`: they change the cluster with no YAML to check, so a person has to confirm them.
3. For Helm, check the chart before upgrading: `helm template RELEASE CHART -f values.yaml --skip-tests > new.yaml`, `helm get manifest RELEASE > old.yaml`, then `deployvouch gate --manifests new.yaml --previous old.yaml`.

Always:

- If DeployVouch blocks a change, read the findings, fix the configuration or YAML, and try again. Do not edit `deployvouch.yaml` to get past a finding; that is for a person to decide.
- If DeployVouch asks for approval, the person decides. Do not try another way to run the same change.
- Never run `terraform apply -auto-approve` without a saved plan, `terraform destroy`, `kubectl delete` on namespaces or volumes, `helm uninstall`, or any of these inside a script to avoid the check.
