# DeployVouch for Claude Code

Stops Claude from applying a Terraform plan or Kubernetes YAML nobody checked.

Before Claude runs a shell command, the plugin passes it to `deployvouch agent-check`:

- `terraform apply tfplan` with a saved plan: the DeployVouch gate checks that exact plan. A pass runs as usual, a plan that needs review asks you, a blocked plan is refused with the findings.
- `terraform apply` with no saved plan, or `terraform destroy`: refused, with the commands to plan first.
- Terraform commands that change state without a plan, and Terraform run in a form it can't read (inside a script or a loop, for example): asks you.
- `kubectl apply -f` or `-k`: the YAML is compared with the cluster and gated the same way. `kubectl delete` of namespaces, volumes, CRDs, StatefulSets or secrets, `delete --all` and `helm uninstall`: refused. Other direct changes (`patch`, `edit`, `scale`, `exec`, `helm upgrade`): asks you.
- Everything else: no effect.

It also adds a short skill that tells Claude to plan first and apply the saved plan.

## Install

The plugin needs the `deployvouch` program:

```sh
curl -fsSL https://deployvouch.com/install.sh | sh
```

Then, in your shell:

```sh
claude plugin marketplace add dlasisi7/deployvouch
claude plugin install deployvouch@deployvouch
```

Without the program installed, the plugin asks you before any Terraform command and any kubectl or Helm command that changes a cluster, and leaves other commands alone.

It stops careless changes, not an agent working to get around it. See [what it checks and its limits](https://github.com/dlasisi7/deployvouch#ai-coding-agents).
