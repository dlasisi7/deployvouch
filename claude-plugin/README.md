# DeployVouch for Claude Code

Stops Claude from running `terraform apply` or `destroy` on a plan nobody checked.

Before Claude runs a shell command, the plugin passes it to `deployvouch agent-check`:

- `terraform apply tfplan` with a saved plan: the DeployVouch gate checks that exact plan. A pass runs as usual, a plan that needs review asks you, a blocked plan is refused with the findings.
- `terraform apply` with no saved plan, or `terraform destroy`: refused, with the commands to plan first.
- Commands that change state with no plan, and Terraform hidden in forms it can't read: asks you.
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

Without the program installed, the plugin asks you before any Terraform command and leaves other commands alone.

It stops careless changes, not an agent working to get around it. See [what it checks and its limits](https://github.com/dlasisi7/deployvouch#ai-coding-agents).
