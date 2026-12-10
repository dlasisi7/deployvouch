---
name: The gate got a plan wrong
about: It passed something risky, or flagged something that is fine
labels: gate
---

**What happened** (passed something risky / flagged something fine)


**What you expected**


**The plan entry**

Paste the entry from `resource_changes` in `terraform show -json tfplan` for the resource in question. Remove account ids, names and anything secret first.

```json

```

**Gate output**

```

```

**Versions**

- `deployvouch version`:
- Provider and version (for example hashicorp/aws 6.x):
