# Cloud, platform and security checks

[Choose a role](roles.md) · [All gate flags](cli.md#dv-gate) · [Rule coverage](coverage.md) · [CI examples](pipelines.md)

A request to resize a database can also change who can connect to it. Read the proposed changes before approval. After the rollout, check a named resource or the actual user path. The same gates work with local files from a workstation or a CI runner.

## Start offline

```sh
dv demo cloud
dv demo aws --out orders-review
cd orders-review
dv gate --plan proposed.json --receipts -
dv gate --plan revised.json --receipts -
```

Run the last two lines separately. With the default policy, expect 2 and then 0. Look for the resource address in the first result, then open the two files and compare `change.before` and `change.after`. To repeat for Azure, Google Cloud or security, export `azure`, `gcp` or `security` to a new directory. Use the same two gate commands inside that directory. Each example comes with its own instructions. [Get a matching CLI](quickstart.md#use-the-matching-cli).

## AWS

**Question** — Should adding 20 GiB to the orders database make it publicly accessible?

`dv demo aws` catches `publicly_accessible` switching to true on `aws_db_instance.orders`. The first gate denies the proposal (2). The second keeps the increase to 120 GiB and leaves public accessibility off (0). This flag alone cannot establish network reachability.

**For your account** — Review the saved plan below. To inspect a live object, start with the [AWS Cloud Control example](checks.md#aws_resource). Select your read profile, region, supported type, Cloud Control identifier and expected property. The example in that guide reads an S3 bucket. For a database, select a supported database resource and its property names. Terraform addresses and Cloud Control identifiers are different.

## Azure

**Question** — Can people read the exports container anonymously after the change?

`dv demo azure` catches the proposed public access level (2). The revised plan keeps the container private (0). Account-level settings also affect access. Confirm the expected behavior with a controlled, non-sensitive test object.

**For your subscription** — Use the plan gate below for infrastructure changes. For a live check, select an [HTTP endpoint](checks.md#http) or run a reviewed read-only Azure CLI query via [command](checks.md#command). Pin the intended tenant, subscription and resource, then assert a value in the JSON. An exit of zero from the query alone only establishes that the query ran. This version has no dedicated `azure_resource` probe.

## Google Cloud

**Question** — Will the database retain automated backups after a CPU change?

`dv demo gcp` asks for review (3) when a Cloud SQL change disables backups. The revised plan keeps backups enabled (0). That verifies a setting. A restore rehearsal answers whether the backup is usable.

**For your project** — Copy the [gcp_resource example](checks.md#gcp_resource) into a checks file. Set the project and instance explicitly and confirm the active gcloud identity. The probe checks `settings.backupConfiguration.enabled` on the describe response. Repository tests use recorded gcloud responses. Validate it in your staging project before depending on it for a release. Pair with [a restore check](operations.md#backup-and-recovery).

## Kubernetes

**Question** — Did an image update also request privileged execution?

```sh
dv demo kubernetes --out catalog-review
cd catalog-review
dv gate --manifests proposed.yaml --live live.yaml --receipts -
dv gate --manifests revised.yaml --live live.yaml --receipts -
```

The first change needs review (3). The second keeps the image upgrade to 1.4.1 and leaves privileged mode disabled (0). Both commands use the supplied snapshot. They work without kubectl or a cluster.

**For your platform** — Render Helm or Kustomize into the exact YAML your deployment uses. Compare it with current objects in the intended namespace. These are two alternative inputs.

```sh
# Use an existing snapshot.
dv gate --manifests rendered.yaml --live current.yaml --report review.md
# Read from the selected cluster using kubectl.
dv gate --manifests rendered.yaml --context staging --namespace shop
```

A stale snapshot can miss drift. Pass `--previous previous.yaml` when you also need to detect objects removed from the last release. For server-side apply, see [field management and dry runs](cli.md#dv-gate). Verify the actual rollout with [k8s_resource](checks.md#k8s_resource). Check the expected image and controller progress together, then check the public route to catch traffic still going to the old service.

## Security review

**Question** — Does a catalog reader really need every action on every resource?

`dv demo security` denies the wildcard grant (2). The revised policy limits access to `s3:GetObject` under the intended public prefix (0). Review inherited permissions and the actual business requirement separately.

```sh
dv rules
dv gate --plan plan.json --policy-ref origin/main --sarif findings.sarif --report review.md --outputs gate.env
```

Use the second command in a trusted checkout with the policy ref already fetched and the scanner's output for the same revision. Repeat `--sarif` for additional reports. Your scanners produce the reports. DeployVouch includes them in the decision. Protect policy, scanner inputs, CI evidence and approvals from modification by the author of the change. [Review and approval flags](cli.md#dv-gate) explain how to bind a review to the exact inputs.

## Bring your own Terraform or OpenTofu plan

1. Start with an existing saved plan from a trusted run. Confirm its source revision, workspace, target identity and policy. An offline plan review uses the file you provide. It never discovers the rest of an account.
2. In a private workspace, pick the matching tool. Plan and state JSON can contain secrets. Choose unused filenames and restrict access to artifacts.

```sh
# Terraform
terraform show -json tfplan > plan.json
# Or OpenTofu
tofu show -json tfplan > plan.json
```

3. Review the saved output and the gate decision before applying anything. Use the pipeline's reviewed policy. Keep the Markdown report and gate outputs private.

```sh
dv gate --plan plan.json --report review.md --outputs gate.env
```

| Exit | Action |
| --- | --- |
| 0 | Read the coverage information and continue through your usual change controls. |
| 1 | Fix the unreadable input or configuration and rerun. |
| 2 | Stop. Revise the proposal and generate a new plan. |
| 3 | Pause for an authorized review or revise the change. |

4. After an authorized deployment, compare the same plan to collected state with [terraform_applied](checks.md#terraform_applied). Use `plan_sha256` for this check. Use `approval_digest` for a gate approval because it also binds any supplied scanner reports. Never execute an untrusted outputs file as shell code.
5. To confirm current behavior, copy the relevant YAML from the provider links above into `live.yaml`, substitute your resource and expectations and review every probe. Run from an authorized, least-privileged environment. The second command reads live data.

```sh
dv doctor --checks live.yaml
dv verify --checks live.yaml --summary live-review.md
```

A permission error leaves the result unknown. Recheck the identity and scope before interpreting a missing object. See [diagnostics](troubleshooting.md) and [service verification](operations.md#devops).
