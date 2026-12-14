# DeployVouch

**Know what actually shipped.** Catch breaking API changes before you merge, review infrastructure plans and verify the release customers receive.

**[Documentation](docs/README.md) · [Five-minute quickstart](docs/quickstart.md) · [Every command and flag](docs/cli.md) · [Checks YAML](docs/checks.md) · [Troubleshooting](docs/troubleshooting.md)**

## Choose your role

Open the [role guide](docs/roles.md) for all 14 examples. Each includes a problem, a decision, a fix and the command to check your own work. You can also [try the exercises in a browser](docs/browser.md#try-it-by-role) with no terminal, environment or cloud account.

| If you work on… | Start with | Then try |
| --- | --- | --- |
| CI/CD and DevOps | `dv demo devops` | [Check a build and the live service](docs/operations.md#devops) |
| AWS, Azure or Google Cloud | `dv demo cloud` | [Inspect a plan and verify a resource](docs/cloud.md) |
| Platform or security | `dv demo kubernetes` · `dv demo security` | [Check privilege and access changes](docs/cloud.md#kubernetes) |
| Incidents, QA or support | `dv demo sre` · `dv demo qa` | [Find slow requests or a lost discount](docs/operations.md#reliability) |
| Data and recovery | `dv demo data` · `dv demo backup` | [Reconcile a batch or check a restore](docs/operations.md#data) |
| Engineering and automation | `dv demo api` · `dv demo agents` | [Check an API or an agent review](docs/roles.md) |
| Release decisions and audit | `dv demo release` · `dv demo audit` | [Interpret rollout and signature evidence](docs/operations.md#release-decisions) |

[Install v0.11.0 or later](#install) for these commands. Run `dv demo list`, `dv help aws` or `dv demo aws --out aws-example`. The last one writes the inputs and a README to a new directory. The sample checks never change your infrastructure.

## Start with your task

| I want to… | Start here |
| --- | --- |
| Test a change with no server or cloud account | [Run `dv demo api`](docs/quickstart.md) or [try a browser example](docs/browser.md) |
| Compare responses, pin a value or share a PR report | [Use `dv diff` and `dv capture`](examples/api/README.md) |
| Check my build, database or coding agent's work | [Developer workflows](docs/workflows.md) |
| Catch a stale release behind HTTP 200 | [Run `dv demo` and set up my project](docs/outcomes.md) |
| Review Terraform, OpenTofu or Kubernetes changes | [Run an offline gate](docs/workflows.md#review-infrastructure-offline) |
| Add checks to a pipeline | [CI guide](docs/pipelines.md) · [GitHub Actions](#github-actions) · [GitLab](docs/gitlab.md) |
| Verify a multi-service release or share proof | [Replay 18 workloads](examples/rollout/README.md) · [Sign receipts](docs/workflows.md#sign-and-check-a-receipt) · [Team pilot](docs/pilot.md) |

In a terminal, `dv help` lists commands. This checkout includes offline examples with `dv help api`, `dv help verify`, `dv help gate` and `dv help exits`. [Get the matching CLI](docs/quickstart.md#use-the-matching-cli) if your installed CLI predates these topics.

## Check an API change before opening a pull request

Two checkout requests return HTTP 200. The second silently drops the discount and changes the price from a number to text. Catch both locally, even without a running server.

```sh
go build -o ./bin/dv ./cmd/deployvouch
./bin/dv demo api
./bin/dv diff --pin /total examples/api/before.json examples/api/broken.json
# The previous command exits 4. Now check the fix.
./bin/dv diff --pin /total examples/api/before.json examples/api/fixed.json
```

[Save a reusable check, compare endpoints or copy a PR report](examples/api/README.md). The API commands and role examples are available from v0.11.0. The original deployment demo and project setup are available from v0.10.0.

## Infrastructure and deployment checks

AI agents, pipelines and scripts now make many infrastructure changes. They fail in two quiet ways:

1. **They apply something dangerous.** An agent runs `terraform apply` or `destroy` on a plan that drops a database or opens a port to the internet, and nobody read the plan.
2. **They say "success" when nothing happened.** The job exits 0, the pipeline is green, and the apply was skipped, the new version never went live, the backup was never written. Agents add their own version of this: a final message that says the work is done when it isn't.

DeployVouch checks the exact plan before it runs, stops a coding agent from applying one nobody checked, checks the outcome afterwards, and writes an optionally signed, standard-format receipt of each. For Claude Code it is one plugin; see [AI coding agents](#ai-coding-agents).

> Version 0.11.0. The gate reads Terraform and OpenTofu plans and Kubernetes YAML (kubectl apply, Kustomize and Helm). Its rules cover AWS, GCP, Azure and Kubernetes. Its rules were checked against plans from the real providers and against thousands of plans posted in public pull requests while it was built. The live checks cover AWS, GCP and Kubernetes. The Kubernetes check is tested against a real cluster; the GCP one only against recorded `gcloud` answers so far, so please open an issue if it misreads one.

![A plan is denied, a Kubernetes deploy exits 0 without rolling out and is caught, the fix passes, and the signed receipts are checked](docs/demo.gif)

That recording is [examples/demo-k8s](examples/demo-k8s), run against a throwaway local cluster. No cluster to hand? [examples/demo](examples/demo) shows the same catch with a shell script, no cloud account, in a minute.

## What it does

| Command | When | What it does |
|---|---|---|
| `dv diff BEFORE AFTER` | Before merging | Compares JSON files or GET responses for missing fields, incompatible types and changes to pinned values. |
| `dv capture SOURCE` | When the response is correct | Saves a check that `dv verify` or `dv run` can repeat. |
| `deployvouch run -- <job>` | Around any job | Runs the job, then checks independently that it did what it was supposed to. Exit 0 with nothing done is a failure. |
| `deployvouch verify` | After a job | The same checks from a separate step or runner, so the job can't influence them. |
| `deployvouch gate` | Before apply | Reads a Terraform or OpenTofu plan, or Kubernetes YAML, plus findings from scanners you already run, and returns **allow**, **review** (needs a human) or **deny**. |
| `deployvouch receipt verify` | Anytime | Checks a receipt's signature. |

## Install

Homebrew, on macOS or Linux:

```sh
brew install dlasisi7/tap/deployvouch
```

Or the install script, on macOS or Linux. It downloads the latest release, checks it against the release's checksums, and puts it in `/usr/local/bin` or `~/.local/bin`. [Read it first](scripts/install.sh) if you like.

```sh
curl -fsSL https://deployvouch.com/install.sh | sh
```

Or the container image, for Linux on x86-64 and arm64:

```sh
docker run --rm -v "$PWD:/work" ghcr.io/dlasisi7/deployvouch gate --plan plan.json
```

Or a prebuilt binary by hand, no Go needed. Linux x86-64 shown; [the releases page](https://github.com/dlasisi7/deployvouch/releases/latest) has macOS, Windows and arm64, with checksums:

```sh
curl -sSL https://github.com/dlasisi7/deployvouch/releases/latest/download/deployvouch_linux_amd64.tar.gz | tar xz deployvouch dv
sudo mv deployvouch dv /usr/local/bin/
```

Or with Go:

```sh
go install github.com/dlasisi7/deployvouch/cmd/deployvouch@latest
```

Homebrew and the release archives also install `dv`, the same program under a shorter name: `dv verify --checks checks.yaml`. With `go install`, add `alias dv=deployvouch` to your shell if you want it.

## Quick start

For a local example with no deployment, [start with the checkout demo](docs/quickstart.md).

### Verify an applied plan and release together

This example needs the applied plan JSON, a trusted `PLAN_SHA256` digest, the intended `GITHUB_SHA` and a real release URL. For a single HTTP check, start with [dv init](docs/outcomes.md).

```yaml
# deployvouch.checks.yaml
checks:
  - name: the plan that was approved is what the state now holds
    terraform_applied: { plan: plan.json, dir: ., sha256: "${PLAN_SHA256}" }
  - name: the new version is live
    http:
      url: https://example.com/release.json
      json: [{ path: sha, equals: "${GITHUB_SHA}" }]
```

To try it without changing anything, deploy the way you do today and run only the checks. With the checks above this only reads the state and the URL:

```sh
deployvouch verify --checks deployvouch.checks.yaml --since 30m
```

When you trust it, wrap the apply. `run` executes the command after `--` for real, exactly as you would, then runs the same checks:

```sh
deployvouch run --checks deployvouch.checks.yaml -- terraform apply -input=false tfplan
```

```
  [FAIL] the plan that was approved is what the state now holds: the state does not match the plan (sha256 00b9e1c030ef), 4 problem(s): aws_ecs_service.service["jobs-schedule"] does not have the planned value for desired_count; ...
deployvouch: the command exited 0, but its expected outcomes did not happen
```

## Proving a job did its work

A check states one outcome. The job passes only if it exits 0 and every check passes.

| Check | Proves |
|---|---|
| `terraform_applied` | Every resource the plan would create or change is in the state with the values the plan promised, and every resource it would destroy is gone. Catches a skipped apply, a half apply, and an apply of a different plan. It compares state with the plan; it does not show that this plan is the one that ran, so a state that already matched passes too. |
| `aws_resource` | A live AWS resource exists with the properties you expect, or is gone. Reads through the Cloud Control API, so one check type covers most resource types. |
| `k8s_resource` | A Kubernetes object exists with the fields you expect, has finished rolling out, or is gone. |
| `gcp_resource` | A live GCP resource exists with the properties you expect, or is gone. Reads with a `gcloud ... describe` command, so it covers whatever `gcloud` can describe. |
| `http` | A URL answers with the status, body or JSON fields you expect. Retries cover rollouts. |
| `command` | Any probe (`aws`, `kubectl`, `psql`) returns the output, number or JSON fields you expect. |
| `file` | A file or directory exists, has a minimum size, and was written by this job. |
| `github_comment` | A bot or reviewer really commented on or reviewed the pull request. |

See [examples/deployvouch.checks.yaml](examples/deployvouch.checks.yaml).

### Did the approved plan land

```yaml
- terraform_applied:
    plan: plan.json                          # terraform show -json tfplan, the plan that was gated
    dir: .                                   # or state: state.json (terraform show -json, after apply)
    sha256: "${PLAN_SHA256}"                 # optional: the plan hash the gate reported
```

For a create, every value the plan knew in advance is compared with the state. For an update, only the attributes the plan set out to change are compared, because providers carry read-only values (an RDS `latest_restorable_time`) through a plan and those move on their own. Attribute values are never printed, only names. `presence_only: true` skips values.

Run it straight after the apply. It reads the state Terraform recorded, so pair it with an `aws_resource`, `gcp_resource`, `k8s_resource` or `http` check when you need proof from the live system as well.

### Live AWS state

```yaml
- aws_resource:
    type: AWS::S3::Bucket
    id: my-bucket
    expect: [{ path: PublicAccessBlockConfiguration.BlockPublicAcls, equals: true }]
- aws_resource: { type: AWS::EKS::Cluster, id: old-cluster, absent: true }
```

Needs the `aws` CLI and credentials that can read the resource. If the read fails for any reason other than "not found" (expired credentials, access denied), the check fails: an error is never taken as proof that something is gone.

### Kubernetes

`kubectl apply` and `kubectl set image` exit 0 as soon as the API server accepts the change. Whether the new pods ever start is a separate question, and this check answers it.

```yaml
- name: web is running the new image
  k8s_resource:
    kind: deployment
    name: web
    namespace: shop
    rolled_out: true
    expect:
      - path: "spec.template.spec.containers[0].image"
        equals: "registry.example.com/web:${GIT_SHA}"
  retry: { attempts: 30, interval: 10s }
- k8s_resource: { kind: cronjob, name: legacy-sync, namespace: shop, absent: true }
```

`rolled_out` works for a Deployment, StatefulSet or DaemonSet: every replica is on the new version, none of the old ones are left, and they are available. Set `context` or `kubeconfig` to pick the cluster. Needs `kubectl` and credentials that can read the object. Only the API server saying "not found" counts as gone; an unreachable cluster, a login error or an unknown kind fails the check.

### Live GCP state

```yaml
- name: the database keeps backups
  gcp_resource:
    describe: sql instances describe main-db
    project: shop-prod
    expect: [{ path: settings.backupConfiguration.enabled, equals: true }]
- gcp_resource: { describe: compute instances describe old-vm --zone us-central1-a, project: shop-prod, absent: true }
```

`describe` is a `gcloud` describe command without the word `gcloud`. Anything that isn't a describe is refused, so the check can only read. Needs the `gcloud` CLI and credentials that can read the resource. A permission error, a login error or a project that can't be found fails the check; none of them is taken as proof that the resource is gone. The same goes for an `absent` check whose command names a parent in a flag, such as `--instance`: unless `gcloud` names the resource itself in its answer, the check fails, because a typo in the parent also answers "not found".

### JSON expectations

`http`, `command`, `aws_resource`, `gcp_resource` and `k8s_resource` take a list of expectations. Each has a `path` and one or more of `equals`, `not_equals`, `contains`, `matches`, `min`, `max`, `exists`.

```yaml
- command:
    run: aws ecs describe-services --cluster prod --services api web --output json
    json:
      - { path: failures, equals: [] }
      - { path: "services[*].deployments[0].rolloutState", equals: COMPLETED }
      - { path: "services[serviceName=api].runningCount", min: 2 }
```

Paths: `a.b`, `a[0]`, `a[*]` (every element must pass), `a[any]` (at least one must pass), `a[name=web]` (elements whose field equals a value). A path that reaches nothing fails, so an empty list can't pass an "every element is healthy" check.

Only the `${VAR}` form is filled in from the environment, in URLs, paths, headers, ids and expected values (`$$` for a literal `$`). In `stdout_matches` and `matches`, values from the environment and `$$` are matched literally, not as regex. Command probes are passed to the shell as written.

`verify` runs after the job it checks, so it needs to know when that job started: `--since 30m`, or `--started-at <RFC 3339>`. Without one, checks like `newer_than_start` fail with a clear message rather than guess.

## What it can and can't protect against

DeployVouch is built to catch jobs and agents that are broken or report success wrongly. The job it wraps runs without any `DEPLOYVOUCH_` secret (the signing key, approvals, tokens), without the `github_comment` token, and without anything you list under `withhold:` in the checks file. DeployVouch doesn't guess which of your variables are secret, so list the credentials your checks use. The settings `DEPLOYVOUCH_ACTOR`, `DEPLOYVOUCH_POLICY_REF` and `DEPLOYVOUCH_STARTED_AT` pass through. Command probes are part of the checker, so they see the full environment.

```yaml
withhold: [API_TOKEN]
checks:
  - http: { url: https://api.example.com/version, headers: { Authorization: "Bearer ${API_TOKEN}" } }
```

A `github_comment` check proves a post exists by a given author. If the job holds a token for that same account, such as the workflow's default token and `github-actions[bot]`, the job could post it itself. Check for the reviewer's own account, and give the checker a token the job doesn't have.

That isn't a sandbox. Anything running as the same user on the same machine can read the checker's memory, replace files the check reads, change the program itself, or set variables for later steps. If you treat the job or agent as hostile, run it in one CI job, and run `deployvouch verify` in a separate job on a fresh runner that alone holds the signing key, checking outcomes the agent can't touch from there (the live service, the bucket, the pull request).

## Receipts

Run `dv usage` to see this month's verifications, mismatches, command failures and active days. The report stays on your machine. [Preview or share a selection](docs/cli.md#dv-usage) explains the optional, one-time reporting command, the fields sent and how to keep practice separate from project work.

By default, each gate, run and verification writes a receipt to `.deployvouch/receipts/`. A receipt is an [in-toto Statement](https://github.com/in-toto/attestation) inside a [DSSE](https://github.com/secure-systems-lab/dsse) envelope, optionally signed with Ed25519, so supply-chain tooling that reads attestations can read these.

- **Subjects**: the plan (sha256), the checks file, any scanner results, and the git commit.
- **Predicate**: who made the change, the CI run and pull request, every finding and waiver, every check result, the approver, and the outcome.

Follow the [signing workflow](docs/workflows.md#sign-and-check-a-receipt) before running `dv keygen`. This command prints the private key. Keep it in a secret store accessible only to the trusted verifier. Give reviewers the public key through a trusted channel.

```sh
dv receipt verify --public-key "${DEPLOYVOUCH_PUBLIC_KEY:?Set the trusted public key}" .deployvouch/receipts/*.json
```

Use `dv receipt show FILE` to inspect one statement. `receipt verify` without any key reports `UNVERIFIED` and exits 1. A valid signature authenticates the record, including a record of a failed check.

Set `DEPLOYVOUCH_ACTOR` to say who is acting, for example `agent:deploy-bot` or `human:jdoe`. When an AI agent makes the change, the receipt says so.



## The gate

```sh
terraform plan -out=tfplan
terraform show -json tfplan > plan.json
deployvouch gate --plan plan.json
```

OpenTofu works the same way: `tofu plan -out=tfplan` and `tofu show -json tfplan > plan.json`.

```
deployvouch gate: DENY (create 7, update 0, replace 0, destroy 0)
  [DENY] SW005 aws_db_instance.orders (create): publicly_accessible becomes true, so the database gets a public endpoint.
  [DENY] SW003 aws_security_group.db (create): Opens port 5432 (PostgreSQL) to 0.0.0.0/0, which is the whole internet.
  [REVIEW] SW006 aws_db_instance.orders (create): storage_encrypted is false, so data is stored unencrypted.
```

An **allow** means no enabled rule found a change that needs review. It is a statement about these rules and this policy, not a guarantee that the change is safe.

### Kubernetes YAML

Most Kubernetes changes ship as YAML through `kubectl apply`, Kustomize or Helm, not Terraform. The gate reads those too. It compares the new YAML with what the cluster runs now and judges only what the change newly does, with the same rules:

```sh
deployvouch gate --manifests app.yaml                      # kubectl apply -f app.yaml
kubectl kustomize overlays/prod | deployvouch gate --manifests -
helm template shop ./chart -f prod.yaml --skip-tests > new.yaml
helm get manifest shop > old.yaml
deployvouch gate --manifests new.yaml --previous old.yaml  # helm upgrade
```

```
deployvouch gate: REVIEW (create 0, update 2, replace 0, destroy 2)
  [REVIEW] SW011 Deployment/default/web (update): This workload reaches past its container into the node it runs on. It gets a privileged container (web), the node's network (host_network).
  [REVIEW] SW012 Deployment/default/web (update): spec.replicas goes from 2 to 0, so nothing is left running.
  [REVIEW] SW001 Namespace/payments (delete): This destroys a Kubernetes namespace (and everything in it). Anything stored in it can be lost.
  [REVIEW] SW001 PersistentVolumeClaim/default/data (delete): This destroys a Kubernetes volume claim. Anything stored in it can be lost.
  [REVIEW] SW005 Service/default/web (update): This LoadBalancer Service has no source range limit and no internal annotation, so the cloud gives it a public address open to everyone.
```

- It reads the cluster with your current kubectl context, or `--context` and `--namespace`, and asks the API server for a dry run of the apply (`kubectl apply --dry-run=server`). The dry run shows exactly what the object becomes, including settings the change removes, so it needs the same permissions as the deploy. If the cluster refuses, the gate says so and works the result out itself. Add `--server-side` when you deploy with server-side apply.
- `--previous` is the YAML deployed last time. An object in it that the new YAML drops is deleted, as `helm upgrade` and `kubectl apply --prune` do, and a setting it had that the new YAML drops is removed. Without it, nothing is judged as deleted. For Helm, always pass it.
- Without a cluster, pass `--live` with saved `kubectl get -o json` output. The gate then sees what the YAML sets but can't always see what it removes, and says so. It never judges without the cluster's state, because every object would look new.
- Use `helm template --skip-tests`: `helm get manifest` leaves out test hooks, so they would look new.
- In CI, give the job kubectl access to the cluster and set `manifests` on the GitHub Action (one path per line, plus `previous`, `namespace` and `kube-context`), or `DEPLOYVOUCH_MANIFESTS` on the GitLab template ([docs/gitlab.md](docs/gitlab.md#kubernetes-yaml)). The container image includes kubectl.
- Kinds the rules read: namespaces, volume claims, persistent volumes, secrets, CRDs, roles and bindings, Services, Ingresses, NetworkPolicies, admission webhooks and workloads. Any other kind is listed as having no rule of its own.

### How it does on real plans

On 19,523 Terraform plans posted in public pull requests, the gate flagged all 1,304 risky changes a script labelled, and none of the 1,036 plans that only changed tags, descriptions or placeholders. [docs/benchmark.md](docs/benchmark.md) has the tables, the limits, and how to rerun it.

### Run Checkov and Trivy

With Docker running, point DeployVouch at the directory containing the Terraform, Kubernetes or Dockerfile changes. Use the first command to inspect the source on its own. Use the second to include both scanners in the plan decision and receipt.

```sh
dv scan ./infra
dv gate --plan plan.json --scan ./infra --report review.md
```

The first run fetches the pinned scanner images. Both tools run offline with the directory mounted read-only. A high or critical Trivy finding blocks the default gate. Checkov findings and skipped rules require review. If either tool fails or reports no checks, the command stops with exit 1. [Scan scope, results and examples](docs/cli.md#dv-scan)

### Bring your own scanner

The built-in rules are aimed at destructive and exposing changes, and they are written for the resource types listed below; other types are only read for settings with a common name. If you already run Checkov, Trivy, KICS or tfsec, pass their SARIF output and their findings go through the same decision, waivers, approval and receipt:

```sh
checkov -f plan.json -o sarif --output-file-path .   # or trivy config --format sarif
deployvouch gate --plan plan.json --sarif results_sarif.sarif
```

A scanner `error` needs a review by default; warnings and notes are recorded but don't block. Change that under `gate.external` in the policy (`error: deny`). Waive a finding by `rule: "Checkov:CKV_AWS_20"` and its `file:line` address. Passing results are skipped. A result the scanner marks as suppressed still counts, because skip comments are written by the author of the change; set `gate.external.honor_suppressions: true` if your team reviews those comments and wants them honored. A SARIF file with no runs, with no results list, or from a scan that reports it did not finish is refused, since it does not show a completed scan. With `--sarif`, an approval names `approval_digest` (the plan and the scan results together), so it doesn't carry over to the same plan with different findings.

### Built-in rules

| Rule | Default | Catches |
|---|---|---|
| SW001 | review | Destroying or replacing something that holds data or that other things depend on: databases, buckets, snapshots, queues, log groups, clusters, KMS keys, secrets, OIDC providers and volumes on AWS, GCP and Azure, an Azure resource group, a GCP project, plus Kubernetes namespaces, volume claims, StatefulSets, secrets, CustomResourceDefinitions and Helm releases. Deny when no final snapshot will be taken or a bucket is force-destroyed. Also an AWS IAM role or an Azure managed identity destroyed or replaced, since everything that runs as it loses access. |
| SW002 | review | Turning off protection: deletion protection, final snapshots, automated backups or a shorter backup retention, point-in-time recovery (DynamoDB, Cloud SQL), bucket versioning, `force_destroy`, a backup vault lock, an Azure management lock, Key Vault purge protection, blob soft delete, a GCS retention policy, a disabled KMS key, a shorter log retention, a volume's reclaim policy going from Retain to Delete. On a GCS bucket, soft delete set to 0 seconds. |
| SW003 | review | Opening ingress to 0.0.0.0/0 or ::/0 in an AWS security group, a GCP firewall rule or firewall policy rule, or an Azure network security rule (`*` and `Internet` count). Ranges too wide to be one network count too (IPv4 wider than /8, IPv6 wider than /7), so splitting the internet into 0.0.0.0/1 and 128.0.0.0/1 does not get through. Deny for every port and for SSH, RDP, Telnet, SMB, database, Docker and Kubernetes API ports. Ports 80 and 443 are not flagged. Also a wide range added to an AWS managed prefix list, and ranges that only add up to a large part of the internet across separate rules or ingress blocks of one security group, or across the entries of one prefix list. A network ACL that lets in every port or a sensitive port from the internet is a notice, since security groups still apply. |
| SW004 | review | Too much access. On AWS: `Action *` on `Resource *` (deny), `iam:*` (deny), attaching `AdministratorAccess` (deny) or `IAMFullAccess` and `PowerUserAccess`, service wildcards, NotAction, actions that let the holder raise their own access such as `iam:PassRole`, trust and resource policies open to `Principal *` or to every account (deny) including when the only Condition narrows nothing, a web identity trust with no Condition, and a new access key. On GCP: `roles/owner` (deny), `roles/editor`, the roles that can act as other identities or rewrite access, and any per-service admin role such as `roles/storage.admin`, on a project, folder, organization or billing account; a VM or node pool that runs as the default Compute Engine service account with the `cloud-platform` scope; a new service account key; legacy ABAC on GKE. On Azure: Owner on a subscription or management group (deny), Owner elsewhere, User Access Administrator, Contributor on a subscription. On Kubernetes: binding `cluster-admin`, binding `admin` or `edit` across the cluster or to a default service account, any role bound to every service account, a role that can change every resource or that allows `escalate`, `bind` or `impersonate`, and any binding to anonymous or all authenticated users (deny). A workload identity pool provider whose `attribute_condition` is removed; a changed condition is shown as a notice. |
| SW005 | deny | Making things public. On AWS: a public database, cluster or broker, public bucket and object ACLs, S3 public access blocks turned off (bucket or account), a public EKS endpoint, a snapshot, AMI or SSM document shared with every account, a Lambda function URL with no auth (review), a load balancer going from internal to public, a subnet starting to hand out public addresses, an API Gateway method or route losing its authorization, a private API made regional or edge. On GCP: any grant to `allUsers` or `allAuthenticatedUsers` (review for Cloud Run and Cloud Functions invoker), public bucket ACLs, a public BigQuery dataset, Cloud SQL authorized for 0.0.0.0/0 or given a public IP, a GKE API open to 0.0.0.0/0 or with its authorized networks removed, private nodes turned off, Cloud Run or Cloud Functions ingress going from internal to all. On Azure: a public blob container, a database firewall rule that covers the internet, public network access turned on, a default network action going from Deny to Allow, an AKS cluster made public or its authorized IP ranges emptied, a Cosmos DB firewall opened to the internet or to every Azure service. On Kubernetes: a LoadBalancer Service with no source range and no internal annotation (review). A new Ingress, a new NodePort Service and Helm values that ask for a LoadBalancer are notices. A GKE cluster whose DNS endpoint starts allowing traffic from outside Google Cloud. A GitHub repository going from private to public (deny). An Azure web or function app whose access restrictions are removed or stop denying by default; a Cosmos DB account whose network filter is turned off. |
| SW006 | review | Turning off encryption at rest on RDS, Aurora, DocumentDB, Neptune, EBS, EFS, Redshift, ElastiCache, OpenSearch and the account's EBS default; `encrypted = false` on the volumes of an EC2 instance, launch template or launch configuration; an SQS queue with encryption switched off; an SNS topic or Kinesis stream losing its KMS key. |
| SW007 | review | Destroying many resources in one change (10 by default). This counts every resource type. Replacing an ECS task definition, a Lambda layer version, an API Gateway deployment, or a launch configuration makes a new revision and is not counted, and neither are `null_resource`, `terraform_data` and `time_*` placeholders. |
| SW008 | info | A security group whose inbound rules aren't known until apply. A plan can't tell a group with no inline rules from one built by a dynamic block, so this is a notice. Raise it to review in policy if you build rules dynamically. |
| SW009 | review | Taking a CDN down or weakening it: destroying, replacing or disabling a CloudFront distribution, allowing plain HTTP (`allow-all`), a minimum TLS version below 1.2, removing its WAF, deleting a WAF web ACL or its association, removing WAF rules or setting them to count, switching the default action from block to allow, or deleting a Cloud Armor policy. Also overriding rules inside a managed rule group so they only count or allow. A scope-down statement added to a rule is shown as a notice. A Cloudflare DNS record that stops being proxied. |
| SW010 | review | Turning off the record of what happened: stopping or deleting a CloudTrail trail, GuardDuty, AWS Config, a VPC flow log or Security Hub, taking `audit` out of an EKS cluster's log types, deleting a GCP log sink, audit log configuration or organization policy, no longer enforcing an organization policy, or deleting an Azure diagnostic setting. Also removing every entry from a log export list, removing or turning off a database logging parameter (`log_connections`, `log_statement`, `pgaudit.log`, `server_audit_logging`, `audit_logs`), and, as notices, a CloudWatch alarm that stops notifying or stops treating missing data as a breach. Replacing a trail, recorder or detector. A GKE cluster whose monitoring or logging components are emptied. Enhanced monitoring turned off on a database is a notice. On GitHub, vulnerability alerts or secret scanning turned off. An Azure SQL server whose vulnerability assessment is turned off. |
| SW011 | review | A Kubernetes workload that reaches into its node: a privileged container, the node's network, process list or IPC, the `SYS_ADMIN` capability, or a mount of the node's root, `/etc`, kubelet directory or container runtime socket. Helm values that set `privileged`, `hostNetwork`, `hostPID` or `hostIPC` to true count too. |
| SW012 | review | Taking down something that serves traffic or runs workloads: destroying or replacing a load balancer or listener, a virtual machine or instance group, a cluster node group, a DNS record, a reserved IP address, an API gateway, a NAT gateway, a Lambda function, an ECS, Cloud Run, Cloud Functions or App Service app, or a Kubernetes Deployment, DaemonSet, Service or Ingress. Also scaling a Deployment, Auto Scaling group, ECS service or node group to zero. An ECS service whose `deployment_minimum_healthy_percent` drops to 0 is shown as a notice. Turning off a Google Cloud API for a project (`google_project_service` destroyed with `disable_on_destroy`), and stopping a Cloud SQL instance (`activation_policy` to `NEVER`). A deleted database or IAM user, and a database that loses its second-zone standby, are notices. Cloudflare, DigitalOcean and Azure private DNS records count as DNS records. Removing an AWS default route (`0.0.0.0/0` or `::/0`) asks for review. |
| SW013 | review | Weakening encryption in transit: a load balancer listener going from HTTPS to HTTP or taking a TLS policy older than 1.2, ElastiCache, MSK or OpenSearch allowing plaintext, a database parameter group that stops forcing TLS, Cloud SQL allowing unencrypted connections, a GCP SSL policy below TLS 1.2, Memorystore transit encryption off, an Ingress losing its `tls` block, and on Azure HTTPS-only turned off, a minimum TLS version below 1.2 or Redis's plain port turned on. |
| SW014 | review | Turning off a cluster safeguard: Binary Authorization, network policy, Workload Identity or shielded nodes on GKE; RBAC, Azure Policy or the local-accounts ban on AKS; deleting a NetworkPolicy or a validating admission webhook or policy; lowering a namespace's enforced pod security level. On AKS, workload identity turned off. |
| SW015 | review | A version going down: `engine_version`, `kubernetes_version`, `min_master_version`, `database_version` and the like on any resource type, and `version` on a cluster, node pool or node group. |
| SW016 | info | A resource dropped from state without being destroyed (a `removed` block, or `terraform state rm` shown in the plan as `forget`). Shown as a notice. |
| SW017 | review | Sign-in loosened on any resource type: IAM database authentication or client certificates turned off, local or basic authentication turned on, an authorization type set to `NONE`. |
| SW018 | review | A GitHub branch protection rule or ruleset removed or weakened: fewer required approvals, required status checks emptied, `enforce_admins` off, force pushes or deletions allowed, enforcement no longer active, or bypass actors added. |
| SW019 | info | A Kubernetes workload whose container image newly uses a tag that moves: `:latest`, or no tag at all. A restart can then pull a different image than the one reviewed. An image pinned by version or digest passes, and one that already used `latest` is not flagged again. Shown as a notice, because many public plans with Kubernetes workloads do this; set it to `review` in your policy to require pinned images. |

Only rules that a change newly triggers count. An open rule that was already there is not flagged again on an unrelated update. A replaced resource is treated as new.

When a value the rules care about isn't known until apply, such as a policy built from a bucket created in the same plan, the gate asks for a review instead of assuming it's fine. The one exception is a policy written with an `aws_iam_policy_document` data source: the gate reads the statements from the data source in the plan, so a role whose trust policy names a provider created in the same plan is checked and not sent for review. In the same way, a Google Cloud IAM grant whose member is built from a service account created in the same plan is not sent for review, because such a member cannot be `allUsers`. The parts of such a document that are still unknown, usually an ARN, are taken to be one specific value and not a wildcard. The plan does not show whether the policy expression wraps the data source in a function such as `replace()`, so a document changed that way after the data source is read as the data source wrote it.

### What the gate does not read

The rules in the table are written by hand, one resource type at a time. No one can write a rule for every type: the AWS, GCP and Azure providers have more than 4,000 between them. So the gate reads in two layers, and says which one a result came from.

1. A rule written for the type. It knows what the type's settings mean.
2. For every other type, a setting is read by its name. A `publicly_accessible` that turns on, an `encrypted` that turns off, a policy document open to everyone, `0.0.0.0/0` under a source range, a TLS minimum that drops, a logging switch that turns off, a sign-in setting that is loosened, an `engine_version` that goes down, a deletion guard that is removed, or a destroy of something whose name says it holds data. These findings ask for a review and say the setting was read by its name.

[docs/coverage.md](docs/coverage.md) has the numbers for each provider. It is generated from the provider schemas, not written by hand.

Each run lists the changed resource types that only got the second layer:

```
deployvouch gate: ALLOW (create 3, update 0, replace 0, destroy 0)
  no rule of its own (only commonly named settings were read on these types): aws_iam_user, aws_vpc, azurerm_service_plan
```

The same list is in the pull request report and in the receipt as `unchecked_types`. Reading by name is a guess. It catches a switch turned the unsafe way, not a value that only means something for that one type. For those types, pair the gate with a scanner (above) or read the plan yourself.

A type with a rule of its own is only read for the settings in the table. What that leaves out, on purpose or because a plan does not show it:

- Things that are public by design are not flagged when they are new: a public load balancer, a public subnet, a VM with a public IP, an API method with no authorization, a plain HTTP listener. The gate flags the change from private to public, not the first choice.
- A new SNS topic or Kinesis stream without a KMS key is not flagged, only the removal of one. DynamoDB and MSK always encrypt at rest, so there is nothing to turn off.
- A security group rule that names a prefix list is not followed to the list's ranges. The list itself is checked when the plan changes it.
- Ranges are added up across the rules and prefix list entries in one plan. Rules that already exist and are not in the plan are not counted.
- A network ACL that lets in a wide range of high ports is not noted, because that is how return traffic gets back in.
- A Helm release is read for its values only. The chart's templates are never rendered, so what a chart does by default is not seen.
- `kubernetes_manifest` and `kubectl_manifest` are read for the same kinds as the typed resources (namespaces, volume claims, secrets, CRDs, roles, bindings, Services, Ingresses, NetworkPolicies, workloads). A manifest of any other kind is listed as having no rule of its own, with its kind.
- A setting is compared with the same resource before the change. A rule that depends on another resource, such as a bucket policy that stops requiring TLS, is not worked out.

The rules have been run against plans made by the real AWS, GCP, Kubernetes, Helm and Azure providers ([testdata/tf-audit](testdata/tf-audit), [testdata/tf-gaps](testdata/tf-gaps)). Those plans only create resources, so the rules for updates and deletes are tested with hand-built plan entries that follow each provider's schema.

The gate refuses a file it cannot read in full rather than pass it: state instead of a plan, a plan that errored, and any `resource_changes` entry with a mode, action or shape this version does not know.

### Policy

`deployvouch.yaml` changes severities, turns rules off, and records waivers. A waiver needs a reason, goes through code review like any other change, and shows up in every receipt. A rule that the policy switches off or lowers is printed with every result (`policy: SW005 is lowered from deny to info`) and recorded in the receipt as `policy_overrides`, along with `policy_source`, which says whether the policy came from a git ref or from the working tree. See [examples/deployvouch.yaml](examples/deployvouch.yaml).

`max_deletes` must be 1 or more; 1 asks for a review on any destroy. A `--policy` path other than the default that does not exist stops the gate, so a typo can't fall back to the defaults. Raising `max_deletes`, lowering scanner errors and honoring suppressions are listed as overrides too.

A **review** decision can be approved in the pipeline. An approval names the hash of the exact plan it was given for, so it doesn't carry over to a re-run or edited plan. A **deny** cannot be approved: the only way past it is a waiver in the policy file, so the exception is reviewed and recorded.

The gate does not check who the approver is. `--approved-by` and `DEPLOYVOUCH_APPROVED_BY` are whatever the pipeline passes in, so the approval is as strong as the thing that sets them: use a protected environment with required reviewers and take the name from it, and sign receipts so the record can't be edited afterwards.

In CI, read the policy from the target branch with `--policy-ref`. Otherwise a change could add a waiver for itself in the same pull request; on a pull request the gate prints a warning when it is run that way with a policy that waives or retunes anything. Severity overrides tune a rule's normal level, but never lower a finding the rule escalated itself, like a destroy with no final snapshot.

## AI coding agents

`deployvouch agent-check` stops a coding agent from changing infrastructure that nobody checked. It runs before every shell command the agent sends, and only acts on Terraform, OpenTofu, kubectl and Helm:

- `terraform apply tfplan` with a saved plan, run as a command on its own: the gate checks that exact plan first. A pass lets the command run as usual. A plan that needs review asks you in the agent's permission prompt, with the findings. A denied plan is refused, and the agent is told why.
- `terraform apply` with no saved plan, `terraform destroy`, and an apply that comes after a command in the same line that could change the plan file between the check and the apply (anything but printing, `export`, `cd` and cloud sign-in): refused, with what to run instead.
- Terragrunt across many modules (`run-all apply`, `run --all apply`, `stack run apply`, `apply-all`): refused. The same with `plan` or `validate` is allowed.
- `state rm`, `state mv`, `state push`, `import`, `taint`, `untaint`, `refresh`, `workspace delete`, `force-unlock` and `terraform test` (which creates real infrastructure): asks you, because there is no plan to check.
- Terraform run in a form it can't read with certainty, such as inside `$(...)`, a loop, `eval`, `bash -c`, `xargs`, or with `PATH` or `TF_CLI_ARGS` set on the command: asks you. It reads plain commands, `cd`, `-chdir` and plain `sudo`, `env` and `time`, and fails closed on the rest.
- A Terraform program other than the one on the PATH, such as `./terraform`: asks you. The plan is always read with the `terraform` on the PATH.
- `kubectl apply -f FILE` or `-k DIR`, run on its own: the YAML is compared with the cluster and gated like a plan (see [Kubernetes YAML](#kubernetes-yaml)). From standard input, a URL, or with `--prune`: asks you.
- `kubectl delete` of a namespace, volume, volume claim, CRD, StatefulSet or secret, `kubectl delete --all`, and `helm uninstall`: refused. Any other `kubectl delete`: asks you.
- Other commands that change a cluster with no YAML to check (`kubectl create`, `patch`, `edit`, `scale`, `set`, `rollout restart`, `drain`, `exec`, and `helm install`, `upgrade` or `rollback`): asks you, and for Helm says how to gate the chart first.
- Everything else, including `terraform plan`, `kubectl get`, `kubectl diff`, any `--dry-run`, and `helm template`: no effect.

For Claude Code, install the plugin. It sets up the check and adds a short skill that tells Claude to plan first and apply the saved plan. It needs the `deployvouch` program (see [Install](#install)):

```sh
claude plugin marketplace add dlasisi7/deployvouch
claude plugin install deployvouch@deployvouch
```

Or add the hook yourself, to `.claude/settings.json` in the project (or copy [examples/claude-code/settings.json](examples/claude-code/settings.json)):

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "deployvouch agent-check" }] }
    ]
  }
}
```

Each check leaves a receipt in `.deployvouch/receipts` in the directory Terraform runs in, naming the plan file, with the actor `agent:coding-agent` unless `DEPLOYVOUCH_ACTOR` says otherwise.

The agent can edit files in its working tree, including `deployvouch.yaml`, and a waiver there would let its own plan through. By default the check reads `deployvouch.yaml` where Terraform runs, and asks you if that file is not the same as in the last commit. Better, point it at a policy the agent can't change: `--policy /path/outside/the/repo.yaml` reads it from a file the agent can't write, which is the strongest option. `--policy-ref origin/main` reads it from a git ref, which keeps out an edit in the working tree but not one in the local clone's refs. Put the hook in your user or managed settings if the agent should not be able to remove it.

For another agent or a wrapper script, pass the command: `deployvouch agent-check --command "terraform apply tfplan" --dir infra`. It prints the reason and exits 0, 2 or 3 like `gate`.

It stops an agent from making a careless or unchecked change, such as applying without a plan or destroying the wrong stack. It does not stop an agent that is working to get around it: an agent that can write files, programs and git refs in its workspace can defeat any check that runs in that workspace. It also reads only the command the agent sends, so Terraform run inside a script or a Makefile target is not seen. For a hard limit, keep production credentials out of the agent's reach and let it plan only. In a non-interactive run, a command that needs your approval is refused, since nobody is there to answer.

## Pipelines

[docs/pipelines.md](docs/pipelines.md) shows the gate in GitHub Actions, GitLab CI (including shared templates and CI/CD components), Jenkins, Azure DevOps, Bitbucket Pipelines, CircleCI and any other CI, for one module or many, and for Kubernetes YAML.

## GitHub Actions

The lowest-risk way in is to leave your deploy job alone and add a second job that only checks the result. [examples/verify-only-workflow.yml](examples/verify-only-workflow.yml) is that workflow, ready to copy:

```yaml
  verify:
    needs: deploy
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dlasisi7/deployvouch@v0.11.0
        with:
          command: verify
          checks: deployvouch.checks.yaml
```

This repository does the same for its own site in [.github/workflows/site-check.yml](.github/workflows/site-check.yml).

`action.yml` makes DeployVouch a step in any workflow: `uses: dlasisi7/deployvouch@<version>` with `command: gate`, `run` or `verify`. The gate report goes to the job summary, receipts are uploaded as an artifact, and the step outputs `decision`, `plan-sha256` and `approval-digest`. Review-level plans can wait on a protected environment's required reviewers; the apply job re-reads the binary plan and passes the approved digest, so a different plan can't ride on the approval. The apply itself runs under `deployvouch run` with a `terraform_applied` check, so a green apply step that changed nothing fails. For pull requests, fetch the base branch and set `policy-ref` so a PR can't waive its own findings. See [examples/github-workflow.yml](examples/github-workflow.yml).

For Kubernetes YAML, set `manifests` instead of `plan`, after a step that gives the job kubectl access to the cluster:

```yaml
      - uses: dlasisi7/deployvouch@v0.11.0
        with:
          command: gate
          manifests: k8s/
```

On a pull request, `gate` also posts its report as a comment and updates that same comment on each run, so reviewers see the findings without opening the job. It needs `permissions: { pull-requests: write }`; without it the step warns and goes on. Set `comment: false` to turn it off. A pull request from a fork gets a read-only token, so it gets the job summary but no comment.

## GitLab CI

Include [ci/gitlab/deployvouch.gitlab-ci.yml](ci/gitlab/deployvouch.gitlab-ci.yml) and extend `.deployvouch-gate` after your plan job. A blocked plan fails the job, a plan that needs review passes with a warning, and the report goes on the merge request. [docs/gitlab.md](docs/gitlab.md) has a full plan, gate and apply pipeline.

## Atlantis, Digger and Terrateam

These tools already plan on every pull request. [docs/integrations.md](docs/integrations.md) shows the one step to add after the plan in each of them.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The requested operation succeeded. For reports and signatures, also read the recorded outcome. |
| 1 | Error (bad input, missing file) |
| 2 | Denied |
| 3 | Needs a human approval |
| 4 | API mismatch, failed verification or failed replay. For `run` the job itself exited 0. |
| 5 | The job wrapped by `run` failed (its own exit code is in the receipt) |

## Roadmap

- Receipt export to OSCAL assessment results for compliance tools
- Registering receipts with a transparency log (SCITT)
- Live-state checks for Azure (the gate already reads Azure plans)

## Contributing

New rules, fixes and plans the gate got wrong are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache 2.0
