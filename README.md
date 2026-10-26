# Shipwitness

A gate before infrastructure changes, and proof after.

More and more infrastructure changes are made by pipelines, scripts and AI agents. They fail in two quiet ways:

1. **They apply something dangerous.** An agent runs `terraform apply` on a plan that destroys a database, or opens Postgres to the internet, and nobody reads the plan.
2. **They say "success" when nothing happened.** The job exits 0, the pipeline is green, and the backup was never written, the review was never posted, the rows never synced.

Shipwitness handles both, and writes a signed receipt for every decision so you can prove to an auditor what happened.

> Status: early (v0.1). The gate rules cover AWS first. Expect the format of receipts to settle before 1.0.

## What it does

| Command | When | What it does |
|---|---|---|
| `shipwitness gate` | Before apply | Reads a real Terraform plan and returns **allow**, **review** (needs a human) or **deny**, with a report you can post on the merge request. |
| `shipwitness run -- <job>` | Around any job | Runs the job, then checks independently that it did what it was supposed to. Exit 0 with nothing done is a failure. |
| `shipwitness verify` | After a job | The same checks, without wrapping the job. |
| `shipwitness receipt verify` | Anytime | Confirms a receipt has not been edited, and checks its signature. |

## Quick start

```sh
go install github.com/dlasisi7/shipwitness/cmd/shipwitness@latest

terraform plan -out=tfplan
terraform show -json tfplan > plan.json
shipwitness gate --plan plan.json
```

```
shipwitness gate: DENY (create 7, update 0, replace 0, destroy 0)
  [DENY] SW005 aws_db_instance.orders (create): publicly_accessible becomes true, so the database gets a public endpoint.
  [DENY] SW004 aws_iam_policy.admin (create): Grants every action on every resource (Action * and Resource *), which is full admin.
  [DENY] SW003 aws_security_group.db (create): Opens port 5432 (PostgreSQL) to 0.0.0.0/0, which is the whole internet.
  [REVIEW] SW006 aws_db_instance.orders (create): storage_encrypted is false, so data is stored unencrypted.
```

## The gate rules

| Rule | Default | Catches |
|---|---|---|
| SW001 | review | Destroying or replacing stateful resources: databases, buckets, EKS clusters, KMS keys, OIDC providers, volumes. Deny when no final snapshot will be taken or a bucket is force-destroyed. |
| SW002 | review | Turning off protection: deletion protection, final snapshots, automated backups, force_destroy. |
| SW003 | review | Opening ingress to 0.0.0.0/0 or ::/0. Deny for every port and for SSH, RDP and database ports. Ports 80 and 443 are not flagged. |
| SW004 | review | Over-broad policies: `Action *` on `Resource *` (deny), service wildcards, NotAction, trust and resource policies open to `Principal *` (deny). |
| SW005 | deny | Making things public: public RDS, public bucket ACLs, disabled S3 public access blocks, public EKS endpoints. |
| SW006 | review | Turning off encryption at rest. |
| SW007 | review | Destroying many resources in one change (10 by default). |

Only rules that a change newly triggers count. An open rule that was already there is not flagged again on an unrelated update.

### Policy

`shipwitness.yaml` changes severities, turns rules off, and records waivers. A waiver needs a reason, goes through code review like any other change, and shows up in every receipt. See [examples/shipwitness.yaml](examples/shipwitness.yaml).

A **review** decision can be approved in the pipeline. A **deny** cannot: the only way past it is a waiver in the policy file, so the exception is reviewed and recorded.

## Proving a job did its work

```yaml
# shipwitness.checks.yaml
checks:
  - name: tonight's backup was written by this job
    file: { path: backups/db.sql.gz, min_bytes: 1048576, newer_than_start: true }
  - name: the AI reviewer actually posted its review
    gitlab_note: { project: "${CI_PROJECT_ID}", merge_request: "${CI_MERGE_REQUEST_IID}", author: review-bot }
```

```sh
shipwitness run --checks shipwitness.checks.yaml -- ./backup.sh
```

Check types: `http` (status and body, with retries for rollouts), `file` (exists, size, written by this job), `command` (any probe, such as a SQL count, with number bounds), `gitlab_note` (a bot or reviewer really commented). See [examples/shipwitness.checks.yaml](examples/shipwitness.checks.yaml).

## Receipts

Every gate and run writes a JSON receipt to `.shipwitness/receipts/`: who made the change, the CI pipeline, commit and merge request, the plan hash, every finding and waiver, every check result, and the approver.

- Set `SHIPWITNESS_SIGNING_KEY` and receipts are signed (HMAC-SHA256). `shipwitness receipt verify` catches any edit.
- Set `SHIPWITNESS_ACTOR` to say who is acting, for example `agent:claude-code` or `human:jdoe`. When an AI agent makes the change, the receipt says so.

Receipts are designed as change-management evidence for SOC 2 and similar audits.

## GitHub Actions

`action.yml` makes Shipwitness a step in any workflow: `uses: dlasisi7/shipwitness@main` with `command: gate`, `run` or `verify`. The gate report goes to the job summary, receipts are uploaded as an artifact, and the step outputs the `decision`. Review-level plans can wait on a protected environment's required reviewers, and the approver is recorded. See [examples/github-workflow.yml](examples/github-workflow.yml).

## GitLab CI

For teams on GitLab, [templates/gate.yml](templates/gate.yml) is included straight from this repo with `include: remote:` and adds three pieces to a Terraform pipeline:

- `shipwitness-gate` checks every plan and saves the report.
- `shipwitness-approve` is a manual job for review-level plans. By default the commit author cannot approve their own change.
- `.shipwitness-guard` is extended by your apply job. It re-checks the exact plan file right before apply, so an approval can't be reused for a different plan.

See [examples/gitlab-ci.yml](examples/gitlab-ci.yml).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Allowed, or the job did its work |
| 1 | Error (bad input, missing file) |
| 2 | Denied |
| 3 | Needs a human approval |
| 4 | The job exited 0, but its expected outcomes did not happen |
| other | `run` passes through the job's own exit code when the job itself fails |

## Roadmap

- Release binaries and a container image
- Posting the gate report as a merge request comment
- Database migration checks (locks on large tables, destructive DDL)
- More cloud rules (GCP, Azure) and Kubernetes manifests
- Receipt export for compliance tools

## License

Apache 2.0
