# Verify a job, incident or release

[Find a role](roles.md) · [Cloud and Kubernetes](cloud.md) · [Checks YAML](checks.md) · [CI setup](pipelines.md)

Start with the decision you have to make. Pick one independent source of evidence that could prove the job wrong. If you coordinate releases or support customers, start with [release decisions](#release-decisions) and [audit](#audit). Both work in the browser.

## Replay a job locally

The `devops`, `sre`, `qa`, `data`, `backup`, `agents` and `release` examples share this workflow. Replace `sre` and the directory name for a different case.

```sh
dv help sre
dv demo sre --out search-check
cd search-check
EVIDENCE_FILE=before.json dv verify --checks checks.yaml --receipts -
EVIDENCE_FILE=after.json dv verify --checks checks.yaml --receipts -
```

Run the checks separately. Compare the error (exit 4) with the exact field and threshold in `checks.yaml`. Then confirm the second sample passes (0). The complete exercise also runs in one step with `dv demo sre`. [Build a matching CLI or use PowerShell](roles.md#my-first-terminal-session).

**Now use your own report.** Have a trusted collector produce a fresh JSON file. Start from a copy of the exported checks, replace the sample project, environment and assertions, and use the report path. Review the file before execution. A changed threshold needs a reason independent of the result.

```sh
EVIDENCE_FILE=report.json dv doctor --checks checks.yaml
EVIDENCE_FILE=report.json dv verify --checks checks.yaml --summary result.md
```

For a scheduled job, bind evidence to the intended run ID and time. Add `newer_than_start: true` under `file` and pass the job's actual RFC 3339 start time to `dv verify --started-at "$JOB_STARTED_AT"` along with the checks. Alternatively use `dv run` around the trusted job that produces the file. File timestamps alone cannot authenticate a report.

## DevOps

`dv demo devops` shows a green build that packaged the wrong checkout commit. The expected SHA comes from the release request. Reading the expectation from the package itself would let the mistake through.

1. **After packaging** — Set `GIT_SHA` from trusted CI metadata. Use `dv init --file dist/release.json --service checkout --write --out build.yaml` to check the artifact's `sha`. Run `dv verify --checks build.yaml --service checkout`. Add the [fresh build check](workflows.md#check-a-build) to detect stale files.
2. **After deployment** — Use a route that identifies this service, even if the application as a whole kept its previous version. Replace the example URL before running. Use an unused output path.

```sh
dv init --url https://checkout.example/release.json --project shop --environment staging --service checkout --write --out rollout.yaml
dv doctor --checks rollout.yaml
dv verify --checks rollout.yaml --service checkout --summary checkout.md
```

3. **In CI** — Keep the verifier's exit code. Publish the summary for reviewers even on failure. A matching service selection also runs shared checks. For a build and a release failure, investigate the artifact first. If the package passes and the route fails, check rollout status, traffic routing and caches. See [GitHub Actions](pipelines.md#github-actions), [GitLab](gitlab.md), [Jenkins](pipelines.md#jenkins) and [other runners](pipelines.md#any-other-ci).

## Reliability

`dv demo sre` checks a five-minute window of 1,200 requests to `/jobs`. One error is within budget. The 95th percentile is 1,420 ms against a 500 ms limit. The follow-up measures 380 ms. The check also requires at least 1,000 requests and at most two errors.

Have your monitoring system compute the percentile over comparable windows. Export route, window, request count, error count and p95 together. Preserve the collection timestamp and release identity. If traffic is sparse, collect a representative window before drawing a conclusion. An [HTTP latency check](checks.md#http) times a single request. It cannot tell you the distribution across customers.

## Quality assurance

`dv demo qa` catches an HTTP 200 response that charges 10,000 cents instead of 9,000. The check pins the coupon, subtotal and total for a fixed basket. Try changing the coupon in the passing file. The test should catch a correct-looking amount reached through the wrong promotion.

For a real regression, save two sanitized responses for the same request and currency. Run `dv diff --pin /total_cents expected.json candidate.json`. Use `dv capture --pin /total_cents --out order.yaml expected.json` to save a reusable [contract](quickstart.md#3-save-a-regression-check). Point the resulting check at the candidate before verifying. Keep changing request IDs out of the pinned fields.

## Data

`dv demo data` catches a load of 497 out of 500 orders. The fix reconciles the batch and checks for rejected records and duplicate keys. In your pipeline, derive the expected size from a separate source manifest. Query the destination by the same batch ID after the transaction commits.

Equal counts can hide swapped rows. Compare the key sets or a trusted content digest for jobs where identity matters. Export those results and assert them too. [Check a database result](workflows.md#check-a-database-result) shows how to run a query from a reviewed command.

## Backup and recovery

`dv demo backup` finds an incomplete restore even though the checksum is good. The passing report names backup `nightly-42` and records 12 restored tables and 4,800 rows.

Use an isolated restore target and your existing recovery procedure. Record the backup ID, integrity result, restore status and counts from the recovered database. Add a representative application query. DeployVouch checks this evidence. Your backup tooling performs the restore.

## Agents

`dv demo agents` catches a review on the right pull request but the wrong commit. The saved evidence includes the head SHA, reviewer identity and publication status.

Collect the latest head and review metadata independently from your code host. Recheck after a new push. [github_comment](checks.md#github_comment) checks published feedback. Use the revision comparison from the exercise when the review must refer to the current head. For agent-written code, [protect the test baseline](workflows.md#work-with-a-coding-agent). For infrastructure actions, see the [Claude Code hook](../claude-plugin/README.md).

## Release decisions

**Can support tell customers the change is live?** Choose **Release managers and team leads** in the browser or run `dv demo release`. Five healthy replicas look reassuring. One old checkout replica is still draining. The release criteria require zero pending and zero draining. Hold the announcement, ask for an updated snapshot and confirm the customer route.

For a larger historical example, run this from the repository root.

```sh
(cd examples/rollout && dv verify --replay --checks checks.yaml --receipts -)
```

The [18-workload guide](../examples/rollout/README.md) explains the expected revisions, unaffected workloads and fresh snapshots. The replay result describes a recorded deployment. For a current decision, use a fresh collection, check the expected services and verify the affected customer journey. Include the observation time and any unknowns in the handoff.

## Audit

`dv demo audit` includes an edited receipt and the original signed failure. Export the pair to examine exactly what was signed.

```sh
dv demo audit --out signature-review
cd signature-review
dv receipt verify --public-key "$(cat public.txt)" edited.json
dv receipt verify --public-key "$(cat public.txt)" original.json
dv receipt show original.json
```

The edited receipt fails verification (1). The original verifies (0) and records `silent_failure`. **Keep the release on hold.** The signer attested to a failed result. A valid signature cannot turn it into a successful deployment.

For real evidence, obtain the public key independently, verify the receipt, then inspect the service, subject, time, scope and outcome. The bundled key is only for this exercise. `dv receipt show` decodes the statement without authenticating it. [Key handling](workflows.md#sign-and-check-a-receipt) covers signing and [reporting](workflows.md#review-two-runs) covers history, comparisons, dashboards and exports.
