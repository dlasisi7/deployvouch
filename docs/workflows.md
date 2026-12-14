# Developer and team workflows

[Handbook](README.md) · [All commands](cli.md) · [Checks file](checks.md) · [Troubleshooting](troubleshooting.md)

[API reviews](#share-an-api-change) · [Builds](#check-a-build) · [Databases](#check-a-database-result) · [Agents](#work-with-a-coding-agent) · [Releases](#verify-a-release) · [Infrastructure](#review-infrastructure-offline) · [CI](#add-a-pipeline-step) · [Signing](#sign-and-check-a-receipt) · [History](#review-two-runs)

Examples use [the CLI from this checkout](quickstart.md#use-the-matching-cli). Run each recipe independently. Commands with example hosts, project paths or services require your own inputs. Use fresh output paths for files created by shell redirection.

## Share an API change

Run these commands from the repository root. They work without a server.

```sh
dv diff --format markdown --pin /total examples/api/before.json examples/api/broken.json
```

Exit 4 is intentional. Review the paths in the Markdown and paste it into a pull request. Then run the fixed case.

```sh
dv diff --format markdown --pin /total examples/api/before.json examples/api/fixed.json
```

In your own project, save a representative response from a trusted version as `before.json`. Replay the same input against your change and save the response as `after.json`. For dynamic values like timestamps, leave them unpinned. For a fixed fixture, pin invariants such as the currency or final total.

```sh
dv diff --pin /currency --pin /total before.json after.json
```

For a local app with a repeatable GET endpoint, make the baseline once on the working version. The second URL is only needed if you are comparing two running versions.

```sh
dv capture --out checkout.yaml --pin /total http://localhost:3000/checkout
dv doctor --checks checkout.yaml
# Switch your app to the new build and restart it on the same port.
dv verify --checks checkout.yaml
# Optional comparison of two running versions
dv diff --pin /total http://localhost:3000/checkout http://localhost:3001/checkout
```

For a token-protected endpoint, use a reviewed [HTTP check with headers](checks.md#http). Avoid putting tokens into arguments or URLs. Use [the browser](quickstart.md#try-it-in-a-browser) for sanitized samples. A sample match cannot prove every request, UI flow or authorization rule.

## Check a build

Try this local build in a fresh scratch directory. It needs only a shell and `dv`. The subshell leaves your current directory unchanged.

```sh
(
  work=$(mktemp -d) && cd "$work" || exit 1
  export GIT_SHA=7a89b98
  dv init --file release.json --write || exit 1
  dv run --receipts - -- sh -c 'printf "%s\n" "{\"sha\":\"$GIT_SHA\"}" > release.json'
)
```

Expect a pass. Try the same block with the last line replaced by `dv run --receipts - -- true`. The job exits 0 without creating a file. DeployVouch exits 4. Try `dv run --receipts - -- false` to see exit 5 for a failed command.

In a real project, use a build that independently generates `dist/release.json`. Save this as `build.yaml`.

```yaml
project: shop
environment: local
checks:
  - name: The build wrote the intended revision
    file:
      path: dist/release.json
      newer_than_start: true
      json:
        - { path: sha, equals: "${GIT_SHA}" }
```

```sh
export GIT_SHA="$(git rev-parse HEAD)"
dv run --checks build.yaml -- npm run build
```

Only run that command if this is your trusted npm project and HEAD is the revision you intend to build. The wrapper executes your real build. The freshness check catches a leftover file. For a deployed build, also check the response users can reach.

## Check a database result

Suppose a seed job should add three demo products to an existing SQLite database. This example needs the `sqlite3` CLI, `shop.db` and a `products` table with a `sku` column. Save as `seed.yaml`.

```yaml
checks:
  - name: All three demo SKUs are present
    command:
      run: >-
        sqlite3 -readonly shop.db
        "SELECT count(DISTINCT sku) FROM products WHERE sku IN ('demo-a','demo-b','demo-c')"
      number_min: 3
      number_max: 3
      timeout: 5s
```

```sh
dv verify --checks seed.yaml --receipts -
```

The query reads an existing database. Two matching SKUs fail. This checks final state. If you need to prove which run wrote the rows, also filter for a trusted batch ID. [More command assertions](checks.md#command).

## Work with a coding agent

For an API change, give the agent a repeatable instruction like this.

> Keep the reviewed baseline unchanged. Run the application tests, write the new response to candidate.json, then run `dv diff --format json --pin /total before.json candidate.json`. Report the exit code and failed paths. If a change is intentional, explain the client impact and ask for a contract review.

Have CI independently repeat the comparison with a protected baseline and trusted CLI. The agent's summary is a convenient explanation. The separate comparison supplies evidence.

For infrastructure, run this **inspection** from your terminal. The quoted command is input text.

```sh
dv agent-check --dir . --command 'terraform apply'
```

The result is deny, exit 2, because there is no saved plan. No apply runs. [Claude Code plugin setup](../claude-plugin/README.md) adds a pre-tool hook. Other agents can call the CLI directly. `agent-check` handles supported infrastructure commands. Use tests, `diff` or `verify` for application behavior.

## Verify a release

```sh
dv demo
```

Both local requests return 200. The first serves an old commit. The second matches the intended commit. The demo checks both receipt signatures before returning 0.

In your own repository, expose a small version response such as `{"sha":"7a89b98"}`. Supply the expected revision from your release system and replace the URL below. Generate the file once and review it.

```sh
dv init --url https://checkout.example/release.json --service checkout --out release.yaml --write
export GIT_SHA=7a89b98
dv doctor --checks release.yaml
dv verify --checks release.yaml --service checkout --summary release.md
```

The version must match exactly, including short versus full SHA. [Configure timeouts and service selection](outcomes.md). For independently deployed services, check a service-specific revision or image. The overall application version may stay constant.

## Review infrastructure offline

Run these examples separately from the repository root. They read checked-in fixtures, skip receipts and contact no cloud provider.

```sh
dv rules
dv gate --plan testdata/risky-plan.json --receipts -
```

The risky plan is denied, exit 2. Read the rule ID, affected address and reason. Now try an input with values that are unknown until apply.

```sh
dv gate --plan testdata/unknown-plan.json --receipts -
```

Expect review, exit 3. For Kubernetes, supply both the proposed resources and a saved view of current objects.

```sh
dv gate --manifests site/public/example-k8s.yaml --live site/public/example-k8s-live.yaml --receipts -
```

Expect review, exit 3. The warning about missing last-applied data explains the limits of this snapshot. Without `--live`, the command uses the configured cluster and may request a server dry-run. [More Kubernetes examples](pipelines.md#kubernetes-yaml).

For a real Terraform project, obtain an existing saved plan from a trusted job. Keep plan files private. With Docker available, run both source scanners against the matching checkout. In GitHub Actions, set the gate input `scan: ./infra`. In GitLab, use the CLI on a Docker-capable runner with a trusted checkout. The minimal gate container has no Docker client.

```sh
dv scan ./infra
terraform show -json tfplan > plan.json
dv gate --plan plan.json --scan ./infra --report reviewed.md
```

For an existing pipeline that already runs scanners, pass the SARIF reports from that same build. [Scanner decisions and required local files](cli.md#dv-scan)

```sh
terraform show -json tfplan > plan.json
dv gate --plan plan.json --report gate.md --outputs decision.env
# If these scanners already ran, include their output in the decision.
dv gate --plan plan.json --sarif checkov.sarif --sarif trivy.sarif --report reviewed.md
```

For OpenTofu, generate the plan JSON with `tofu show -json tfplan`. For PRs, use [a protected policy ref](cli.md#dv-gate). Check the [policy and approval workflow](../README.md#the-gate) before enabling applies. To verify what happened afterwards, [compare the plan with recorded state](checks.md#terraform_applied) and check the relevant live service.

## Add a pipeline step

This GitHub Actions step requires a trusted build containing `dv diff` on PATH, a reviewed baseline from the target revision and a candidate response generated by an earlier step. It preserves a mismatch as a failing exit code.

```yaml
- name: Check the checkout API
  run: dv diff --format markdown --pin /total before.json candidate.json >> "$GITHUB_STEP_SUMMARY"
```

Use the same CLI command in GitLab or another runner. Direct stdout to a Markdown artifact there. Avoid untrusted changes to the checks file or baseline. Keep verification credentials away from PR jobs. For deployment checks, see the [GitHub action inputs](../action.yml), [verify-only workflow](../examples/verify-only-workflow.yml), [GitLab template](gitlab.md) and [other pipelines](pipelines.md).

## Sign and check a receipt

`dv demo` is the easiest way to see signature verification without keeping keys. To start signing real evidence, follow these steps.

1. Generate a pair once with `dv keygen` in a private, unrecorded terminal. Both values appear on stdout. Disable command tracing and keep them out of logs.
2. Put only the secret value in the trusted verifier's secret store under `DEPLOYVOUCH_SIGNING_KEY`. Give reviewers the matching `DEPLOYVOUCH_PUBLIC_KEY` through an independent trusted channel. Keep the signing key away from the job being verified.
3. In that verifier, use an approved checks file and run the following commands. Use a new receipt directory for each run. The first line fails early if the key is missing.

```sh
: "${DEPLOYVOUCH_SIGNING_KEY:?Set the signing key in the trusted verifier}"
dv doctor --checks release.yaml
dv verify --checks release.yaml --receipts signed-results
```

4. On a reviewer machine with only the trusted public key, verify the saved files. Then inspect an individual receipt in a private terminal.

```sh
dv receipt verify --public-key "${DEPLOYVOUCH_PUBLIC_KEY:?Supply the trusted public key}" signed-results/*.json
```

Use `dv receipt show FILE` for the recorded details. A valid signature authenticates the statement, which can record either a pass or a failure. An unsigned run stays unsigned. Run a fresh verification with the key in place for new signed evidence.

## Review two runs

Generate a failure and a recovery from the same configuration in a new directory. From the repository root, run these commands in one shell.

```sh
work=$(mktemp -d)
cp examples/api/before.json "$work/response.json"
dv capture --pin /total --out "$work/api.yaml" "$work/response.json"
cp examples/api/broken.json "$work/response.json"
dv verify --checks "$work/api.yaml" --receipts "$work/before"
```

The first verification exits 4. Continue with the fix.

```sh
cp examples/api/fixed.json "$work/response.json"
dv verify --checks "$work/api.yaml" --receipts "$work/after"
BEFORE=$(printf '%s' "$work"/before/verify-*.json)
AFTER=$(printf '%s' "$work"/after/verify-*.json)
dv history "$work/before" "$work/after"
dv compare "$BEFORE" "$AFTER"
dv dashboard "$work/before" "$work/after" > "$work/team.html"
dv export --format csv "$work/before" "$work/after" > "$work/audit.csv"
dv notify --format slack "$BEFORE" "$AFTER" > "$work/notice.json"
printf 'Reports are in %s\n' "$work"
```

Expect `silent_failure → verified (recovered)`. Open `team.html` to view both results. The CSV is a summary. The Slack file is a preview and nothing was sent. Review labels before sharing. Each directory in this recipe has exactly one receipt. For larger directories, choose specific file paths in chronological order.

[Command flags](cli.md#reports) · [Troubleshooting](troubleshooting.md) · [Team pilot](pilot.md)
