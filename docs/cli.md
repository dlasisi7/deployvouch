# DeployVouch command reference

[Handbook](README.md) · [First check](quickstart.md) · [YAML](checks.md) · [Troubleshooting](troubleshooting.md)

[Basics](#basics) · [API responses](#api-responses) · [Configuration and jobs](#configuration-and-jobs) · [Infrastructure](#infrastructure) · [Signing](#signing) · [Reports](#reports) · [Environment variables](#environment-variables) · [Exit codes](#exit-codes)

`dv` and `deployvouch` refer to the same program. Put flags **before** positional arguments. For a demo export, the role comes first, as in `dv demo aws --out aws-example`. In syntax lines, square brackets mean optional, uppercase words stand for your inputs, and `...` means repeatable. Commands below assume a trusted build from [this checkout](quickstart.md#use-the-matching-cli). File paths are relative to the directory where you start the CLI. Shell redirection with `>` replaces an existing file.

## Basics

### dv help

```sh
dv help
dv help api
dv help roles
dv help devops
dv help verify
dv help receipt verify
dv help env
dv help exits
dv verify --help
```

Use `dv help`, `dv -h` or `dv --help` for the top-level list. `dv help api` gives a short developer walkthrough. `dv help COMMAND` shows examples and options from this guide offline. `dv help env` and `dv help exits` explain settings and results. Use `--help` on commands with flags for their option list.

### dv version

```sh
dv version
```

Also `dv -v` and `dv --version`. If an example fails with “unknown command”, check `command -v dv` and this output first.

### dv demo

```sh
dv demo
dv demo api
```

Both use a temporary local HTTP server. `dv demo` catches a stale release, checks the corrected SHA and verifies two receipts with a temporary key. `dv demo api` detects a changed field type and a lost discount. A successful demo includes a deliberate failure and exits 0. No credentials required.

**Practice by role**

`dv demo list` and `dv help roles` list the [role examples](roles.md). `dv demo cloud` runs the AWS, Azure and Google Cloud plan checks together. Use `dv help cloud` to list them. `dv help ROLE` or `dv demo ROLE --help` shows the specific commands for one role.

```sh
dv demo list
dv demo cloud
dv demo devops
dv demo kubernetes --out catalog-review
```

Use `dv demo ROLE [--out NEW_DIR]` with `devops`, `aws`, `azure`, `gcp`, `kubernetes`, `sre`, `security`, `qa`, `data`, `backup`, `agents`, `release`, `audit` or `api`. The directory must be new. The parent must exist. Export one example at a time. Each includes a README, two commands and all inputs. The API export uses saved responses. With no export, `dv demo api` uses the local server described above.

An example succeeds when the checks reproduce the expected problem and the follow-up result. The first check can report 1 (signature mismatch), 2 (denied), 3 (needs review) or 4 (failed assertion). The demo returns 0 after both expected results. A passing exercise provides no information about your own environment.

## API responses

### dv diff

`dv diff [--pin POINTER]... [--format FORMAT] BEFORE AFTER`

```sh
dv diff --pin /total examples/api/before.json examples/api/fixed.json
dv diff --format markdown --pin /total examples/api/before.json examples/api/broken.json
cat examples/api/fixed.json | dv diff --format json examples/api/before.json -
```

In text output, the line number points into the After response. A missing field points to the opening brace of its parent object. For compact JSON, use the field path or choose the line in the browser to select the exact token. Machine-readable and pull request reports keep their existing format.

Put the trusted sample first. Each input can be a JSON file, an HTTP(S) GET endpoint or `-` for stdin once. Files work offline. GET has a five-second timeout and does not follow redirects. A baseline URL must return a 2xx response. A candidate URL must match that status, or any 2xx if the baseline was a file. Keep samples within 1 MiB. Use endpoints you control and remove secrets.

| Flag | Behavior |
| --- | --- |
| `--pin POINTER` | Require an exact string, boolean or numeric value outside arrays. Repeat for more fields. `/order/total` selects a nested value. Use `~1` for a slash and `~0` for a tilde inside a name. |
| `--format FORMAT` | `text` by default. Use `markdown` for PRs or `json` for tools. The second example above deliberately exits 4. |

Existing fields and types are checked. Extra fields and unpinned value changes are allowed. [Array, null and privacy rules](../examples/api/README.md#what-the-check-proves). For two **receipts**, use [dv compare](#dv-compare).

### dv capture

`dv capture [--pin POINTER]... [--out FILE] SOURCE`

```sh
dv capture --pin /total --out - examples/api/before.json
dv capture --pin /total --out api.yaml http://localhost:3000/checkout
dv doctor --checks api.yaml
dv verify --checks api.yaml
```

The first line previews a file check. The remaining commands require your GET endpoint. Supply one reusable file path or URL. Capture rejects stdin and URLs with embedded credentials, queries or fragments. `--pin` follows `diff`. `--out` defaults to `deployvouch.checks.yaml`, refuses to overwrite a file and accepts `-` for stdout. Capture records field names, types, pin hashes and the input location. Review these before committing. Capture **once** from a known-good version. Run `verify` after changes.

## Configuration and jobs

### dv init

`dv init [--url URL | --file PATH] [--project NAME] [--environment NAME] [--service NAME] [--write] [--out FILE]`

```sh
dv init --file dist/release.json
dv init --url https://checkout.example/release.json --project shop --environment staging --service checkout --write --out release.yaml
```

Generates a check for the JSON field `sha` against `${GIT_SHA}`. Use `capture` for a response of another shape. Substitute your own URL above.

| Flag | Behavior |
| --- | --- |
| `--url URL` | Generate a version endpoint check. Uses HTTP 200, a five-second timeout and a two-second latency budget. |
| `--file PATH` | Generate a release file check. Without either input, look for `dist/release.json`, `build/release.json` or `release.json`. |
| `--project`, `--environment`, `--service` | Labels default to `app`, `local` and `web`. |
| `--write`, `--out FILE` | Print a preview by default. `--write` creates the named file or `deployvouch.checks.yaml` exclusively. |

### dv doctor

```sh
dv doctor
dv doctor --checks release.yaml
```

Reads `deployvouch.checks.yaml` or `--checks FILE`. Checks configuration, variable expansion, evidence paths, required tools and signing setup without running the probes. A missing build artifact can be expected before a build. Doctor cannot establish connectivity, permissions or the behavior of a command.

### dv verify

`dv verify [--checks FILE] [--service NAME] [--receipts DIR] [--summary FILE] [--format FORMAT] [--since DURATION | --started-at TIME] [--replay]`

```sh
dv verify --checks release.yaml --service checkout --summary result.md
dv verify --checks release.yaml --format json > result.json
(cd examples/rollout && dv verify --replay --checks checks.yaml --receipts -)
```

The first two examples require your release file, intended `GIT_SHA` and running endpoint. The last runs the recorded [18-workload example](../examples/rollout/README.md) offline. Verification executes the probes in your checks file, including any shell commands. Review it first.

| Flag | Behavior |
| --- | --- |
| `--checks FILE` | Defaults to `deployvouch.checks.yaml`. See [all nine check types](checks.md). |
| `--service NAME` | Run matching checks plus global checks. An unknown service is an error. |
| `--receipts DIR` | Save individual receipts under `.deployvouch/receipts` by default. `--receipts -` disables writing them. |
| `--summary FILE` | Write a Markdown summary. A valid signature means the saved receipt was read back and checked against the signing key’s public key. Keep detailed diagnostics private. |
| `--format FORMAT` | `text` by default. `json` emits a machine-readable summary on stdout. |
| `--started-at TIME` | Job start in RFC 3339, for example `2026-12-14T12:00:00Z`. Overrides `DEPLOYVOUCH_STARTED_AT`. Needed for freshness checks unless using `--since`. |
| `--since DURATION` | Use a positive lookback such as `15m` or `1h30m`. Takes precedence over a timestamp. A wide window can accept an older result. |
| `--replay` | Required for a historical fleet check. Cannot be combined with `--service`. The outcome says `replay_passed` or `replay_failed`. |

### dv run

`dv run [--checks FILE] [--service NAME] [--receipts DIR] [--summary FILE] -- COMMAND [ARG...]`

```sh
dv run --checks build.yaml --summary build-result.md -- npm run build
```

**Executes the supplied command** in the current directory. Use this only in a project with a trusted build script and matching [build check](workflows.md#check-a-build). Pass arguments after `--`. Shell syntax needs an explicit shell. Start time is automatic. The four flags above work as for `verify`. A failed command skips probes and returns 5. A successful command with failed checks returns 4. Replay and JSON output are available in `verify` only.

Use separate, protected verification when the job or its author is untrusted. [What the wrapper can protect](../README.md#what-it-can-and-cant-protect-against).

## Infrastructure

### dv scan

Run Checkov and Trivy on a local directory of Terraform source, Kubernetes manifests or Dockerfiles. Use a Docker host you trust. Docker downloads the pinned images on first use. Each scanner gets a read-only mount of the selected directory, no network access and temporary scratch space. Select only the files you intend to share with the scanners. Neither a cloud account nor a live cluster is needed.

```sh
dv scan ./infra
dv scan --format json ./infra > scan.json
dv scan --receipts .deployvouch/receipts ./infra
```

Standalone scans save a receipt only when you give `--receipts DIR`. Set `DEPLOYVOUCH_SIGNING_KEY` through your secret manager to sign it. Verify it using `dv receipt verify` with the trusted public key. The receipt records the two reports and their decision. It makes no claim about what code went live and stays out of deployment usage counts.

The default is `--format text`. JSON contains tool versions, check counts, rule IDs, locations and a decision. Keep reports private because paths and resource names may be sensitive. Exit 0 allows the change, 1 means the scan could not complete, 2 blocks a high or critical Trivy finding and 3 requests review. Checkov failures and skips, and medium or unknown Trivy findings, require review. Low Trivy findings are informational. Checkov runs without cloud enrichment, so it may lack severity labels.

Use a prepared checkout with required Terraform modules available locally. Resolve reported load or parse errors and rerun. A scan requires both tools to report checks. A clean result covers only the files and rules the tools understood. This command checks configuration. Keep separate dependency, container vulnerability and live deployment checks.

To include both reports in a plan decision, run `dv gate --plan plan.json --scan ./infra`. A standalone scan uses fixed defaults. The gate also applies explicit per-rule policy overrides and waivers. The gate records a digest of each normalized report with the plan. Source snippets and changing timestamps stay out of the digest. The directory and plan must come from the same checkout.

### dv gate

Review a saved Terraform or OpenTofu plan, or compare Kubernetes resources before applying them. The gate makes a decision. It never applies the proposed change. These repository fixtures require no cloud or cluster access.

```sh
dv gate --plan testdata/risky-plan.json --receipts -
dv gate --plan testdata/unknown-plan.json --receipts -
dv gate --manifests site/public/example-k8s.yaml --live site/public/example-k8s-live.yaml --receipts -
```

Expect exit codes **2, 3, 3** respectively with the default policy. Run the commands separately. A missing last-applied annotation limits what a saved cluster snapshot can reveal. For real inputs see [reviewing infrastructure](workflows.md#review-infrastructure-offline) and [gate policy](../README.md#the-gate).

| Input flag | Behavior |
| --- | --- |
| `--plan FILE` | Use JSON from `terraform show -json tfplan` or the equivalent OpenTofu command. Treat it as sensitive. Choose either a plan or manifests. |
| `--plan-name NAME` | Override the plan name recorded in the receipt. |
| `--manifests PATH` | Proposed Kubernetes YAML or JSON. Repeat for multiple files or directories. `-` reads stdin. Without `--live`, expect cluster access through `kubectl`. |
| `--previous PATH` | Repeat for manifests from the prior release. Removed objects count as deletions. |
| `--live FILE` | Use saved current objects in place of a cluster read. A snapshot may be stale. |
| `--context CTX`, `--namespace NS` | Select a kubectl context and default namespace for resources that omit one. |
| `--server-side`, `--field-manager NAME` | Match server-side apply semantics and field ownership. Use against the cluster, without `--live` or `--previous`. May perform server dry-runs. |
| `--sarif FILE` | Include scanner results. Repeat once per SARIF file. Supply the results produced by your scanners. |
| `--scan DIR` | Run both pinned scanners on one directory with Docker. Works with a plan or manifests. See [dv scan](#dv-scan). |
| `--policy FILE` | Use your policy, default `deployvouch.yaml`. The default path can be absent. A specified alternate path must exist. |
| `--policy-ref REF` | Read the policy from a trusted Git ref such as `origin/main`. Fetch that ref first. See [protected CI policy](pipelines.md). |

| Output or approval flag | Behavior |
| --- | --- |
| `--format FORMAT` | `text` by default, also `markdown`, `md` or `json`. |
| `--report FILE` | Also write a Markdown report. |
| `--outputs FILE` | Append `decision`, `plan_sha256` and `approval_digest` as key-value lines. |
| `--receipts DIR` | Default `.deployvouch/receipts`. Use `-` to skip. |
| `--approve-as NAME` | Record the reviewer's decision for this exact review-level input. Use only after actual approval in a protected process. Denied changes cannot be approved this way. |
| `--write-approval FILE` | With `--approve-as`, save an accepted approval as dotenv data. |
| `--approved-by NAME`, `--approved-plan DIGEST` | Supply an earlier approval as a pair. Use `approval_digest`. This binds the plan and any SARIF inputs together. |

An approver name is a label. Your CI or review process must authenticate the reviewer and guard the approval values. [Approval example and rules](../README.md#the-gate).

### dv rules

```sh
dv rules
```

Lists rule IDs, default severities and titles. Tune them in a reviewed [policy file](../examples/deployvouch.yaml). [Provider coverage](coverage.md) explains which settings the gate examines.

### dv agent-check

```sh
dv agent-check --dir . --command 'terraform apply'
```

This inspects the quoted command without executing the apply. Expect exit 2 for the unsaved plan. `--dir` sets its working directory. `--policy FILE` selects a trusted policy outside agent control. `--policy-ref REF` chooses a protected revision. Evaluating a saved plan or Kubernetes change can require local tools and cluster access.

Without `--command` the CLI reads a Claude Code hook event from stdin. The decision is in the hook JSON for a block or review. An allowed or unrelated command can produce no output. A handled hook can exit 0 even when its JSON denies the command. In direct mode, 0 means allowed or outside scope, 2 means deny, 3 means ask. See the [plugin instructions](../claude-plugin/README.md) and [scope limits](../README.md#ai-coding-agents).

### dv coverage

```sh
terraform providers schema -json > schema.json
dv coverage --schema schema.json --versions "aws 6.75.0" > coverage.md
```

Maintainer utility. Run in an initialized Terraform project with the providers available. `--schema FILE` reads the provider schema. Optional `--versions TEXT` labels the report, so substitute the actual versions. Send the output to a fresh path for review.

## Signing

### dv keygen

`dv keygen` generates an Ed25519 pair and prints **both the secret and public values** to stdout. Only run it privately. Use [the signing workflow](workflows.md#sign-and-check-a-receipt). Keep the secret out of shell history, recordings, commits and CI logs.

### dv receipt show

```sh
dv receipt show "$RECEIPT"
```

Set `RECEIPT` to one receipt file. This decodes the statement for inspection without authenticating it. It can include private probe details.

When signing, the CLI checks the saved file against the exact statement it just produced. If you set both key variables, their public keys must match before a wrapped job starts. A recipient should still check the file with a trusted public key from a separate channel. The signature ties the statement to the key. The outcome field records whether the checks passed.

### dv receipt verify

```sh
dv receipt verify --public-key "$DEPLOYVOUCH_PUBLIC_KEY" "$RECEIPT"
dv receipt verify .deployvouch/receipts/*.json
```

Accepts one or more receipt paths. Uses `--public-key KEY`, then `DEPLOYVOUCH_PUBLIC_KEY`, then the key derived from `DEPLOYVOUCH_SIGNING_KEY` if available. Prefer a public key obtained independently. With no key the result is `UNVERIFIED` and exit 1. An unsigned receipt cannot pass signature verification. A signed failure can have a valid signature. Read the recorded outcome too.

## Reports

Report commands read saved receipts. They never rerun checks. These examples use `BEFORE` and `AFTER` for two receipt file paths. [Make a pair locally](workflows.md#review-two-runs).

| Shared flag | Behavior |
| --- | --- |
| `--project NAME`, `--environment NAME`, `--owner NAME`, `--service NAME` | Filter whole reports. A match on one service keeps the entire report. |
| `--public-key KEY` | Require valid signatures from this key. Defaults to `DEPLOYVOUCH_PUBLIC_KEY`. Without it, treat unsigned and unverified results accordingly. |
| `--format FORMAT` | `text`, `json`, `markdown`, `csv` or `html`. Only `notify` takes `slack` or `teams`. |

`history`, `dashboard` and `export` accept zero or more files and directories, defaulting to `.deployvouch/receipts`. Directory scans look one level deep for `gate-*.json`, `verify-*.json` and `run-*.json`. Files must be regular files of at most 32 MiB. Exact duplicates count once. No matching receipts is an error.

### dv usage

Count this month's checks without uploading receipts. Reporting is off by default. Start with a local preview. Use a separate directory for each kind of work.

```sh
dv usage
dv usage --source trial --format json ./practice-receipts
dv usage --source project ./project-receipts
```

If you have permission to contribute usage statistics, add `--share` to send the selected records once. You can leave it out permanently. Your checks and their exit codes work the same either way.

```sh
dv usage --source project --share ./project-receipts
```

| Option | Effect |
| --- | --- |
| `--source project` | Work on your own project. Use only with permission. |
| `--source trial` | Experiments, sample projects and testing by friends or family. |
| `--source internal` | DeployVouch maintainer runs, release testing or first-party use. |
| `--format text` or `--format json` | Show counts without names or receipt identifiers. |
| `--public-key KEY` | Require every selected receipt to verify with this public key. Defaults to `DEPLOYVOUCH_PUBLIC_KEY`. |
| `--share` | Send once to https://deployvouch.com/api/cli-usage. Requires an explicit source. |

The default folder is `.deployvouch/receipts`. Give specific files or directories to narrow the selection. Only current UTC month `verify` and `run` receipts count. Gates, historical replays and demo files in the directory do not count. Manually running checks in a practice project produces ordinary receipts, so label those runs as trials. A mismatch means a check failed. A command failure means the wrapped command itself failed. CI takes precedence over agent labels. Local runs can include scripts.

**What leaves the device.** Each report contains the source category and a monthly installation token. Each run includes a separate retry token, UTC day, command kind, outcome and channel (local, CI or agent). No raw receipt, user or project name, email, command arguments, check details, URL, paths or credentials are sent. The network provider can see connection metadata such as the sender's IP address. The usage table stores the listed fields and tokens. Treat this as pseudonymous reporting.

The first explicit submission generates a random key in `deployvouch/usage-random-key` under your user configuration directory. It stays local. Tokens change every UTC month. The same installation can safely retry the same receipts after an interrupted upload. Each token counts once, under the first accepted source. Moving a receipt to another installation can count it again. Ephemeral CI runners may each create their own key.

Set `DO_NOT_TRACK=1` or `DEPLOYVOUCH_NO_TELEMETRY=1` to block even explicit sharing. A preview never creates a key or makes a network request. A failed upload returns exit 1 only for `dv usage`. Keep this optional step outside your deployment gate.

### dv history

```sh
dv history
dv history --project shop --environment staging --service checkout receipts/
```

Lists matching results as text by default. Check the outcome and signature columns separately.

### dv compare

```sh
dv compare "$BEFORE" "$AFTER"
```

Supply two distinct files, older first. Match project, environment, kind, services and replay status. Text is the default and includes the transition. Timings require matching check definitions. Alternate formats export both reports. An exit of 0 means the comparison ran, even when the result shows a regression.

### dv dashboard

```sh
dv dashboard > team.html
dv dashboard --owner platform receipts-a/ receipts-b/ > platform.html
```

Generates local HTML by default. Open the resulting file in a browser. Review labels before sharing.

### dv export

```sh
dv export > audit.json
dv export --format csv > audit.csv
dv export --format markdown > review.md
```

Default output is JSON. Keep original receipts alongside these unsigned summaries for authentication.

### dv notify

```sh
dv notify --format slack "$AFTER" > slack.json
dv notify --format teams "$BEFORE" "$AFTER" > teams.json
```

Produces a JSON payload on stdout. The default is Slack. With two files the same pairing rules apply as for `compare`. Delivering the payload is a separate action in your own integration.

## Environment variables

| Name | Use |
| --- | --- |
| `DEPLOYVOUCH_SIGNING_KEY` | Private signing key for new gate, run and verify receipts. Unset means unsigned. |
| `DO_NOT_TRACK`, `DEPLOYVOUCH_NO_TELEMETRY` | Any nonempty value prevents `dv usage --share`. |
| `DEPLOYVOUCH_PUBLIC_KEY` | Trusted verification key for receipt and report commands. Doctor checks that configured keys agree. |
| `DEPLOYVOUCH_ACTOR` | Actor label such as `agent:release-bot`. CI context can also provide identity and commit metadata. |
| `DEPLOYVOUCH_STARTED_AT` | Default RFC 3339 job start for `verify`. |
| `DEPLOYVOUCH_POLICY_REF` | Default policy ref for the gate. |
| `DEPLOYVOUCH_APPROVED_BY`, `DEPLOYVOUCH_APPROVED_PLAN` | Prior approval pair for the gate. Protect both. |
| `DEPLOYVOUCH_GITHUB_TOKEN` | Credential for GitHub comment checks. See [token selection](checks.md#github_comment). |
| `GIT_SHA`, `API_URL` and other `${NAME}` references | Values supplied by you for generated or handwritten checks. Each checks file determines what it needs. |
| `DEPLOYVOUCH_VERSION`, `DEPLOYVOUCH_INSTALL_DIR` | Version and destination overrides for the [install script](../scripts/install.sh). |

GitHub Actions and GitLab CI provide additional job metadata. Their integration options are documented in [the action](../action.yml) and [GitLab guide](gitlab.md). Rename obsolete `SHIPWITNESS_` settings to `DEPLOYVOUCH_` before running the CLI.

## Exit codes

| Code | Meaning | What to do |
| --- | --- | --- |
| 0 | Requested operation succeeded | Check the reported outcome for demos, reports, hooks and signature checks. |
| 1 | Input, configuration, key, tooling or output error | Resolve the error and retry. No verified outcome can be inferred. |
| 2 | Gate or direct agent check denied the change | Fix the finding. |
| 3 | Human review required | Review the exact inputs and use your protected approval process. |
| 4 | API mismatch, failed verification or failed replay | Inspect failed paths or probes. For `run` the command itself exited 0. |
| 5 | Wrapped command failed or could not start | Check its own output and recorded exit code. The probes were skipped. |

[Diagnose common failures](troubleshooting.md) · [Handbook](README.md)
