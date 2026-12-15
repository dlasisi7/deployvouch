# Know what actually shipped

[Handbook](README.md) · [Command reference](cli.md) · [Check types](checks.md) · [Sign a receipt](workflows.md#sign-and-check-a-receipt)

This guide uses DeployVouch v0.10.0 or later. Build from a trusted checkout with Go 1.26.12 or later.

```sh
go build -o ./bin/dv ./cmd/deployvouch
export PATH="$PWD/bin:$PATH"
dv demo
```

The demo starts a local HTTP server, detects a stale version behind HTTP 200, switches the fixture, checks again and verifies two signatures. It uses an ephemeral key. No account, cloud credentials or deployment are required.

## Check your first project

In the application repository, substitute the real version endpoint. It should return JSON such as `{"sha":"7a89b98"}`. Use the exact same revision format in your trusted build.

```sh
export GIT_SHA="$(git rev-parse HEAD)"
dv init --url https://checkout.example/release.json --project shop --environment staging --service checkout
# Review the preview before creating the file.
dv init --url https://checkout.example/release.json --project shop --environment staging --service checkout --write
dv doctor
dv verify --service checkout --summary result.md
```

Use HEAD only when it is the revision intended for deployment. CI should supply its protected revision instead. Verify will fail on a different SHA even when the endpoint returns 200. Generated HTTP checks have a five-second timeout and a two-second response budget. Adjust the latter to your customer objective. Timing includes fetching the body, up to one MiB, and reports the final attempt separately from the retry count.

For static output, `dv init --file dist/release.json` checks a local JSON artifact. With neither flag the preview looks for dist, build or root release.json. A file check only proves the contents at that path. Add an HTTP check to prove what customers receive. `--write` refuses to overwrite files. `doctor` checks configuration, paths, relevant tools and keys without running probes. It cannot validate permissions, connectivity or the behavior of scripts.

Use short public labels for `project`, `environment`, `owner` and each check’s `service`. The service filter retains global checks and rejects unknown services. The entire config must load, including variable expansion. Omit the filter to verify every service. See the [multi-service rollout](../examples/rollout/README.md).

## Keep evidence private and share the result

Generate a signing pair once with `dv keygen` in a private terminal. It prints both keys. Store the private value as `DEPLOYVOUCH_SIGNING_KEY` in the isolated verification job only. Distribute `DEPLOYVOUCH_PUBLIC_KEY` independently. Do not give the deploying agent or untrusted jobs either control over expected values or access to signing secrets.

```sh
dv verify --format json --summary result.md > result.json
dv receipt verify --public-key "${DEPLOYVOUCH_PUBLIC_KEY:?}" "$RECEIPT"
dv history --project shop --environment staging --service checkout
dv compare "$BEFORE" "$AFTER"
dv dashboard --owner platform receipts-a/ receipts-b/ > team.html
dv export --format csv receipts-a/ receipts-b/ > audit.csv
dv export --format json receipts-a/ receipts-b/ > audit.json
```

Provide receipt files or directories from existing CI artifacts. Directories are scanned one level for standard names. The default is `.deployvouch/receipts`. Exact file duplicates count once. Filters select entire reports. Compare two individual files in chronological order. Timing deltas require matching check definitions. A deployment can recover even when the check set changed, so inspect hashes before drawing conclusions.

History commands require valid signatures when the public key environment variable or flag is supplied. Without it, the dashboard distinguishes unsigned and unverified receipts. Keep the original envelope to authenticate a claim. Markdown, JSON, CSV and HTML are unsigned summaries. The audit exports include receipt and subject hashes for cross-reference. They omit raw commands, account details, URLs and probe messages. Review labels before sharing. Keep the original receipts and stderr private. No export establishes regulatory compliance by itself.

## CI and agents

The composite GitHub action adds a job summary for `verify` and `run` with a matching CLI. Older pins keep their existing behavior. Provide the expected commit to the verifier as `GIT_SHA`. The GitLab template includes `.deployvouch-verify` for trusted runners with the matching `deployvouch` binary. Extend it after deployment. Keep summary artifacts on failures. The existing gate stays independent.

For automation, require the process exit code **and** JSON outcome. Status 0 with `verified` means these checks passed. Exit 4 means expected outcomes were not established. Exit 5 means the wrapped job failed. Exit 1 indicates an error such as bad configuration or failure to persist evidence. Treat absent output as inconclusive. Configure the intended target independently and keep the checks outside agent control. See the [agent instructions](../claude-plugin/skills/verify-release/SKILL.md).

## Team notifications

`dv notify --format slack "$BEFORE" "$AFTER"` and `dv notify --format teams "$AFTER"` produce webhook payloads on stdout. The first form includes a transition. The second describes one result. Use an existing protected CI job to deliver them when a check fails or recovers. Only send to a team-approved webhook, with shell tracing disabled.

```sh
set -eu
: "${DEPLOYVOUCH_PUBLIC_KEY:?trusted signing key required}"
dv notify --format slack "$BEFORE" "$AFTER" > notice.json
curl --fail --silent --show-error --max-time 10 --header 'Content-Type: application/json' \
  --data-binary @notice.json "${SLACK_WEBHOOK_URL:?}"
```

Choose `teams` and a Teams workflow accepting an Adaptive Card envelope for Teams. No CLI report command sends data. The [pilot guide](pilot.md) describes measuring adoption without CLI telemetry.
