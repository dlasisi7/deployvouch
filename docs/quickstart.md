# First check in five minutes

[Handbook](README.md) · [All commands](cli.md) · [Troubleshooting](troubleshooting.md)

For DevOps, cloud, operations, QA or release review, [choose a role](roles.md) or try `dv demo list` in v0.11.0 or later. This walkthrough covers an API.

The checkout says HTTP 200. The new code sends a price as text and charges 100 for an order that should cost 90. Catch both mistakes, confirm the fix and save a check you can run again. No cloud account, deployment, signing key or application server required.

## Use the matching CLI

[Install DeployVouch v0.11.0 or later](../README.md#install). The demo needs only the CLI. For the file examples below, use a terminal in the root of this repository or follow the export instructions in the next section. Examples use a POSIX shell on macOS or Linux. If you already have `dv`, run `dv version` and `dv help`. Look for `diff` and `capture` for the API guide, or `dv demo list` for the role guides. If the commands you need appear, skip the build. Otherwise, use Go 1.26.12 or later with this checkout. The first build may download Go modules.

```sh
go build -o ./bin/dv ./cmd/deployvouch
export PATH="$PWD/bin:$PATH"
dv version
dv help api
```

The PATH change lasts for this shell. `./bin/dv` always runs this build. For the [released CLI](../README.md#install), `dv demo` is available from v0.10.0. API commands and role examples require v0.11.0 or later.

## 1. Try the checkout

```sh
dv demo api
```

The demo starts a temporary server on your own machine. It makes real GET requests, finds both mistakes and tests the corrected response. The final line about the fix says `JSON contract matched`. The whole demonstration exits 0 when all three stages behave as expected.

## 2. See why a pin matters

These files are included in [examples/api](../examples/api/README.md). If you installed the CLI without the repository, start in a new directory, run `mkdir examples` and then `dv demo api --out examples/api`. Stay in that directory for the rest of this guide. Run each block separately. The first two comparisons intentionally exit 4.

```sh
dv diff examples/api/before.json examples/api/broken.json
```

One issue appears. A numeric price became a string. The total is still a number, so the type check allows it to change. Tell DeployVouch that this particular order must keep its total.

```sh
dv diff --pin /total examples/api/before.json examples/api/broken.json
```

```text
FAIL · Response contract changed
  - /items/0/price expected number, got string (line 6)
  - /total changed from the pinned value (line 3)
Review these paths with the client that consumes them.
```

Now test the corrected response against the **same** baseline.

```sh
dv diff --pin /total examples/api/before.json examples/api/fixed.json
```

Expect `PASS JSON contract matched (6 checks)` and exit 0. The order ID can change and the API can add a field. The pin tests one expected value for this input. Keep your tests for other discounts and calculation rules.

## 3. Save a regression check

Run this block from the repository root in the same shell. It creates a new scratch directory and works only on copies. The named output file makes the example independent of any project configuration.

```sh
work=$(mktemp -d)
cp examples/api/before.json "$work/response.json"
dv capture --pin /total --out "$work/api.yaml" "$work/response.json"
dv doctor --checks "$work/api.yaml"
dv verify --checks "$work/api.yaml" --receipts "$work/results"
```

Expect a successful check. Open `api.yaml` in the scratch directory. It records the input path, expected field types and a fingerprint of the pinned total. Replace the response and keep the check unchanged.

```sh
cp examples/api/broken.json "$work/response.json"
dv verify --checks "$work/api.yaml" --receipts "$work/results"
```

Expect exit 4. Restore the fixed response, then inspect the three receipts.

```sh
cp examples/api/fixed.json "$work/response.json"
dv verify --checks "$work/api.yaml" --receipts "$work/results" --summary "$work/result.md"
dv history "$work/results"
printf 'Open %s/result.md to see the summary.\n' "$work"
```

With default settings the receipts are unsigned. [Sign them in a trusted job](workflows.md#sign-and-check-a-receipt) when other people need to verify who produced them.

## Try it in a browser

Open **Check an API change** in a site build that has it, or open the [standalone HTML checker](../examples/api/README.md#browser-and-offline-copies) if someone shared it with you.

1. Choose **Checkout**, then **Compare responses**. The example starts with `/total` pinned.
2. Remove the pin and compare again. Only the price error remains. Pin `/total` again and try the fixed response.
3. Choose **Use my JSON**. Paste a known-good response on the left and your change on the right. On mobile, the inputs are stacked. Keep secrets and customer data out of examples.
4. Pin only values that must stay fixed for this input. Compare, then use **Copy for PR** to share a summary. Review field names first.
5. To keep the check, download the YAML from the baseline. In your project, set `API_URL` to a GET endpoint you trust, such as `http://localhost:3000/checkout`. The browser export expects HTTP 200. Run `dv doctor` and `dv verify` in the directory with the file.

## Apply it to your work

- **Two saved responses** — `dv diff before.json after.json`. Put the version you trust first.
- **A local GET endpoint** — [Capture and verify your own API](../examples/api/README.md#save-a-check-for-your-own-project).
- **A deployment** — Run `dv demo` to catch a stale commit behind HTTP 200, then [check your real project](outcomes.md#check-your-first-project).
- **A build, agent or pull request** — [Use these recipes](workflows.md). For a command or flag, [open the reference](cli.md).
