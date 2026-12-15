# Check an API change before you merge

[First check](../../docs/quickstart.md) · [All commands](../../docs/cli.md) · [Write expectations](../../docs/checks.md) · [Troubleshooting](../../docs/troubleshooting.md)

The checkout page expects a numeric price and a total of 90 after a discount. A backend change starts sending the price as text and the total as 100. Both requests still return HTTP 200.

[Install DeployVouch v0.11.0 or later](../../README.md#install). To build from the repository root, run `go build -o ./bin/dv ./cmd/deployvouch` and `export PATH="$PWD/bin:$PATH"`. The packaged example also works with the standalone binary. Check for `diff` and `capture` in `dv help` if you have an older installation.

## Try it with no server

```sh
dv demo api
cd examples/api
dv diff --pin /total before.json broken.json
```

The demo starts a temporary loopback endpoint. The file comparison needs no network access. It exits 4 and identifies both changes.

```text
FAIL · Response contract changed
  - /items/0/price expected number, got string (line 6)
  - /total changed from the pinned value (line 3)
```

Line numbers refer to the changed response. For a missing field, inspect the parent object on the indicated line. In the browser, choose the line to select the value, then use **Back to report** to review the next difference. JSON and Markdown reports omit the editor positions.

Run `dv diff --pin /total before.json fixed.json` to check the fix. It exits 0. The new order ID and extra discount field are allowed.

## Save a check for your own project

Run this in your application directory while the endpoint returns a known-good response. Replace the example URL and pin with your own.

```sh
dv capture --pin /total http://localhost:3000/checkout
dv doctor
# Change your code, then call the same endpoint again.
dv verify
```

Capture makes a GET request and creates `deployvouch.checks.yaml` with the expected HTTP status, field names, types and any pins. It refuses to overwrite existing files. Use `--out api.yaml` for another file, or `--out -` to preview. Use `dv verify --checks api.yaml` for a named file. You can also capture a JSON file and rerun verification after your build rewrites that same path.

For a different environment, set the YAML URL to `${API_URL}` and supply that variable at verification time. Browser exports already use this placeholder and expect HTTP 200. Configure authorization headers through environment references in a reviewed checks file if needed. Capture rejects URLs with embedded credentials, query strings or fragments. Keep credentials out of file names, paths, URLs and shell arguments.

## Use it in a pull request

For one-off comparisons, the first input is the trusted baseline. Pass two saved responses, two GET URLs or one of each. A single dash reads JSON from stdin. Put flags before inputs.

```sh
dv diff --pin /total --format markdown before.json broken.json
dv diff --format json before.json fixed.json
cat fixed.json | dv diff --pin /total before.json -
```

For GitHub Actions with a trusted build of `dv` already on PATH, run this after preparing both JSON fixtures.

```yaml
- name: Check checkout response
  run: dv diff --pin /total --format markdown before.json candidate.json >> "$GITHUB_STEP_SUMMARY"
```

Use an independently reviewed baseline. An automatically regenerated baseline can hide the very regression you want to catch. Keep raw payloads and signing keys out of PR reports. Diff reports show schema paths and types, which can themselves reveal sensitive information if IDs or emails are object keys. Review the fields before sharing. For receipts and optional signing, use `dv capture` and `dv verify` with the [verification guide](../../docs/outcomes.md).

## What the check proves

- Existing fields and their JSON types must match. Extra fields are allowed. Values may change unless pinned. Use repeated `--pin /path` flags to lock selected strings, booleans or numbers outside arrays. JSON Pointer escapes `/` as `~1` and `~` as `~0`.
- A pin stores a SHA-256 fingerprint. A guessed value can be checked against it. Avoid pinning secrets. Numbers compare by exact decimal value, so 90 and 90.0 match. The checker does not infer a formula for calculating discounts.
- Every array element is checked. Fields absent from some sample items become optional. Null observed alongside another type allows both. A field seen only as null expects null. Arrays mixing incompatible non-null types need a more consistent sample.
- A nonempty array must stay nonempty unless you set `allow_empty: true`. An empty sample array tests only that the field stays an array. Use representative data. A single example cannot cover all client behavior.
- Supply one UTF-8 JSON document of at most 1 MiB per input. Duplicate keys fail. Capture supports up to 2,048 rules and 48 levels of nesting. GET requests time out after five seconds and do not follow redirects. Two HTTP inputs also compare their status codes.
- `dv diff` exits 0 on a match, 4 for a mismatch and 1 for an invalid sample or a read error. It shows up to 20 differences. Treat every nonzero exit as a failed check.

## Browser and offline copies

The API section in the website uses the same Go code. Paste two sanitized samples or open files. Click a pin to remove it, choose another from the menu, then copy the report or download the baseline check. Data stays in the tab.

After a local site build, run `node site/offline-api.mjs api-check.html` from the repository root to create one self-contained HTML file. Open it in a modern browser with WebAssembly and gzip decompression support. The file needs no server, account or cloud access. For the browser regression suite, use an existing Playwright installation and run `node site/check-api-browser.mjs` after building the CLI into `bin/dv`. Set `PLAYWRIGHT_MODULE` and `DV` to override those paths.
