# Contributing

Thanks for looking. Fixes, new rules and reports of plans the gate got wrong are all welcome.

## Before you start

For a bug or a missed plan, open an issue first if you can. A small plan snippet that shows the problem is worth more than a long description.

For a new rule or a bigger change, open an issue and say what you want to catch. It saves you writing something that does not fit.

Please report security problems in DeployVouch itself privately, through "Report a vulnerability" on the repository's Security tab, not in a public issue.

## Build and test

You need Go 1.26.12 or newer. Official builds use Go 1.27.5.

```sh
go build ./cmd/deployvouch
gofmt -l .            # must print nothing
go vet ./...
go test -race ./...
```

CI runs the same four commands on every pull request.

When changing a command, update [the reference](docs/cli.md). Each `### dv COMMAND` heading also supplies the offline `dv help COMMAND` text. The [handbook](docs/README.md) links to task guides. Keep all examples that need credentials separate from the local quickstart.

Run `python3 scripts/check-docs.py ./deployvouch` after the build. It requires Python 3.9 or later and a POSIX shell environment. It checks local links, compares flags with the executable and exercises local workflows. `go test ./docs` loads the example checks with the production YAML parser.

### Check the role examples

Keep the sample inputs under `examples/roles`, the labels and decisions in `examples/roles/catalog.yaml` and the [role index](docs/roles.md) in sync. Use synthetic data. Generate the local website asset from the checked-in inputs. The generated JSON and standalone HTML are build products.

```sh
go build -o ./bin/dv ./cmd/deployvouch
go run ./cmd/walkthroughs > site/public/role-examples.json
python3 scripts/check-examples.py ./bin/dv site/public/role-examples.json
node site/offline-practice.mjs DeployVouch-Practice.html
node site/check-practice.mjs DeployVouch-Practice.html
```

The Python check compares each ZIP with the CLI export and runs the reviewed commands against both inputs. The final command needs the existing browsers described below. Verify the wording and the on-screen evidence against the actual files when changing a case. Keep private keys out of signed fixtures.

### Optional offline handbook

The standalone reader is generated from the repository guides. It needs Node.js and an existing copy of Marked 14. The export was tested with Marked 14.1.4. Use `MARKED_MODULE` to point to its `lib/marked.esm.js` if it is outside the project. Only render a trusted checkout. Use a new destination path for every build.

```sh
node site/offline-handbook.mjs DeployVouch-Handbook.html
node site/check-handbook.mjs DeployVouch-Handbook.html
```

The second command tests the offline reader with an existing Playwright installation and Chromium and WebKit. Set `PLAYWRIGHT_MODULE` to the absolute path to its `index.mjs` if needed. These tools are optional for the offline reader. Normal CLI and website builds do not require Marked.

### Try the gate on a plan

```sh
go run ./cmd/deployvouch gate --plan testdata/risky-plan.json --receipts -
```

## How the gate is laid out

- `internal/gate/rules*.go` hold the rules. Each rule is a function that walks the plan's `resource_changes` and returns findings.
- `internal/gate/coverage.go` holds the list of resource types that have a rule written for them. Anything not on it is printed as having no rule of its own.
- `internal/gate/rules_generic.go` holds the by-name rules. They read a setting by what it is called, on every type, and stay out of a type whose own rule already reads that setting (the `owned` table).
- `docs/coverage.md` is generated: `terraform providers schema -json > schema.json`, then `go run ./cmd/deployvouch coverage --schema schema.json --versions "..." > docs/coverage.md`. Rebuild it when a rule changes what is read.
- `internal/gate/*_test.go` hold the tests. `check(t, want, changes...)` runs a plan and fails on any finding that is not in `want`, so quiet cases are tested too.
- `testdata/tf-*` are Terraform configurations planned with the real providers and fake credentials. The JSON next to them is the plan.

## Adding or changing a rule

1. Look the attribute up in the provider's schema (`terraform providers schema -json`) or in a real plan. Do not go from memory. Names, types and which values are computed differ from what the docs suggest more often than you would think.
2. Only flag what the change newly does. Compare `before` and `after`, and treat a replaced resource as new. An open rule that was already there must not be flagged again on an unrelated update.
3. If a value the rule needs is not known until apply, ask for a review with `unknownFinding` instead of passing it. But check first whether the provider leaves that attribute unknown on every create. If it does, a review on every new resource is a false alarm.
4. Write the message for the person reading the pull request: what changes, and what that means. One or two plain sentences.
5. Add tests for both sides: plans that must be flagged, and plans that look similar and must stay quiet.
6. If the rule reads a new resource type, add it to `coverage.go` (or to one of the maps it already reads).
7. Update the rule table in the README, and "What the gate does not read" if you close or find a gap.

A rule that is right nine times in ten is not good enough for a gate. If you cannot tell a risky change from a normal one, make it a notice (`Info`) or leave it out and say so in the README.

## Pull requests

- One change per pull request.
- Keep comments in code short. The reasoning goes in the pull request description.
- Do not put real account ids, credentials or plan output from a real environment in tests or fixtures. Plans can hold secrets.
- By sending a pull request you agree your contribution is licensed under Apache 2.0, the same as the project.

## Verify the release packages

The CI image job inspects both the Dockerfile and the built image. Before publication, the tag workflow runs Trivy on the Linux images and all six release archives. A missing binary, an empty package inventory, an end-of-life base flagged by Trivy, or any reported vulnerability stops publication. Scans need Docker, network access to update the vulnerability database, Bash, jq, tar and unzip.

To repeat the checks locally, build the image and point the archive check at a directory containing the six archives from the same release. Keep the temporary directory private. It holds the extracted files and scanner reports.

```sh
export RUNNER_TEMP="$(mktemp -d)"
docker build -t deployvouch:local .
scripts/check-packages.sh image deployvouch:local
scripts/check-packages.sh archives dist
```

See the [bundled kubectl build](build/kubectl/README.md) for dependency updates.
