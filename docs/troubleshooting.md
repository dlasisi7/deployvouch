# Troubleshooting DeployVouch

[Handbook](README.md) · [Quickstart](quickstart.md) · [Command reference](cli.md) · [Checks YAML](checks.md)

## I cannot run a role example

| Symptom | What to do |
| --- | --- |
| `dv demo list` is unknown, or it runs the old deployment demo | Run `command -v dv`, `dv version` and `dv help`. [Upgrade to v0.11.0 or later](../README.md#install) or [build this checkout](quickstart.md#use-the-matching-cli) and try `./bin/dv demo list`. |
| An export fails | Choose a single name such as `aws` and a new directory under an existing parent. Use `dv demo aws --out second-review`. Keep your first copy. |
| My pasted block stops after the first test | The first input intentionally fails. Run the two checks separately. Use `dv demo ROLE` for a single command that expects both results. |
| My saved gate example gets a different result | Confirm the current directory, sample files and policy. A local `deployvouch.yaml` can change a gate decision. Use a fresh export to compare with the default policy. |
| `EVIDENCE_FILE` is missing | Set it for every invocation. Run from the exported directory. See [shell and PowerShell examples](roles.md#my-first-terminal-session). |
| The signature passes but the release still failed | The receipt is authentic for the supplied key. [Read the recorded outcome](operations.md#audit) before proceeding. |

## Start with the exit code

Run `echo "$?"` in a POSIX shell immediately after the failing command. In CI, read the step's exit code. Piping a command through a formatter can hide its status. For a simple report use redirection, such as `dv verify --format json > result.json`.

| Exit | Meaning | Next step |
| --- | --- | --- |
| 0 | Operation completed | For `compare`, `history`, `receipt verify` and hooks, inspect the actual outcome or decision. |
| 1 | Could not complete the requested operation | Check paths, version, flags, keys and permissions. |
| 2 | Denied | Inspect the finding and change the proposal. |
| 3 | Review required | Review the exact plan, scans and policy with an authorized reviewer. |
| 4 | Mismatch or failed check | Read the failing path or probe. Rerun it against the same expectation after fixing the cause. |
| 5 | Wrapped job failed | Read the original command's exit code and stderr. The verification probes were skipped. |

## The command is missing

```sh
command -v dv
dv version
dv help
```

- **Command not found** — With a Go installation the executable can be named `deployvouch`. Try `deployvouch version` or follow [the build instructions](quickstart.md#use-the-matching-cli).
- **Unknown command diff or capture** — Use a build from the checkout containing these commands. From the repository root, compare `./bin/dv version` with `dv version`. A shell alias or earlier installation may take precedence.
- **A flag became a file name** — Put flags before all inputs. Use `dv diff --pin /total before.json after.json`. For `run`, pass wrapper flags before `--`.
- **A file already exists** — `capture` and `init --write` protect existing files. Preview with `dv capture --out - SOURCE` or `dv init`, then choose a new `--out` path.

## The API comparison surprised me

| Symptom | What to check |
| --- | --- |
| A price or discount changed and the check passed | A number is still a number. Use `--pin /total` for a known order, or a [JSON assertion](checks.md#json-assertions) for a range. |
| A new field passed | Extra fields are allowed. To prohibit a particular field, use `exists: false` in a YAML assertion. |
| A changing ID keeps failing | Check the pin list. Keep only values that are fixed for the same input. |
| An array field is optional | The baseline may contain items without it. Choose a representative sample or explicitly require the field in the contract. |
| A pin cannot be created | Use a JSON Pointer to a scalar outside an array. For list entries, use paths like `items[*].price` in YAML. |
| Invalid JSON or missing output | Use one UTF-8 JSON value with unique object keys. Keep it within 1 MiB. Check that an endpoint returned JSON rather than a login page. |
| The browser file will not open in a messaging app | Save the HTML and open it directly in a recent browser with WebAssembly and gzip decompression support. For mobile previews that block scripts, use the CLI or the web checker in a supported site build. |
| The downloaded YAML fails on first use | Set `API_URL` to a reachable direct GET endpoint. The browser export expects 200. For a file, regenerate with `dv capture --out local.yaml response.json`. |

## Verification failed

Run `dv doctor --checks FILE` using the same directory and variables as your verifier. Then run `dv verify --checks FILE` if the probes are trusted to run again. Do **not** repeat a real deployment just to repeat the check.

- **Doctor passed but verify failed** — Doctor checks setup. Verify makes requests, reads evidence and runs configured commands. Check endpoint reachability, permissions and the actual response.
- **Variable missing** — Supply `GIT_SHA`, `API_URL` or whichever variable the checks file references. Quote a YAML heredoc delimiter in shell scripts to keep literal `${NAME}` placeholders. Keep secrets out of logs.
- **200 with the wrong SHA** — Check short versus full revisions, traffic routing, cached responses and rollout progress. Confirm that the expected commit came from the intended build.
- **Timeout or latency failure** — Check routing and service logs. A timeout leaves the result unknown. `timeout` bounds the request and `max_latency` sets the performance target. Add retries only for known rollout delays.
- **Missing start time** — Use the real job start with `dv verify --started-at 2026-12-14T12:00:00Z`, substituting your own timestamp. `--since 10m` is a relative window. `run` records its own start.
- **Missing file or old artifact** — Check the working directory and whether this runner received the build artifact. A file inside another runner or container needs to be made available to verification.
- **Unknown service** — Match the `service` label exactly. Global checks still run. Even unselected checks must load.
- **Cluster or cloud check failed** — Check the selected context, namespace, account, region, project and read permissions. Treat access failures as unknown state. [Scope by check type](checks.md#where-checks-run).
- **Fleet evidence rejected** — Check environment names, digests, observation time, replica counts and whether all services are present. Only historical evidence should use `--replay`. [Fleet requirements](checks.md#fleet).

## An approval or agent check failed

- **Review after a prior approval** — Compare the exact plan and SARIF inputs. The `approval_digest` covers scanner inputs too. A changed input needs a new review.
- **Deny persists** — Review-level approvals cannot override a deny. Correct the change or follow your policy review process.
- **Policy ref missing** — Fetch the trusted base ref in CI and use a repository-relative policy path. [Pipeline setup](pipelines.md).
- **Agent hook exits 0** — Read the hook's decision JSON. Use [direct mode](cli.md#dv-agent-check) for a shell exit code. An unrelated coding command may be outside the hook's scope.

## Receipts and history

| Symptom | What to do |
| --- | --- |
| `unsigned` | The signer had no private signing key. Configure it only in a trusted verifier, then run a new verification. |
| `UNVERIFIED` | Supply a public key obtained independently. [Signing instructions](workflows.md#sign-and-check-a-receipt). |
| Signature fails | Check the key source and original receipt bytes. Recover the original artifact and investigate any modification. |
| Signature OK on a failed check | The signer recorded a failure. Inspect the outcome separately. |
| No receipts found | Check the directory and filters. `--receipts -` skips writing. `diff` alone produces a report. Use `capture` followed by `verify` for a receipt. |
| Cannot compare | Use two distinct matching receipt files, older first. For JSON samples use `diff`. For a replay, both files must be replay results. |
| No timing delta | Compare runs with identical check definitions and use text output. |

When reporting an issue include the CLI version, operating system, sanitized command, exit code and a minimal synthetic example. Keep raw plans, state, customer responses, private keys, access tokens and detailed receipts private.
