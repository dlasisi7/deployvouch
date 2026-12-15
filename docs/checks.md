# Writing verification checks

[Handbook](README.md) · [Command reference](cli.md) · [Recipes](workflows.md) · [Troubleshooting](troubleshooting.md)

Write the result you expect in `deployvouch.checks.yaml`. Use `dv verify` to check it now, or `dv run -- COMMAND` to run a job and then check it. The separate `deployvouch.yaml` file configures the [infrastructure gate](../README.md#the-gate).

## Where checks run

The CLI runs on your computer or CI runner. It uses that environment's files, network and credentials. You choose which observations matter. It does not automatically inventory a cloud account or save a before-state.

| Check | What it reads | What must be available |
| --- | --- | --- |
| [file](#file) | File or directory on the runner | Read access |
| [http](#http) | A selected endpoint on any provider, including localhost | Network access and any required headers |
| [command](#command) | Exit code and output of a shell probe | `sh`, your tools and any credentials they use |
| [github_comment](#github_comment) | PR conversation and review bodies | Repository, pull request and access to the GitHub API |
| [aws_resource](#aws_resource) | One AWS Cloud Control resource | AWS CLI and an identity with read permissions for that resource |
| [gcp_resource](#gcp_resource) | One gcloud describe result | Google Cloud CLI and authorized project access |
| [k8s_resource](#k8s_resource) | A named object in a selected cluster | `kubectl`, context, namespace and read access |
| [terraform_applied](#terraform_applied) | Plan versus recorded state | Two local JSON files, or Terraform with access to the state backend |
| [fleet](#fleet) | Intended workload manifest and collected snapshot | Two JSON files from trusted sources |

Terraform plan rules also cover Azure. To verify a live Azure service, use an endpoint, a Kubernetes object where applicable, or your own reviewed read-only CLI probe via `command`. See [provider coverage](coverage.md). For a question about API compatibility, start with [two responses](../examples/api/README.md).

## Choose which checks run

Try this complete file from the repository root. Save it as `checkout.yaml`. The other examples on this page are also complete, separate YAML documents. Replace illustrative endpoints, IDs and labels with your own before any live checks.

```yaml
project: shop
environment: local
owner: payments
checks:
  - name: Checkout still applies the discount
    service: checkout
    file:
      path: examples/api/fixed.json
      json:
        - { path: total, equals: 90 }
        - { path: "items[*].price", min: 0 }
```

```sh
dv doctor --checks checkout.yaml
dv verify --checks checkout.yaml --service checkout --receipts -
```

Expect a pass. Change the path to `examples/api/broken.json` to see the first failed expectation. Each check takes exactly one check type and can have these common fields.

| Field | How to use it |
| --- | --- |
| `name` | Describe the outcome. Defaults to a numbered label. |
| `service` | Optional service label. Omit for a global check. `--service checkout` also runs global checks. The entire file must load successfully. |
| `retry` | Use `{ attempts: 3, interval: 5s }` for delayed results. Attempts include the first try. Defaults are one attempt and a five-second interval. A retry can repeat a command. |

Top-level `project`, `environment`, `owner` and check-level `service` labels use 1–80 characters. Start with an ASCII letter or digit, then use letters, digits, `_`, `.` or `-`. Keep labels public-safe because they appear in reports. Use one YAML document with a nonempty `checks` list. Files resolve from the current working directory.

### Variables and credentials

Use `${NAME}` in supported paths, URLs, headers and expected strings. `$$` escapes a dollar sign in expanded fields. Set values before loading the file. Inside `command.run` the shell handles expansion. Use a trusted value for the expected commit. Reading that value from the endpoint under test would always match.

Starting with v0.12.0, the CLI removes `DEPLOYVOUCH_SIGNING_KEY` from the environment before expanding configuration or starting child processes. The signer retains the private key in memory. Keep the key out of other environment variables, command arguments and files accessible to jobs.

A top-level `withhold: [API_TOKEN]` removes those variables from the wrapped job's environment. DeployVouch also withholds GitHub comment tokens and `DEPLOYVOUCH_` settings except `DEPLOYVOUCH_ACTOR`, `DEPLOYVOUCH_POLICY_REF` and `DEPLOYVOUCH_STARTED_AT`. Verification probes can still use their credentials. A same-user process is a weak isolation boundary. Use a separate protected runner and trusted checks file for untrusted work.

## JSON assertions

`file`, `http` and `command` use `json`. Resource checks use `expect`. Each is a list of assertions. Each assertion has a `path` and one or more tests. Use typed YAML values. `90` and `"90"` are different.

| Path | Meaning |
| --- | --- |
| `.` | Whole JSON document |
| `order.total` | Nested field |
| `items[0].price` | First item's price |
| `items[*].price` | Every item must have a matching price |
| `items[any].available` | At least one must match |
| `services[name=web].ready` | Every selected service named web must match |

A path that reaches nothing fails unless the assertion explicitly expects absence. Quote paths with square brackets in inline YAML. These are DeployVouch paths. API pins use JSON Pointer syntax such as `/order/total`.

| Test | Example |
| --- | --- |
| `equals`, `not_equals` | `{ path: status, equals: ready }` or `{ path: errors, equals: [] }` |
| `exists` | `{ path: debug, exists: false }`. Use absence by itself. A present null is different from an absent field. |
| `contains` | `{ path: tags, contains: public }` matches a string substring or an array element. |
| `matches` | `{ path: sha, matches: "^[0-9a-f]{7,40}$" }` uses a Go regular expression. |
| `min`, `max` | `{ path: elapsed_ms, min: 0, max: 500 }` uses inclusive bounds and requires a number. |

### JSON contracts

Use `dv capture --out - examples/api/before.json` to generate the structure. A `contract` on `http` or `file` checks field types across a whole sample. Explicit `json` assertions can add business rules.

```yaml
checks:
  - name: The checkout client can display this order
    file:
      path: examples/api/fixed.json
      contract:
        type: object
        fields:
          order: { type: string }
          total: { type: number }
          discount: { type: number, optional: true, nullable: true }
          items:
            type: array
            allow_empty: false
            items:
              type: object
              fields:
                price: { type: number }
      json:
        - { path: total, equals: 90 }
```

`type` accepts `object`, `array`, `string`, `number`, `boolean` or `"null"`. `fields` describes object members. Extra members are allowed. `optional` permits a missing field and `nullable` permits an explicit null. `items` applies to every element. Set `allow_empty: true` when an array with item rules may be empty. Use `dv capture --pin /total` with a source to generate `pin_sha256` for a stable scalar outside arrays. A hash can reveal a guessable value. Never use it to conceal a secret. [How sample inference works](../examples/api/README.md#what-the-check-proves).

## file

```yaml
checks:
  - name: The build wrote a nonempty bundle
    file:
      path: dist/app.js
      min_bytes: 1024
      newer_than_start: true
```

Use `path` for a file or directory. `min_bytes` defaults to 1. Set `must_not_be_empty: false` to allow an empty file when no positive minimum is required. An empty directory fails. Directories use total bytes and the newest file modification time. `newer_than_start` requires the start recorded by `run` or supplied with `verify --started-at` or `--since`. Use a file for `json` or `contract`.

## http

```yaml
project: shop
environment: staging
withhold: [API_TOKEN]
checks:
  - name: Customers receive the intended revision
    service: checkout
    retry: { attempts: 3, interval: 2s }
    http:
      url: https://checkout.example/release.json
      method: GET
      headers:
        Authorization: "Bearer ${API_TOKEN}"
      status: 200
      timeout: 5s
      max_latency: 1s
      json:
        - { path: sha, equals: "${GIT_SHA}" }
```

Use your own trusted URL before supplying a token. Omit `headers` and `withhold` for a public endpoint. The default method is GET, status 200 and timeout 15 seconds. Requests carry no body. Use `body_contains` to require text. `max_latency` covers the request and body read per attempt. Keep checked bodies within 1 MiB. With `contract`, use GET, a 2xx status and a direct URL. Contract checks reject redirects. Ordinary HTTP checks can follow redirects. A single measurement describes this request only.

## command

```yaml
checks:
  - name: The smoke run produced every expected record
    command:
      run: printf '3\n'
      exit_code: 0
      number_min: 3
      number_max: 3
      timeout: 5s
```

This example uses a fixed output to demonstrate the syntax. Substitute a trusted read-only query or script. `run` executes through `sh -c` with the verifier's permissions. `exit_code` defaults to 0 and `timeout` to 60 seconds. `stdout_contains` checks text, `stdout_matches` uses a Go regular expression, and `number_min` and `number_max` test the first trimmed output line. For structured output use `json`. Error messages can include command output. Keep sensitive data out of logs.

## github_comment

```yaml
checks:
  - name: The reviewer posted on this PR
    github_comment:
      repo: example/shop
      pull_request: "42"
      author: "review-bot[bot]"
      body_contains: "Review complete"
      since_start: true
      token_env: DEPLOYVOUCH_GITHUB_TOKEN
```

Reads issue comments and submitted reviews. It does not post. `api` defaults to `GITHUB_API_URL` or `https://api.github.com`, `repo` to `GITHUB_REPOSITORY` and `pull_request` to the CI event when available. `author` is the exact login. `since_start` defaults to true and requires a job start. The CLI reads the token from the variable named by `token_env`, default `DEPLOYVOUCH_GITHUB_TOKEN`. Use only an API host you trust. Verifying that a post exists says nothing about the quality of the review.

## aws_resource

```yaml
checks:
  - name: The uploads bucket blocks public ACLs
    aws_resource:
      type: AWS::S3::Bucket
      id: shop-uploads-example
      region: us-east-1
      profile: staging-read
      expect:
        - { path: PublicAccessBlockConfiguration.BlockPublicAcls, equals: true }
      timeout: 30s
```

Runs `aws cloudcontrol get-resource` with the specified `type` and `id`. Use the Cloud Control identifier for that type. `region` and `profile` otherwise follow the AWS CLI environment. Check the account selected by those credentials. `expect` reads returned resource properties. Omit it for an existence check. Set `absent: true` separately to check removal. The default timeout is 60 seconds. A permissions error cannot establish absence.

## gcp_resource

```yaml
checks:
  - name: Backups are enabled
    gcp_resource:
      describe: sql instances describe shop-db
      project: shop-staging
      expect:
        - { path: settings.backupConfiguration.enabled, equals: true }
      timeout: 30s
```

Provide the arguments after `gcloud` for a read-only `describe`. The CLI adds JSON output, quiet mode and the selected `project`. Include location flags when required. Use `expect` for returned fields or `absent: true` for removal. The default timeout is 60 seconds. Check the active identity and project before relying on the result. The repository tests use recorded gcloud responses.

## k8s_resource

```yaml
checks:
  - name: Web is serving the requested image
    retry: { attempts: 6, interval: 10s }
    k8s_resource:
      kind: deployment
      name: web
      namespace: shop
      context: staging
      rolled_out: true
      expect:
        - { path: "spec.template.spec.containers[name=web].image", equals: "${WEB_IMAGE}" }
      timeout: 30s
```

Reads the named object via `kubectl`. Optionally supply `kubeconfig`. Select `context` and `namespace` explicitly to avoid testing a different environment. `rolled_out` checks controller progress for Deployments, StatefulSets and DaemonSets. Pair it with an image assertion to detect a healthy old rollout. Use a separate HTTP check to verify routing. Use `absent: true` for a removed resource. Default timeout is 60 seconds per read.

## terraform_applied

```yaml
checks:
  - name: The approved plan matches recorded state
    terraform_applied:
      plan: plan.json
      state: state.json
      sha256: "${PLAN_SHA256}"
```

Use JSON from `terraform show -json tfplan` for `plan`. After the job, collect `state` with `terraform show -json` **without** a plan argument. Alternatively use `dir: .` in place of `state` to let the CLI run Terraform in the indicated directory. Reading a backend may require credentials. The default subprocess timeout is five minutes. Treat both files as sensitive.

Set `sha256` from the trusted gate's `plan_sha256` output. An `approval_digest` can include scanner results, making it unsuitable here. The check compares known values on creation and changed attributes on updates. `presence_only: true` skips value comparison. Add a resource or HTTP probe for current live behavior.

## fleet

```yaml
project: shop
environment: staging
checks:
  - name: All intended replicas are healthy
    fleet:
      expected: intended.json
      observed: snapshot.json
      max_age: 90s
```

A fleet check must be global. Supply distinct regular JSON files up to 8 MiB each. Both need the same `environment` label and exactly the same nonempty set of services.

- [Expected manifest](../examples/rollout/manifest.json) — Each service has `image`, `previous` and `replicas` of at least one. Image IDs use `sha256:` followed by 64 lowercase hex digits.
- [Observed snapshot](../examples/rollout/snapshot.json) — Set `observed_at` to the collector's RFC 3339 time. Each service has `image`, `running`, `healthy`, `pending` and `draining`. Require the intended image, target running and healthy counts and zero pending or draining replicas.
- **Live evidence** — Use a positive `max_age`. Read from a separate trusted collector. A stale or future timestamp fails. The CLI compares supplied inventories and cannot establish the collector's integrity.
- **Recorded evidence** — Set `replay: true` only for historical fixtures. [Run the included example](../examples/rollout/README.md) with `dv verify --replay`. This skips the live freshness requirement. Never treat a replay as a check of the current system.

[Handbook](README.md) · [All flags](cli.md) · [Resolve a failure](troubleshooting.md)
