# Using the gate with Atlantis, Digger and Terrateam

These tools already plan on every pull request. DeployVouch adds one step after the plan: read the plan as JSON and gate it. A blocked plan fails the step, so the tool stops before anyone can apply it.

For GitHub Actions use the action in the [README](../README.md#github-actions), and for GitLab CI see [gitlab.md](gitlab.md).

These setups are written from each tool's documentation in December 2026. They have not been run on a live server of each tool yet. If one doesn't work as written, please [open an issue](https://github.com/dlasisi7/deployvouch/issues/new/choose).

## Get deployvouch onto the runner

The step runs where the tool runs Terraform, so the `deployvouch` program has to be there:

- In a container image you build, copy it from the DeployVouch image:
  ```dockerfile
  COPY --from=ghcr.io/dlasisi7/deployvouch:latest /usr/local/bin/deployvouch /usr/local/bin/deployvouch
  ```
- On a runner that can download, install it before the step: `curl -fsSL https://deployvouch.com/install.sh | sh`. Pin a version with `DEPLOYVOUCH_VERSION=0.9.0`.

## What a review means here

The gate exits 2 for blocked and 3 for needs review. The steps below capture the exit code in a way that works whether or not the shell stops on the first error, and let a review through, so the plan still finishes and the findings appear in the pull request for the person who approves the apply. Only a blocked plan fails the step. To make a review fail too, drop the `[ "$code" -eq 3 ]` part.

## Atlantis

Add a workflow to the server's `repos.yaml`. After the plan, write it as JSON to `$SHOWFILE`, the path Atlantis keeps for that file, and gate it. `ATLANTIS_TERRAFORM_VERSION` picks the same Terraform binary Atlantis used for the plan:

```yaml
workflows:
  deployvouch:
    plan:
      steps:
        - init
        - plan
        - run: |
            terraform${ATLANTIS_TERRAFORM_VERSION} show -json "$PLANFILE" > "$SHOWFILE"
            code=0
            deployvouch gate --plan "$SHOWFILE" --receipts - --format markdown || code=$?
            [ "$code" -eq 3 ] && exit 0
            exit $code
```

Point projects at it in the repository's `atlantis.yaml`, which needs `allowed_overrides: [workflow]` for that repository on the server:

```yaml
version: 3
projects:
  - dir: infra
    workflow: deployvouch
```

The step's output, the gate's report, appears in the Atlantis comment on the pull request. A step that exits non-zero stops the workflow, so a blocked plan can't be applied.

## Digger

In `digger.yml`, add a workflow that gates after the plan. Digger writes the plan to `$DIGGER_PLANFILE`, and appends whatever a step writes to `$DIGGER_OUT` to its pull request comment:

```yaml
workflows:
  deployvouch:
    plan:
      steps:
        - init
        - plan
        - run: |
            terraform show -json "$DIGGER_PLANFILE" > deployvouch-plan.json
            code=0
            deployvouch gate --plan deployvouch-plan.json --receipts - --format markdown > deployvouch-report.md || code=$?
            cat deployvouch-report.md >> "$DIGGER_OUT"
            [ "$code" -eq 3 ] && exit 0
            exit $code

projects:
  - name: infra
    dir: infra
    workflow: deployvouch
```

Digger's runner is usually a GitHub Actions job, so install DeployVouch with a step before Digger's own: `- run: curl -fsSL https://deployvouch.com/install.sh | sh`.

## Terrateam (now Stategraph)

Terrateam's documentation now lives at stategraph.com, and the configuration file is `.stategraph/config.yml` (Terrateam used `.terrateam/config.yml`). The plan file is in `$TERRATEAM_PLAN_FILE`. Add a `run` step after `plan` in a workflow, and set `tag_query` to the directories it should cover:

```yaml
workflows:
  - tag_query: "dir:infra"
    plan:
      - type: init
      - type: plan
      - type: run
        cmd:
          - sh
          - -c
          - |
            terraform show -json "$TERRATEAM_PLAN_FILE" > deployvouch-plan.json
            code=0
            deployvouch gate --plan deployvouch-plan.json --receipts - --format markdown || code=$?
            [ "$code" -eq 3 ] && exit 0
            exit $code
```

A failed step stops the workflow and the error is posted on the pull request.

## Receipts

The steps above pass `--receipts -`, which writes no receipt, because these runners throw away their working directory. To keep receipts, point `--receipts` at a directory your tool uploads or keeps, and set `DEPLOYVOUCH_SIGNING_KEY` on the runner to sign them.
