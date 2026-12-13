# Using DeployVouch in GitLab CI

Include the template and add one job after your plan. The job reads the plan, fails on a blocked plan, shows a plan that needs review as a warning, and puts the report on the merge request. It gates Kubernetes YAML the same way; see [Kubernetes YAML](#kubernetes-yaml).

```yaml
include:
  - remote: https://raw.githubusercontent.com/dlasisi7/deployvouch/v0.10.0/ci/gitlab/deployvouch.gitlab-ci.yml

deployvouch:
  extends: .deployvouch-gate
  stage: test
  needs: [plan]
```

The job runs in the `ghcr.io/dlasisi7/deployvouch` image and reads `plan.json`, the output of `terraform show -json tfplan`, from the job it needs.

## A full pipeline

Plan on every merge request, gate it, and apply by hand on the default branch only when the gate didn't block:

```yaml
include:
  - remote: https://raw.githubusercontent.com/dlasisi7/deployvouch/v0.10.0/ci/gitlab/deployvouch.gitlab-ci.yml

stages: [plan, check, apply]

# Run on merge requests and on the default branch.
workflow:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH

.terraform:
  image:
    name: hashicorp/terraform:1.9
    entrypoint: [""]

plan:
  extends: .terraform
  stage: plan
  script:
    - terraform init -input=false
    - terraform plan -input=false -out=tfplan
    - terraform show -json tfplan > plan.json
  artifacts:
    paths: [tfplan, plan.json, .terraform.lock.hcl]
    expire_in: 1 week
    # access: developer   # GitLab 16.11+: the plan holds secrets, keep it from Guests

deployvouch:
  extends: .deployvouch-gate
  stage: check
  needs: [plan]
  variables:
    # Read the policy from the target branch, so a merge request can't waive its own findings.
    DEPLOYVOUCH_POLICY_REF: $CI_MERGE_REQUEST_TARGET_BRANCH_NAME

apply:
  extends: .terraform
  stage: apply
  needs: [plan, deployvouch]
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
      when: manual
  script:
    - terraform init -input=false
    - .deployvouch/bin/deployvouch run --checks deployvouch.checks.yaml -- terraform apply -input=false tfplan
```

The gate job leaves the `deployvouch` program in `.deployvouch/bin/`, so the apply job can wrap the real apply with `deployvouch run` without installing anything. With a `terraform_applied` check in `deployvouch.checks.yaml`, an apply that exits 0 without applying the plan fails. See [Proving a job did its work](../README.md#proving-a-job-did-its-work) for the checks.

## Kubernetes YAML

The same job gates Kubernetes YAML before `kubectl apply` or `helm upgrade`. It compares the YAML with what the cluster runs, so the job needs access to the cluster; with the [GitLab agent for Kubernetes](https://docs.gitlab.com/user/clusters/agent/), name the agent's context:

```yaml
deployvouch:
  extends: .deployvouch-gate
  stage: check
  variables:
    DEPLOYVOUCH_MANIFESTS: k8s/
    DEPLOYVOUCH_KUBE_CONTEXT: my-group/agent-config:prod
```

For Helm, render the chart and the last release in an earlier job and pass both:

```yaml
render:
  stage: plan
  image: alpine/helm:3
  script:
    - helm template shop ./chart -f prod.yaml --skip-tests > new.yaml
    - helm get manifest shop > old.yaml
  artifacts:
    paths: [new.yaml, old.yaml]

deployvouch:
  extends: .deployvouch-gate
  stage: check
  needs: [render]
  variables:
    DEPLOYVOUCH_MANIFESTS: new.yaml
    DEPLOYVOUCH_PREVIOUS: old.yaml
```

## What the job does

| The gate says | Exit | The job |
|---|---|---|
| allow | 0 | passes |
| review | 3 | passes with a warning, so the person who starts the apply sees it |
| deny | 2 | fails, and jobs that need it don't run |
| the plan can't be read | 1 | fails |

It also:

- writes the report to the job log, and keeps it with the receipts as an artifact, linked from the merge request as "DeployVouch report"
- passes `DEPLOYVOUCH_DECISION`, `DEPLOYVOUCH_PLAN_SHA256` and `DEPLOYVOUCH_APPROVAL_DIGEST` to later jobs
- posts the report as a merge request comment, and updates that same comment on each run, when `DEPLOYVOUCH_GITLAB_TOKEN` is set

## The merge request comment

GitLab's job token can't comment on merge requests, so the comment needs a token of its own. Create a project access token with the `api` scope and the Reporter role, and add it as a masked CI/CD variable named `DEPLOYVOUCH_GITLAB_TOKEN`. Project access tokens need a paid plan on GitLab.com; on the Free plan, use a personal access token with the `api` scope from a bot account instead.

The job only updates a comment that the token's own user posted, so nobody else can take it over by copying its first line. Without it, the job still runs and says how to turn the comment on.

The comment is posted only in merge request pipelines, the ones that run with `$CI_PIPELINE_SOURCE == "merge_request_event"`.

## Settings

| Variable | Default | |
|---|---|---|
| `DEPLOYVOUCH_PLAN` | `plan.json` | the plan as JSON |
| `DEPLOYVOUCH_MANIFESTS` | empty | Kubernetes YAML to judge instead of a plan: files or directories, separated by spaces |
| `DEPLOYVOUCH_PREVIOUS` | empty | with manifests, the YAML deployed last time, such as `helm get manifest` |
| `DEPLOYVOUCH_NAMESPACE` | empty | with manifests, the namespace for objects that name none |
| `DEPLOYVOUCH_KUBE_CONTEXT` | empty | with manifests, the kubectl context to use, such as a GitLab agent's `path/to/agent-project:agent-name` |
| `DEPLOYVOUCH_POLICY` | `deployvouch.yaml` | the policy file; optional |
| `DEPLOYVOUCH_POLICY_REF` | empty | a branch to read the policy from instead of the working tree |
| `DEPLOYVOUCH_COMMENT` | `true` | set `false` for no merge request comment |
| `DEPLOYVOUCH_GITLAB_TOKEN` | empty | a token that can comment on merge requests |

## Notes

- A saved plan and its JSON hold your variables in plain text, including secrets. Anyone who can download the job's artifacts can read them, so keep them short-lived and, on GitLab 16.11 or later, add `access: developer` to the plan job's `artifacts`.
- In a merge request from a fork, the job reads the policy from the target project, not the fork. If the fork's pipeline can't reach the target project, the job fails rather than read the fork's copy.
- The image runs as a non-root user. GitLab's Docker executor makes the build folder writable for it by default. On a runner that doesn't, the job can't write `.deployvouch/`.
- On a self-managed GitLab that can't reach GitHub, copy `ci/gitlab/deployvouch.gitlab-ci.yml` into your project and include it with `local:` instead.
- This template has been tested by running its script in the image against a stand-in for the GitLab API, not yet on a live GitLab instance. If it doesn't work as written, please [open an issue](https://github.com/dlasisi7/deployvouch/issues/new/choose).
