# Use DeployVouch in your pipeline

[Handbook](README.md) · [API checks for pull requests](workflows.md#add-a-pipeline-step) · [Verify a running service](outcomes.md) · [Command reference](cli.md)

DeployVouch is one program and one step. Wherever your pipeline runs Terraform, add the gate between the plan and the apply. For Kubernetes YAML, see [Kubernetes YAML](#kubernetes-yaml).

```sh
terraform plan -out=tfplan
terraform show -json tfplan > plan.json
deployvouch gate --plan plan.json
```

The gate exits with a code your pipeline already understands:

| Exit | Decision | What the pipeline should do |
|---|---|---|
| 0 | allow | carry on to the apply |
| 3 | needs review | stop, or wait for a person to approve |
| 2 | blocked | stop |
| 1 | the plan couldn't be read | stop |

That is the whole contract, so it works in any CI. The sections below show it in the common ones, with the extras each one supports, such as a comment on the pull request. OpenTofu works the same with `tofu`.

- [Getting the program](#getting-the-program)
- [GitHub Actions](#github-actions)
- [GitLab CI](#gitlab-ci), including [shared templates and CI/CD components](#gitlab-shared-templates-and-cicd-components)
- [Many modules or stacks in one repository](#many-modules-or-stacks-in-one-repository)
- [Kubernetes YAML](#kubernetes-yaml)
- [Jenkins](#jenkins), [Azure DevOps](#azure-devops), [Bitbucket Pipelines](#bitbucket-pipelines), [CircleCI](#circleci)
- [Atlantis, Digger and Terrateam](integrations.md)
- [Any other CI](#any-other-ci)

## Getting the program

Pick whichever suits the runner:

- **Install script:** `curl -fsSL https://deployvouch.com/install.sh | sh`, or with `wget -qO-` where there is no curl. It checks the download's checksum. Pin a version with `DEPLOYVOUCH_VERSION=0.12.2`, which CI should always do.
- **Container image:** `ghcr.io/dlasisi7/deployvouch:v0.12.2`, which also has `kubectl`, `git`, `curl` and `jq`. Use it as the job image, or copy the program into your own image with `COPY --from=ghcr.io/dlasisi7/deployvouch:v0.10.0 /usr/local/bin/deployvouch /usr/local/bin/`.
- **Homebrew or a download:** `brew install dlasisi7/tap/deployvouch`, or a binary from the [releases](https://github.com/dlasisi7/deployvouch/releases).

## GitHub Actions

Use the action after your plan. It installs DeployVouch, gates the plan, writes the report to the job summary, and on a pull request posts it as a comment that it updates on each push. A blocked plan, or one that needs review, fails the step.

```yaml
name: terraform
on: pull_request

permissions:
  contents: read
  pull-requests: write

jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/setup-terraform@v3
        with: { terraform_wrapper: false }
      - run: terraform init -input=false
      - run: terraform plan -input=false -out=tfplan
      - run: terraform show -json tfplan > plan.json
      - uses: dlasisi7/deployvouch@v0.12.2
        with:
          command: gate
          plan: plan.json
```

To read the policy from the target branch, so a pull request can't waive its own findings, fetch it and set `policy-ref: origin/${{ github.base_ref }}`. For approvals before apply and a check that the apply really happened, see [examples/github-workflow.yml](../examples/github-workflow.yml).

## GitLab CI

Include the template and add one job after your plan. A blocked plan fails the job, a plan that needs review passes with a warning, and with a token the report goes on the merge request.

```yaml
include:
  - remote: https://raw.githubusercontent.com/dlasisi7/deployvouch/v0.12.2/ci/gitlab/deployvouch.gitlab-ci.yml

deployvouch:
  extends: .deployvouch-gate
  stage: test
  needs: [plan]
```

[gitlab.md](gitlab.md) has a full plan, gate and apply pipeline, the merge request comment, and every setting.

### GitLab shared templates and CI/CD components

Most teams keep their CI in one shared project rather than in every repository. Either way works.

**A shared templates project.** Copy [ci/gitlab/deployvouch.gitlab-ci.yml](../ci/gitlab/deployvouch.gitlab-ci.yml) into it, for example as `templates/deployvouch.yml`, and include it from each repository. Your runners then never need to reach GitHub:

```yaml
include:
  - project: platform/ci-templates
    ref: main
    file: templates/deployvouch.yml

deployvouch:
  extends: .deployvouch-gate
  stage: test
  needs: [plan]
```

**A CI/CD component.** Copy [ci/gitlab/component/templates/deployvouch.yml](../ci/gitlab/component/templates/deployvouch.yml) into the `templates/` folder of a components project in your GitLab, tag a release, and include it with inputs:

```yaml
include:
  - component: $CI_SERVER_FQDN/platform/ci-components/deployvouch@1.0.0
    inputs:
      stage: test
      needs: [plan]
      policy-ref: $CI_MERGE_REQUEST_TARGET_BRANCH_NAME
```

The component takes `job-name`, `stage`, `needs`, `plan`, `manifests`, `previous`, `namespace`, `kube-context`, `policy`, `policy-ref`, `comment` and `version`.

**Your own Terraform template.** If your team already has a shared Terraform job, add the gate to its script after the plan instead. A plan that needs review then passes with a warning, and the report and receipts are kept:

```yaml
.terraform-plan:
  script:
    - terraform init -input=false
    - terraform plan -input=false -out=tfplan
    - terraform show -json tfplan > plan.json
    - wget -qO- https://deployvouch.com/install.sh | DEPLOYVOUCH_VERSION=0.12.2 DEPLOYVOUCH_INSTALL_DIR=$CI_PROJECT_DIR/.bin sh
    - $CI_PROJECT_DIR/.bin/deployvouch gate --plan plan.json --report gate-report.md
  allow_failure:
    exit_codes: [3]
  artifacts:
    when: always
    paths: [tfplan, plan.json, gate-report.md, .deployvouch/]
```

## Many modules or stacks in one repository

Gate each module's plan the way you plan it: one plan, one gate.

**GitHub Actions**, with a matrix over the folders:

```yaml
jobs:
  plan:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        dir: [network, database, app]
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/setup-terraform@v3
        with: { terraform_wrapper: false }
      - run: |
          terraform -chdir=${{ matrix.dir }} init -input=false
          terraform -chdir=${{ matrix.dir }} plan -input=false -out=tfplan
          terraform -chdir=${{ matrix.dir }} show -json tfplan > ${{ matrix.dir }}/plan.json
      - uses: dlasisi7/deployvouch@v0.12.2
        with:
          command: gate
          plan: ${{ matrix.dir }}/plan.json
          artifact-suffix: -${{ matrix.dir }}
```

Each folder gets its own comment on the pull request.

**GitLab CI**, with `parallel:matrix`:

```yaml
plan:
  stage: plan
  image: { name: hashicorp/terraform:1.9, entrypoint: [""] }
  parallel:
    matrix:
      - DIR: [network, database, app]
  script:
    - terraform -chdir=$DIR init -input=false
    - terraform -chdir=$DIR plan -input=false -out=tfplan
    - terraform -chdir=$DIR show -json tfplan > $DIR/plan.json
  artifacts:
    paths: [$DIR/tfplan, $DIR/plan.json]

deployvouch:
  extends: .deployvouch-gate
  stage: test
  parallel:
    matrix:
      - DIR: [network, database, app]
  needs: [plan]
  variables:
    DEPLOYVOUCH_PLAN: $DIR/plan.json
```

**Terragrunt**, in one job, planning and gating every module below the current folder. The job ends with the worst result: blocked, then a plan that couldn't be read, then needs review:

```sh
worst=0
rank() { case "$1" in 2) echo 3 ;; 1) echo 2 ;; 3) echo 1 ;; *) echo 0 ;; esac; }
for hcl in $(find . -mindepth 2 -name terragrunt.hcl -not -path '*/.terragrunt-cache/*' | sort); do
  dir=$(dirname "$hcl")
  if (cd "$dir" && terragrunt plan -input=false -out=tfplan && terragrunt show -json tfplan > plan.json); then
    deployvouch gate --plan "$dir/plan.json" --plan-name "$dir"; c=$?
  else
    c=1
  fi
  [ "$(rank "$c")" -gt "$(rank "$worst")" ] && worst=$c
done
exit $worst
```

## Kubernetes YAML

The same gate reads Kubernetes YAML before `kubectl apply`, Kustomize or `helm upgrade`. It compares the YAML with what the cluster runs, so the job needs `kubectl` access to the cluster; the container image includes `kubectl`.

```yaml
# GitHub Actions, after a step that sets up kubectl access
- uses: dlasisi7/deployvouch@v0.12.2
  with:
    command: gate
    manifests: k8s/
```

```yaml
# GitLab CI, with the GitLab agent for Kubernetes
deployvouch:
  extends: .deployvouch-gate
  stage: test
  variables:
    DEPLOYVOUCH_MANIFESTS: k8s/
    DEPLOYVOUCH_KUBE_CONTEXT: platform/agent-config:prod
```

For Helm, render the chart and the last release and pass both: `helm template shop ./chart -f prod.yaml --skip-tests > new.yaml`, `helm get manifest shop > old.yaml`, then `deployvouch gate --manifests new.yaml --previous old.yaml`. More in the [README](../README.md#kubernetes-yaml).

## Jenkins

```groovy
stage('Plan') {
  steps {
    sh 'terraform init -input=false && terraform plan -input=false -out=tfplan'
    sh 'terraform show -json tfplan > plan.json'
  }
}
stage('Gate') {
  steps {
    sh 'curl -fsSL https://deployvouch.com/install.sh | DEPLOYVOUCH_VERSION=0.12.2 DEPLOYVOUCH_INSTALL_DIR=$WORKSPACE/bin sh'
    sh '$WORKSPACE/bin/deployvouch gate --plan plan.json --report gate-report.md'
  }
  post {
    always { archiveArtifacts artifacts: 'gate-report.md, .deployvouch/**', allowEmptyArchive: true }
  }
}
```

A non-zero exit fails the stage. To pause for a person on "needs review" instead, run the gate with `returnStatus: true` and call `input` when it returns 3.

## Azure DevOps

```yaml
steps:
  - script: |
      terraform init -input=false
      terraform plan -input=false -out=tfplan
      terraform show -json tfplan > plan.json
    displayName: Plan
  - script: |
      curl -fsSL https://deployvouch.com/install.sh | DEPLOYVOUCH_VERSION=0.12.2 DEPLOYVOUCH_INSTALL_DIR=$(Agent.TempDirectory)/bin sh
      $(Agent.TempDirectory)/bin/deployvouch gate --plan plan.json --report $(Build.ArtifactStagingDirectory)/gate-report.md
    displayName: DeployVouch gate
  - publish: $(Build.ArtifactStagingDirectory)
    artifact: deployvouch
    condition: always()
```

## Bitbucket Pipelines

```yaml
pipelines:
  pull-requests:
    '**':
      - step:
          name: Plan and gate
          image: hashicorp/terraform:1.9
          script:
            - terraform init -input=false
            - terraform plan -input=false -out=tfplan
            - terraform show -json tfplan > plan.json
            - wget -qO- https://deployvouch.com/install.sh | DEPLOYVOUCH_VERSION=0.12.2 DEPLOYVOUCH_INSTALL_DIR=/usr/local/bin sh
            - deployvouch gate --plan plan.json --report gate-report.md
          artifacts:
            - gate-report.md
```

## CircleCI

```yaml
version: 2.1
jobs:
  plan:
    docker:
      - image: hashicorp/terraform:1.9
    steps:
      - checkout
      - run: terraform init -input=false
      - run: terraform plan -input=false -out=tfplan
      - run: terraform show -json tfplan > plan.json
      - run: wget -qO- https://deployvouch.com/install.sh | DEPLOYVOUCH_VERSION=0.12.2 DEPLOYVOUCH_INSTALL_DIR=/usr/local/bin sh
      - run: deployvouch gate --plan plan.json --report gate-report.md
      - store_artifacts:
          path: gate-report.md
workflows:
  terraform:
    jobs: [plan]
```

## Any other CI

Buildkite, Drone, Woodpecker, TeamCity, Spacelift hooks, a cron job: run the three lines from the top of this page in the job that plans, and let the exit code decide. Or run the container with the plan mounted, as your own user so it can write its receipts next to the plan:

```sh
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/work" ghcr.io/dlasisi7/deployvouch:v0.12.2 gate --plan plan.json
```

Useful flags in any CI:

- `--report gate-report.md` writes the report as Markdown, to attach or post wherever your CI shows things.
- `--format json` prints the result for other tools to read.
- `--outputs FILE` appends `decision=` and `plan_sha256=` lines for later steps.
- `--policy-ref origin/main` reads the policy from the target branch, so a change can't waive its own findings.
- `DEPLOYVOUCH_SIGNING_KEY` signs the receipts in `.deployvouch/receipts`; keep them as artifacts.

What has been run: the GitHub Action's gate step and the GitLab template's script, in this repository's CI and against a real cluster, and the Bitbucket and CircleCI commands (install with wget, plan, gate) inside the `hashicorp/terraform` image. The rest (the matrix and component setups, Jenkins, Azure DevOps and the Terragrunt loop) is written from each tool's documentation and has not been run on that tool yet. If one doesn't work as written, please [open an issue](https://github.com/dlasisi7/deployvouch/issues/new/choose).
