# DeployVouch handbook

**[Run your first check](quickstart.md) · [Look up a command](cli.md) · [Write a checks file](checks.md) · [Fix a failed check](troubleshooting.md)**

Start with the question you need to answer. Each guide works on its own. The examples use `dv`, the short name for `deployvouch`.

## I want a walkthrough for my role

[Pick one of 14 practice cases](roles.md) or run `dv demo list`. Each includes sample evidence, the first failure, a recovery and standalone commands. [Use your browser](browser.md#try-it-by-role) to make the decision without a terminal.

| I work on | Read this first |
| --- | --- |
| DevOps and CI/CD | [Build identity and service verification](operations.md#devops) |
| Cloud, platform and security | [AWS, Azure, Google Cloud, Kubernetes and access review](cloud.md) |
| SRE, QA, analytics, automation and recovery | [Verification with a real report](operations.md#replay-a-job-locally) |
| Support, release management and audit | [When to hold a release](operations.md#release-decisions) · [Reading signed results](operations.md#audit) |

## I write application code

| What I want to know | Where to start |
| --- | --- |
| Can I try this without a project or a cloud account? | [Catch two checkout bugs in the terminal](quickstart.md#1-try-the-checkout) or [use the browser](browser.md) |
| Did my endpoint break an existing client? | [Compare two JSON files or GET responses and pin important values](../examples/api/README.md) |
| Can I turn today's working response into a regression check? | [Capture a baseline and check a change](quickstart.md#3-save-a-regression-check) |
| Did my build write the right file? Did my seed job add the expected rows? | [Build, command and database recipes](workflows.md#check-a-build) |
| Can I show this in code review? | [Create a pull request report](workflows.md#share-an-api-change) |
| Can my coding agent run this? | [Give an agent a check and protect the baseline](workflows.md#work-with-a-coding-agent) |

## I ship services

| Task | Guide |
| --- | --- |
| Detect a stale release even when the server returns 200 | [Check a particular commit, endpoint and response time](outcomes.md) |
| Verify one service while keeping shared checks | [Select a service](checks.md#choose-which-checks-run) |
| Check 18 workloads using recorded data | [Replay a rollout, then configure a live snapshot](../examples/rollout/README.md) |
| Check a Terraform or OpenTofu plan, Kubernetes YAML or scanner findings | [Run a safe offline review](workflows.md#review-infrastructure-offline) · [Policy and approvals](../README.md#the-gate) · [Rule coverage](coverage.md) |
| Find out which cloud or cluster is involved | [What each check reads, and which credentials it needs](checks.md#where-checks-run) |
| Guard infrastructure commands in Claude Code | [Install and test the plugin](../claude-plugin/README.md) · [Hook and CLI behavior](cli.md#dv-agent-check) |
| Add CI checks | [Pipeline design](pipelines.md) · [GitHub Actions](../README.md#github-actions) · [GitLab CI](gitlab.md) · [Other integrations](integrations.md) |

## I review results

| Task | Guide |
| --- | --- |
| Find out why a check failed | [Exit codes and suggested fixes](troubleshooting.md) |
| Sign and verify receipts | [Key handling and verification](workflows.md#sign-and-check-a-receipt) |
| Compare runs, create a dashboard, export data or prepare a notification | [Use saved evidence](workflows.md#review-two-runs) |
| Decide what to trust | [Threat model](../README.md#what-it-can-and-cant-protect-against) · [Pilot checklist](pilot.md) · [Benchmark methodology](benchmark.md) |

## Find a command

- [Basics](cli.md#basics) — `help`, `version`, `demo`
- [API responses](cli.md#api-responses) — `diff`, `capture`
- [Configuration and jobs](cli.md#configuration-and-jobs) — `init`, `doctor`, `verify`, `run`
- [Infrastructure](cli.md#infrastructure) — `gate`, `rules`, `agent-check`, `coverage`
- [Signing](cli.md#signing) — `keygen`, `receipt show`, `receipt verify`
- [Reports](cli.md#reports) — `history`, `compare`, `dashboard`, `export`, `notify`
- [Count real runs and mismatches locally](cli.md#dv-usage) — `dv usage` and one-time opt-in sharing
- [Environment variables](cli.md#environment-variables) · [Exit codes](cli.md#exit-codes) · [Installation choices](../README.md#install)

**Version matters.** This handbook follows the source in this checkout. API commands and role examples require v0.11.0 or later. Use v0.12.0 or later for `dv scan`, `dv gate --scan` and `dv usage`. [Install the CLI](../README.md#install) or [try a browser example](https://deployvouch.com/#practice). [Build from this checkout](quickstart.md#use-the-matching-cli) if the installed release lacks them. For a released build, read the docs at the matching Git tag.
