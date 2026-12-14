# Find your first check

[Handbook](README.md) · [Browser guide](browser.md) · [Command reference](cli.md) · [Troubleshooting](troubleshooting.md)

**Have a minute and no test environment?** Open `DeployVouch-Practice.html` or choose **Try it by role** on a site built from this checkout. Pick a question, inspect the sample and decide what to do when the first check fails. You can finish the exercise without a terminal. Each ZIP includes the same inputs and a written walkthrough.

**Using the CLI?** [Build this checkout](quickstart.md#use-the-matching-cli) if your version lacks `dv demo list`. Try a command in the middle column. No cloud login, cluster, project or deployment is needed.

| What do you need to know? | Try it | Use your own evidence |
| --- | --- | --- |
| DevOps · Did the pipeline package the right commit? | `dv demo devops` | [Compare the artifact and the live service](operations.md#devops) |
| AWS · Did resizing a database expose it? | `dv demo aws` | [Inspect the plan and identify the resource](cloud.md#aws) |
| Azure · Did a storage change make exports public? | `dv demo azure` | [Review access and verify a service](cloud.md#azure) |
| Google Cloud · Will a database still have backups? | `dv demo gcp` | [Check the instance in the intended project](cloud.md#google-cloud) |
| Platform · Does the new Kubernetes image gain privileges? | `dv demo kubernetes` | [Compare manifests and check rollout](cloud.md#kubernetes) |
| SRE and support · Is search slow even though it works? | `dv demo sre` | [Check the measured window](operations.md#reliability) |
| Security · Does a reader policy grant too much? | `dv demo security` | [Review policy scope and scanner results](cloud.md#security-review) |
| QA · Was the discount actually applied? | `dv demo qa` | [Turn a business rule into a test](operations.md#quality-assurance) |
| Analytics · Did every order arrive exactly once? | `dv demo data` | [Reconcile a batch](operations.md#data) |
| Systems and database admins · Can we restore the backup? | `dv demo backup` | [Check a restore report](operations.md#backup-and-recovery) |
| Automation · Did the agent review the latest revision? | `dv demo agents` | [Verify the review target](operations.md#agents) |
| Release leads · Can we announce the update? | `dv demo release` | [Read the rollout evidence](operations.md#release-decisions) |
| Audit · Can a valid signature accompany a failed release? | `dv demo audit` | [Check the signer and the outcome](operations.md#audit) |
| Developers · Will an API change break a client? | `dv demo api` | [Compare real responses](quickstart.md) |

## My first terminal session

```sh
dv demo list
dv help cloud
dv demo cloud
dv help devops
dv demo devops --out checkout-practice
cd checkout-practice
```

`dv demo cloud` runs the three provider examples. To keep one, use a single name such as `dv demo azure --out storage-practice`. Choose a **new directory** each time. An export includes `README.md` and the files it uses. If you downloaded the ZIP instead, open the extracted directory containing `README.md`.

In `checkout-practice`, run each line individually. The first test is meant to fail. A shell or CI job configured to stop on errors will stop there.

```sh
EVIDENCE_FILE=before.json dv verify --checks checks.yaml --receipts -
EVIDENCE_FILE=after.json dv verify --checks checks.yaml --receipts -
```

The first file describes a package with the wrong revision. Expect exit 4. The second identifies the intended revision. Expect exit 0. To try your own failure, change `build-42` in a copy of `after.json` and run the second line with that filename.

In PowerShell, set the variable before each command and read `$LASTEXITCODE` afterwards.

```powershell
$env:EVIDENCE_FILE = "before.json"
dv verify --checks checks.yaml --receipts -
$LASTEXITCODE
$env:EVIDENCE_FILE = "after.json"
dv verify --checks checks.yaml --receipts -
$LASTEXITCODE
```

## What did that prove?

| Question | What to use | What a pass establishes |
| --- | --- | --- |
| Should this change proceed under our policy? | `dv gate` | The supplied proposal passed the configured rules. Review uncovered types and unknown values. |
| Did the expected result happen? | `dv verify` | The selected observations met the configured assertions when checked. |
| Did an API contract change? | `dv diff` | The candidate preserves the baseline structure and any pinned values. |
| Can I trust the source of a report? | `dv receipt verify` | The signature matches the supplied key. Establish trust in the key separately and read the recorded decision. |

An overall `dv demo` exit of 0 means the lesson reproduced both expected results. The embedded data is synthetic. A [historical replay](../examples/rollout/README.md) answers a different question about a saved snapshot. For current results, collect fresh evidence for the intended service, revision, account and time window.

## I need a decision from another team

Ask for the intended revision, the environment, when the evidence was collected, what was checked and what failed. For example, “Checkout r38 has three healthy replicas and one old replica still draining. Please recheck that count and the public endpoint before we announce the release.” A [Markdown summary or signed receipt](workflows.md#sign-and-check-a-receipt) can travel with the ticket. Share only the information your recipient should see.
