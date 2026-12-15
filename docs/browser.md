# Try DeployVouch in a browser

[Handbook](README.md) · [First CLI check](quickstart.md) · [Commands](cli.md)

**No environment to test with?** Start with a role, then try the release simulator, API checker or infrastructure examples. All supply their own inputs.

## Try it by role

1. Open `DeployVouch-Practice.html` in a browser or choose [Try it by role](https://deployvouch.com/#practice). The standalone page works offline.
2. Select **Cloud engineering · AWS**. The request is to resize a database. Look at `publicly_accessible` as well as the storage size.
3. Run the example. The first plan is denied. Choose the response that keeps the database private. If you pick the other response, read why exposure remains and try again.
4. Look for **Revised evidence**. The storage increase stays. Public access stays off. Use **Reset example** to show the original or **Next example** for another incident.
5. Open **Run this example in your terminal** to copy the commands. **Download example ZIP** saves only the selected practice files and a README. Extract it before following the commands. On the website **Copy example link** shares this exercise, without your answers.
6. Open **Use my own files** to see which evidence to collect, what to change and the command to run locally. The command runs on your machine only when you choose to execute it.

The practice page displays results generated from synthetic files at build time. The browser never logs into an account or changes a resource. [Replay or change the files with the CLI](roles.md#my-first-terminal-session) to evaluate your edits. For custom inputs in the browser, use the API or plan checker below.

## Check an API change

Choose [Check an API change](https://deployvouch.com/#api-check), or open a shared `DeployVouch-API-Check.html`. If your version of the site lacks this section, [use the CLI from this checkout](quickstart.md#use-the-matching-cli).

| Example | What breaks | What to try |
| --- | --- | --- |
| Checkout | Price changes from a number to text and the total changes from 90 to 100 | Choose **Compare without the pin**. Only the type error remains. Choose **Pin /total and compare** to catch the missing discount again. |
| Search results | The second item sends `name` where the client expects `title` | Confirm the path `/results/1/title`. The first result looks fine, so checking it alone would miss the change. |
| Use my JSON | Your own before and after samples | Keep the inputs comparable. Use saved test responses from the same request and remove secrets. |

1. In either example choose **Try the fixed response**. Inspect which fields were allowed to change. Select **Try my JSON** to start your own check.
2. Paste the trusted response into **Before** and the proposed response into **After**, or use **Open JSON** above each box. Use one valid JSON value per box, up to 1 MiB each.
3. Use **Pin a value** for a stable scalar. A pin checks that exact value. Select the pin again to remove it. Choose **Compare responses** to jump to the report.
4. Select **Line** beside a difference to highlight the changed value in After. **Parent on line** points to the object missing a required key. Choose **Back to report** to return to the same issue.
5. Use **Copy for PR** for a Markdown summary. Inspect field names before sharing. The browser does not post it.
6. Open **Keep this check in your project**. **Download checks** saves a YAML file generated from the trusted Before response. Put it in your project and inspect it before running. Use the [matching CLI](quickstart.md#use-the-matching-cli).

```sh
export API_URL=http://localhost:3000/checkout
dv doctor --checks deployvouch.checks.yaml
dv verify --checks deployvouch.checks.yaml
```

Replace the URL with a reachable GET endpoint that returns the same type of response. The exported check expects HTTP 200. For a file-only workflow use [dv capture](cli.md#dv-capture). Browser drafts live in the tab. Save anything you need before refreshing.

## Investigate a deployment

Open the [release simulator](https://deployvouch.com/#simulate) or **Simulator** in a local site build. All three pipelines exit 0. Read the trace and choose the action below it to test the endpoint. Each failed check shows exit 4 for a different reason.

| Scenario | Evidence | How to recover in the example |
| --- | --- | --- |
| Old release | HTTP 200 returns `4b17fd2`. Blue receives every request. Green has `7a89b98`. | Choose **Route traffic to green**. Clearing a cache leaves the traffic split unchanged. |
| Missing SHA | The service responds with a health flag. The version remains unknown. | Choose **Expose the embedded build SHA**. A status-only check cannot identify the build. |
| Timeout | No upstream responded in five seconds. | Choose **Restore the upstream route**. Check the newly visible old release, then **Route traffic to green**. |

The final verified response serves `7a89b98`. **Reset scenario** lets you try another decision. These decisions only change the simulation. In **Use this check in your project**, replace the sample URL with your release endpoint and supply `GIT_SHA` from a trusted build. This export checks the release SHA. The API checker export checks response compatibility. Both use the default filename, so keep them in separate files and use `--checks FILE` when you need both.

## Review a plan or Kubernetes YAML

Open the [infrastructure playground](https://deployvouch.com/#try). Start with **AWS example**, **GCP and Kubernetes example** or **Kubernetes YAML example** and read the decision and affected resource names.

- **Terraform or OpenTofu** — Choose **Paste my own** or **Open a file**. Supply JSON from `terraform show -json tfplan` or `tofu show -json tfplan`. Raw HCL and binary plans are different formats.
- **Kubernetes** — Supply rendered manifests. Expand the optional current-state box to add matching running objects from an authorized `kubectl get … -o yaml`. Without them the browser evaluates the proposed objects as new. The page does not connect to your cluster.
- **Read the decision** — Choose **Run the check**. Inspect blocked findings, items needing review and types without a dedicated rule. Use the [CLI gate](cli.md#dv-gate) for protected policy, SARIF findings, CI approvals or signed receipts.

Plans and responses are processed in the browser. The website can still request its assets and count visits and simulator events. Prefer synthetic data. For sensitive material, keep verification inside your own trusted environment.

## Use the command guide

Choose [Docs](https://deployvouch.com/#docs) on the website. Pick a task such as **Compare two responses** or **Verify an outcome**. Review the example and expand **Options and usage notes** when available. Copying text does not run any command. Substitute your own paths and URLs. The same reference is available in a terminal with `dv help diff` or `dv help verify`.

If someone shared `DeployVouch-Handbook.html`, open it directly in your browser. Use the search box or press `/` to find a flag, error or command. On a phone, **Guides** opens the chapter list. Links marked ↗ need internet access. [Troubleshooting](troubleshooting.md) covers browsers that block scripts or clipboard access.
