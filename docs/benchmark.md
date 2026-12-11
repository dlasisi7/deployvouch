# How the gate does on real public plans

DeployVouch was run on 19,523 real Terraform plans that people and CI bots posted in public pull requests. This page shows what it flagged, what it let through, and how two other open-source plan checkers did on the same plans for context. The scripts that score DeployVouch are in [bench](../bench), so you can rerun them.

The other tools are not named. They are good projects built for different goals, and this page is not a ranking. Read the limits at the end before quoting any number.

## The plans

- 19,523 plans from 13,195 public GitHub pull requests and issues in 2,807 repositories
- about 210,000 resource changes: roughly 92,500 AWS, 37,300 Azure, 28,700 Google Cloud and 5,500 Kubernetes, plus Helm, Cloudflare, GitHub and others

Each plan was posted as text and rebuilt into the JSON that `terraform show -json` produces.

## Risky changes

A script labelled each resource change for nine kinds of change most teams would want a person to look at. A tool gets credit if it raised that resource above "safe". An opened port or a public setting only counts if it wasn't already open or public.

| Change | Count | DeployVouch 0.9.1 | Tool A | Tool B |
|---|---|---|---|---|
| A data store destroyed or replaced | 516 | 516 | 477 | 516 |
| SSH, RDP or a database port opened to the internet | 381 | 381 | 269 | 381 |
| A role granted to everyone (`allUsers`) | 254 | 254 | 0 | 0 |
| Deletion protection turned off | 46 | 46 | 0 | 46 |
| A storage container made public | 37 | 37 | 0 | 1 |
| A bucket made public by ACL | 27 | 27 | 4 | 27 |
| A database given a public endpoint | 22 | 22 | 18 | 0 |
| A database or volume stored unencrypted | 16 | 16 | 12 | 1 |
| A full-admin policy | 5 | 5 | 5 | 0 |
| **All** | **1,304** | **1,304 (100%)** | **785 (60%)** | **972 (75%)** |

Each tool covers some clouds and kinds of change more deeply than others, so a tool's misses here say as much about its focus as about its quality.

## Harmless plans

Plans that only do one harmless thing. DeployVouch aims to let these through without asking anyone.

| Plan | Count | DeployVouch 0.9.1 | Tool A | Tool B |
|---|---|---|---|---|
| Only changes tags or labels | 388 | 0 | 0 | 388 |
| Only changes a description | 38 | 0 | 0 | 38 |
| Only creates placeholders (random, null, local, time) | 610 | 0 | 0 | 0 |

Tools differ on purpose here. Some put more changes in front of a reviewer, so nothing goes unseen. DeployVouch only stops what needs a person, so reviews stay rare enough to be read.

## How often each tool stops a plan

| | DeployVouch 0.9.1 | Tool A | Tool B |
|---|---|---|---|
| Plans not passed outright | 34% | 5% | 78% |
| Plans at the tool's top level (deny, or its highest risk levels) | 4% | 4% | 44% |

## Limits

- **The labels were written by the author of DeployVouch.** The nine changes are ordinary ones, but they are the kind this gate was built for, so its 100% is expected and does not mean it misses nothing. The harmless-plan table and the context from the other tools are the more useful part.
- **Many of these repositories are tutorials and demos.** Open SSH ports are more common here than in a careful team's plans.
- **Plans rebuilt from text lose detail.** Posted plan text hides settings that didn't change, so some findings are judged on less than the real plan has.
- **Credit is per resource.** A tool that flags a resource for a different reason than the label still gets credit.
- **The other tools do things this page doesn't measure.** It only asks one question of them: did they flag these changes.
- **One run, one version of each tool.** DeployVouch's column is from 0.9.1; the other tools were run once with their defaults, in a container with no network, in December 2026. Later versions may differ.

## Rerun it

```sh
export BENCH_DIR=bench-data
python3 bench/collect.py     # public pull requests and issues that hold plan output (needs the gh CLI)
python3 bench/convert.py     # plan text to plan JSON
mkdir -p $BENCH_DIR/out/dv
for f in $BENCH_DIR/json/*.json; do
  deployvouch gate --plan "$f" --receipts - --format json > "$BENCH_DIR/out/dv/$(basename "$f")"
done
python3 bench/label.py       # labels the risky changes, writes rows.json
python3 bench/report.py      # prints the DeployVouch tables
```

The plans themselves are not in this repository, because they are other people's pull request comments.
