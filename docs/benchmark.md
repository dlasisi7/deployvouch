# How the gate does on real plans

I wanted to know how the gate holds up on plans I didn't write, so I collected Terraform plans that people and CI bots had posted in public pull requests and ran it over all of them. I also ran two other open-source plan checkers on the same plans, to have something to compare against. I've left their names out. They're good tools built with different goals, and this isn't meant as a ranking.

The plans: 19,523 of them, from 13,195 pull requests and issues across 2,807 repositories. That's about 210,000 resource changes, mostly AWS (92,500), Azure (37,300), Google Cloud (28,700) and Kubernetes (5,500), with Helm, Cloudflare, GitHub and others mixed in. They were posted as text, so I rebuilt each one into the JSON that `terraform show -json` gives.

## Risky changes

I wrote a script that marks nine kinds of change I'd want someone to look at before they're applied. A tool counts as catching one if it flags that resource at all. A port or a public setting only counts when the change opens it, not when it was already open.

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
| All | 1,304 | 1,304 (100%) | 785 (60%) | 972 (75%) |

Each tool goes deeper on some clouds than others, so a gap here is often about what it chose to focus on.

## Harmless plans

These plans only do one harmless thing. I want the gate to let them through without bothering anyone.

| Plan | Count | DeployVouch 0.9.1 | Tool A | Tool B |
|---|---|---|---|---|
| Only changes tags or labels | 388 | 0 | 0 | 388 |
| Only changes a description | 38 | 0 | 0 | 38 |
| Only creates placeholders (random, null, local, time) | 610 | 0 | 0 | 0 |

This is a choice more than a score. Some tools would rather show a reviewer everything. I went the other way: if the gate asks for a review, it should be worth reading.

## How often each one stops a plan

| | DeployVouch 0.9.1 | Tool A | Tool B |
|---|---|---|---|
| Plans not passed straight through | 34% | 5% | 78% |
| Plans at its strictest level (blocked, or its highest risk level) | 4% | 4% | 44% |

## What to keep in mind

I wrote the labels, and they're the kinds of change I built the gate around, so 100% on them is what you'd expect. It doesn't mean the gate catches everything. The harmless plans are the more telling part.

A lot of these repositories are tutorials and demos, so wide-open SSH shows up more than it would in a real team's plans. Rebuilding plans from posted text also loses whatever the text left out, like settings that didn't change.

A tool gets credit for a resource even if it flagged it for a different reason than my label. And the other tools do plenty this doesn't measure; I only asked whether they flagged these changes.

This is one run. DeployVouch is 0.9.1, and the other two ran once with their default settings, offline, in December 2026. Newer versions may do differently.

## Run it yourself

```sh
export BENCH_DIR=bench-data
python3 bench/collect.py     # finds public pull requests and issues with plan output (needs the gh CLI)
python3 bench/convert.py     # turns the plan text into plan JSON
mkdir -p $BENCH_DIR/out/dv
for f in $BENCH_DIR/json/*.json; do
  deployvouch gate --plan "$f" --receipts - --format json > "$BENCH_DIR/out/dv/$(basename "$f")"
done
python3 bench/label.py       # marks the risky changes, writes rows.json
python3 bench/report.py      # prints the DeployVouch tables
```

The plans aren't in the repo, since they're other people's comments.
