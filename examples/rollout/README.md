# CloudRecall jobs release

From this directory run `dv verify --replay --checks checks.yaml`. Success means the recorded evidence meets the checks. A replay cannot run through `dv run` and requires an explicit flag. Its receipt says `replay_passed` or `replay_failed`.

The December 13 rollout changed two jobs images shared across four workloads. Fourteen others retained their images. The application version stayed fixed. The anonymized fixture preserves digest equality across the previous manifest, intended release and observed service inventory.

- All 18 tasks were running. Seventeen had healthy container checks. The gateway had unknown container health and a healthy load balancer target.
- The final service records showed one completed deployment per service and no pending tasks. The fixture infers zero old deployments from that evidence. It cannot establish that every in-flight request had finished.
- Four ordered query result fingerprints and row counts matched before and after. The DevOps database comparison took 6,872 ms then 336 ms. Three browser sessions displayed the first DevOps cards in 864, 312 and 870 ms. The foreign-employer API returned 20 jobs on page one and 56 in total. These measurements describe different operations.
- Private registry paths, account identifiers, job records and original image hashes are omitted. This is a derived example. A signature produced today authenticates the replay only.

## Check a current rollout

Use an independently reviewed manifest in the shape of `manifest.json`. Supply real image digests and the previous release’s digests. Collect `snapshot.json` using a separate read-only identity. For each service confirm that every running replica uses the reported image. Reject mixed versions, unavailable health and unknown draining counts. Use the collector timestamp in UTC. Write the snapshot atomically outside the deploying job’s control.

```yaml
project: storefront
environment: production
owner: platform
checks:
  - name: Complete rollout and no unrelated image changes
    fleet:
      expected: intended.json
      observed: current.json
      max_age: 90s
```

Fleet checks are global. A service selection keeps them. The two files must cover the same nonempty set of services and use the same environment label as the checks. Each service needs at least one replica. Set a freshness window short enough for your rollout. A snapshot alone cannot prove collector integrity, traffic routing or end-user latency.

For the customer-facing API, set `JOBS_ENDPOINT` to an authorized endpoint returning an international page with a `jobs` array and `where` equal to `intl`. Run `dv verify --checks jobs-live.yaml`. This is a real read with a two-second budget and a 25-second timeout. It deliberately fails on an empty page. The live path is separate from the historical replay.
