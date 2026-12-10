**What this changes**


**How it was checked**

- [ ] `gofmt -l .` prints nothing, `go vet ./...` and `go test -race ./...` pass
- [ ] For a rule: attribute names checked against the provider schema or a real plan
- [ ] For a rule: tests for plans that must be flagged and plans that must stay quiet
- [ ] README rule table and "What the gate does not read" updated if coverage changed
- [ ] No real account ids, credentials or real plan output in the diff
