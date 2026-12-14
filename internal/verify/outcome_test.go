package verify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func asserts(t *testing.T, y string) []Assert {
	t.Helper()
	var a []Assert
	if err := yaml.Unmarshal([]byte(y), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

const ecs = `{"services":[
 {"serviceName":"api","desiredCount":2,"runningCount":2,"deployments":[{"rolloutState":"COMPLETED","image":"repo@sha256:aaa"}]},
 {"serviceName":"web","desiredCount":1,"runningCount":0,"deployments":[{"rolloutState":"IN_PROGRESS","image":"repo@sha256:bbb"}]}],
 "failures":[]}`

func TestAssertions(t *testing.T) {
	cases := []struct {
		name, yaml string
		ok         bool
	}{
		{"filter picks one service", `[{path: "services[serviceName=api].runningCount", equals: 2}]`, true},
		{"every service must be done", `[{path: "services[*].deployments[0].rolloutState", equals: COMPLETED}]`, false},
		{"at least one is done", `[{path: "services[any].deployments[0].rolloutState", equals: COMPLETED}]`, true},
		{"number bound", `[{path: "services[serviceName=web].runningCount", min: 1}]`, false},
		{"contains", `[{path: "services[0].deployments[0].image", contains: "sha256:aaa"}]`, true},
		{"matches", `[{path: "services[0].serviceName", matches: "^a.i$"}]`, true},
		{"missing path fails", `[{path: "services[0].nope", equals: 1}]`, false},
		{"an empty list can't pass an every-element check", `[{path: "failures[*].reason", equals: x}]`, false},
		{"absent", `[{path: "services[serviceName=gone]", exists: false}]`, true},
		{"present when it should be absent", `[{path: "services[serviceName=api]", exists: false}]`, false},
		{"empty list by equals", `[{path: failures, equals: []}]`, true},
		{"not_equals", `[{path: "services[0].runningCount", not_equals: 0}]`, true},
	}
	for _, c := range cases {
		err := checkJSON([]byte(ecs), asserts(t, c.yaml))
		if (err == nil) != c.ok {
			t.Errorf("%s: ok=%v, got %v", c.name, c.ok, err)
		}
	}
	if err := checkJSON([]byte("not json"), asserts(t, `[{path: a, equals: 1}]`)); err == nil {
		t.Error("output that is not JSON must fail")
	}
}

func TestAssertionMustCheckSomething(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	os.WriteFile(p, []byte("checks:\n  - command: { run: \"echo '{}'\", json: [{path: a}] }\n"), 0o644)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "nothing to check") {
		t.Errorf("an expectation with no condition must be rejected, got %v", err)
	}
}

func TestHTTPAndCommandJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"sha":"abc123","ok":true}`))
	}))
	defer srv.Close()
	t.Setenv("WANT_SHA", "abc123")
	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	os.WriteFile(p, []byte(`checks:
  - http: { url: "`+srv.URL+`", json: [{path: sha, equals: "${WANT_SHA}"}, {path: ok, equals: true}] }
  - command: { run: "echo '{\"n\": 3}'", json: [{path: n, min: 3, max: 3}] }
`), 0o644)
	spec, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if rep := Run(spec, time.Now()); !rep.Passed {
		t.Fatalf("should pass: %+v", rep.Checks)
	}
	t.Setenv("WANT_SHA", "other")
	spec, _ = Load(p)
	if rep := Run(spec, time.Now()); rep.Passed || !strings.Contains(rep.Checks[0].Detail, "expected") {
		t.Errorf("a different sha must fail: %+v", rep.Checks)
	}
}

func fakeAWS(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "aws")
	os.WriteFile(p, []byte("#!/bin/sh\n"+script), 0o755)
	old := awsCLI
	awsCLI = p
	t.Cleanup(func() { awsCLI = old })
}

func TestAWSResource(t *testing.T) {
	fakeAWS(t, `echo '{"TypeName":"AWS::S3::Bucket","ResourceDescription":{"Identifier":"b","Properties":"{\"BucketName\":\"b\",\"VersioningConfiguration\":{\"Status\":\"Enabled\"}}"}}'`)
	ok := &AWSResourceCheck{Type: "AWS::S3::Bucket", ID: "b", Expect: asserts(t, `[{path: VersioningConfiguration.Status, equals: Enabled}]`)}
	if _, err := ok.check(); err != nil {
		t.Errorf("should pass: %v", err)
	}
	bad := &AWSResourceCheck{Type: "AWS::S3::Bucket", ID: "b", Expect: asserts(t, `[{path: VersioningConfiguration.Status, equals: Suspended}]`)}
	if _, err := bad.check(); err == nil {
		t.Error("a wrong property must fail")
	}
	if _, err := (&AWSResourceCheck{Type: "AWS::S3::Bucket", ID: "b", Absent: true}).check(); err == nil {
		t.Error("absent must fail while the resource exists")
	}

	fakeAWS(t, `echo "An error occurred (ResourceNotFoundException) when calling the GetResource operation" >&2; exit 254`)
	if _, err := (&AWSResourceCheck{Type: "AWS::S3::Bucket", ID: "b"}).check(); err == nil {
		t.Error("a missing resource must fail")
	}
	if _, err := (&AWSResourceCheck{Type: "AWS::S3::Bucket", ID: "b", Absent: true}).check(); err != nil {
		t.Errorf("absent should pass when it is gone: %v", err)
	}

	// Expired credentials prove nothing either way, including for an absent check.
	fakeAWS(t, `echo "An error occurred (ExpiredToken) when calling the GetResource operation" >&2; exit 254`)
	if _, err := (&AWSResourceCheck{Type: "AWS::S3::Bucket", ID: "b", Absent: true}).check(); err == nil {
		t.Error("an auth error must not count as absent")
	}
}

// stateFromPlan builds the state a complete apply of the plan would leave.
func stateFromPlan(t *testing.T, planPath string, edit func(resources []map[string]any) []map[string]any) string {
	t.Helper()
	raw, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatal(err)
	}
	var plan struct {
		ResourceChanges []struct {
			Address, Mode, Type, Name string
			ProviderName              string `json:"provider_name"`
			Change                    struct {
				Actions []string
				After   map[string]any
			}
		} `json:"resource_changes"`
	}
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	var res []map[string]any
	for _, rc := range plan.ResourceChanges {
		if rc.Mode != "managed" || rc.Change.After == nil {
			continue
		}
		res = append(res, map[string]any{
			"address": rc.Address, "mode": rc.Mode, "type": rc.Type, "name": rc.Name,
			"provider_name": rc.ProviderName, "schema_version": 0, "values": rc.Change.After,
		})
	}
	if edit != nil {
		res = edit(res)
	}
	state := map[string]any{"format_version": "1.0", "terraform_version": "1.9.0",
		"values": map[string]any{"root_module": map[string]any{"resources": res}}}
	b, _ := json.Marshal(state)
	p := filepath.Join(t.TempDir(), "state.json")
	os.WriteFile(p, b, 0o644)
	return p
}

func TestTerraformApplied(t *testing.T) {
	plan := "../../testdata/risky-plan.json"
	full := stateFromPlan(t, plan, nil)
	msg, err := (&TerraformAppliedCheck{Plan: plan, State: full}).check()
	if err != nil || !strings.Contains(msg, "the state matches the plan") {
		t.Fatalf("a complete apply should pass: %q %v", msg, err)
	}

	half := stateFromPlan(t, plan, func(r []map[string]any) []map[string]any { return r[:len(r)/2] })
	if _, err := (&TerraformAppliedCheck{Plan: plan, State: half}).check(); err == nil || !strings.Contains(err.Error(), "not in the state") {
		t.Errorf("a half apply must fail: %v", err)
	}

	none := stateFromPlan(t, plan, func([]map[string]any) []map[string]any { return nil })
	if _, err := (&TerraformAppliedCheck{Plan: plan, State: none}).check(); err == nil {
		t.Error("an apply that never ran must fail")
	}

	drift := stateFromPlan(t, plan, func(r []map[string]any) []map[string]any {
		for _, res := range r {
			if res["type"] == "aws_db_instance" {
				vals := res["values"].(map[string]any)
				vals["engine"] = "mysql"
			}
		}
		return r
	})
	_, err = (&TerraformAppliedCheck{Plan: plan, State: drift}).check()
	if err == nil || !strings.Contains(err.Error(), "engine") {
		t.Errorf("a different applied value must fail and name the attribute: %v", err)
	}
	if err != nil && strings.Contains(err.Error(), "mysql") {
		t.Error("attribute values must not be printed")
	}
	if _, err := (&TerraformAppliedCheck{Plan: plan, State: drift, PresenceOnly: true}).check(); err != nil {
		t.Errorf("presence_only ignores values: %v", err)
	}

	if _, err := (&TerraformAppliedCheck{Plan: plan, State: plan}).check(); err == nil || !strings.Contains(err.Error(), "not state") {
		t.Errorf("a plan passed as state must be refused: %v", err)
	}
	if _, err := (&TerraformAppliedCheck{Plan: plan, State: full, SHA256: strings.Repeat("0", 64)}).check(); err == nil || !strings.Contains(err.Error(), "approved plan") {
		t.Errorf("a plan other than the approved one must fail: %v", err)
	}
	sha, _ := PlanSHA256(plan)
	if _, err := (&TerraformAppliedCheck{Plan: plan, State: full, SHA256: sha}).check(); err != nil {
		t.Errorf("the pinned plan should pass: %v", err)
	}
}

func TestNewChecksAreValidated(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"aws needs id":       "checks:\n  - aws_resource: { type: AWS::S3::Bucket }\n",
		"tf needs state":     "checks:\n  - terraform_applied: { plan: p.json }\n",
		"tf state or dir":    "checks:\n  - terraform_applied: { plan: p.json, state: s.json, dir: . }\n",
		"absent with expect": "checks:\n  - aws_resource: { type: T, id: i, absent: true, expect: [{path: a, equals: 1}] }\n",
		"bad path":           "checks:\n  - command: { run: x, json: [{path: \"a[\", equals: 1}] }\n",
		"two kinds":          "checks:\n  - aws_resource: { type: T, id: i }\n    file: { path: x }\n",
	} {
		p := filepath.Join(dir, "c.yaml")
		os.WriteFile(p, []byte(body), 0o644)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: should be rejected", name)
		}
	}
}

func TestUpdateComparesOnlyWhatThePlanChanges(t *testing.T) {
	plan := `{"format_version":"1.2","terraform_version":"1.9.0","planned_values":{"root_module":{}},"resource_changes":[
	 {"address":"aws_db_instance.main","mode":"managed","type":"aws_db_instance","name":"main","provider_name":"p",
	  "change":{"actions":["update"],"before":{"allocated_storage":20,"latest_restorable_time":"t1"},
	   "after":{"allocated_storage":50,"latest_restorable_time":"t1"},"after_unknown":{}}}]}`
	state := func(storage int, restorable string) string {
		b, _ := json.Marshal(map[string]any{"format_version": "1.0", "terraform_version": "1.9.0", "values": map[string]any{"root_module": map[string]any{"resources": []map[string]any{{
			"address": "aws_db_instance.main", "mode": "managed", "type": "aws_db_instance", "name": "main", "provider_name": "p", "schema_version": 0,
			"values": map[string]any{"allocated_storage": storage, "latest_restorable_time": restorable}}}}}})
		p := filepath.Join(t.TempDir(), "s.json")
		os.WriteFile(p, b, 0o644)
		return p
	}
	pp := filepath.Join(t.TempDir(), "p.json")
	os.WriteFile(pp, []byte(plan), 0o644)
	if _, err := (&TerraformAppliedCheck{Plan: pp, State: state(50, "t2")}).check(); err != nil {
		t.Errorf("a read-only value that moved on its own must not fail the check: %v", err)
	}
	if _, err := (&TerraformAppliedCheck{Plan: pp, State: state(20, "t1")}).check(); err == nil || !strings.Contains(err.Error(), "allocated_storage") {
		t.Errorf("the change the plan promised did not land, so this must fail: %v", err)
	}
}

func tfState(t *testing.T, addr string, vals map[string]any) string {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"format_version": "1.0", "terraform_version": "1.9.0", "values": map[string]any{"root_module": map[string]any{"resources": []map[string]any{{
		"address": addr, "mode": "managed", "type": "aws_instance", "name": "web", "provider_name": "p", "schema_version": 0, "values": vals}}}}})
	p := filepath.Join(t.TempDir(), "s.json")
	os.WriteFile(p, b, 0o644)
	return p
}

func tfPlan(t *testing.T, change string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "p.json")
	os.WriteFile(p, []byte(`{"format_version":"1.2","terraform_version":"1.9.0","planned_values":{"root_module":{}},"resource_changes":[
	 {"address":"aws_instance.web","mode":"managed","type":"aws_instance","name":"web","provider_name":"p",`+change+`}]}`), 0o644)
	return p
}

func TestKnownCollectionsAreCompared(t *testing.T) {
	// Terraform marks a fully known map as {} in after_unknown, not false.
	plan := tfPlan(t, `"change":{"actions":["update"],"before":{"tags":{"env":"dev"}},"after":{"tags":{"env":"prod"}},"after_unknown":{"tags":{}}}`)
	if _, err := (&TerraformAppliedCheck{Plan: plan, State: tfState(t, "aws_instance.web", map[string]any{"tags": map[string]any{"env": "dev"}})}).check(); err == nil || !strings.Contains(err.Error(), "tags") {
		t.Errorf("a tag change that did not land must fail: %v", err)
	}
	if _, err := (&TerraformAppliedCheck{Plan: plan, State: tfState(t, "aws_instance.web", map[string]any{"tags": map[string]any{"env": "prod"}})}).check(); err != nil {
		t.Errorf("the applied tag change should pass: %v", err)
	}
	partly := tfPlan(t, `"change":{"actions":["update"],"before":{"tags":{"env":"dev"}},"after":{"tags":{"env":"prod"}},"after_unknown":{"tags":{"arn":true}}}`)
	if _, err := (&TerraformAppliedCheck{Plan: partly, State: tfState(t, "aws_instance.web", map[string]any{"tags": map[string]any{"env": "prod", "arn": "x"}})}).check(); err != nil {
		t.Errorf("a partly unknown value can't be compared and must not fail: %v", err)
	}
}

func TestReplaceNeedsANewObject(t *testing.T) {
	plan := tfPlan(t, `"change":{"actions":["delete","create"],"before":{"id":"i-old","ami":"a"},"after":{"ami":"a"},"after_unknown":{"id":true}}`)
	if _, err := (&TerraformAppliedCheck{Plan: plan, State: tfState(t, "aws_instance.web", map[string]any{"id": "i-old", "ami": "a"})}).check(); err == nil || !strings.Contains(err.Error(), "old object") {
		t.Errorf("a replacement that never ran leaves the old id and must fail: %v", err)
	}
	if _, err := (&TerraformAppliedCheck{Plan: plan, State: tfState(t, "aws_instance.web", map[string]any{"id": "i-new", "ami": "a"})}).check(); err != nil {
		t.Errorf("a new id proves the replacement: %v", err)
	}
}

func TestDeposedDeleteIsNotAStillPresentResource(t *testing.T) {
	plan := tfPlan(t, `"deposed":"abc123","change":{"actions":["delete"],"before":{"id":"old"},"after":null,"after_unknown":{}}`)
	if _, err := (&TerraformAppliedCheck{Plan: plan, State: tfState(t, "aws_instance.web", map[string]any{"id": "live"})}).check(); err != nil {
		t.Errorf("deleting a deposed object leaves the live one at the same address: %v", err)
	}
}

func TestQuantifiersNest(t *testing.T) {
	doc := `{"services":[{"deployments":[{"s":"COMPLETED"},{"s":"DRAINING"}]},{"deployments":[{"s":"IN_PROGRESS"}]}]}`
	if err := checkJSON([]byte(doc), asserts(t, `[{path: "services[*].deployments[any].s", equals: COMPLETED}]`)); err == nil {
		t.Error("every service needs a completed deployment; the second has none")
	}
	ok := `{"services":[{"deployments":[{"s":"COMPLETED"},{"s":"DRAINING"}]},{"deployments":[{"s":"COMPLETED"}]}]}`
	if err := checkJSON([]byte(ok), asserts(t, `[{path: "services[*].deployments[any].s", equals: COMPLETED}]`)); err != nil {
		t.Errorf("each service has one: %v", err)
	}
}

func TestUnsetVariableDoesNotTurnAConditionOff(t *testing.T) {
	t.Setenv("NOT_SET", "")
	dir := t.TempDir()
	for name, body := range map[string]string{
		"plan pin":      "checks:\n  - terraform_applied: { plan: p.json, state: s.json, sha256: \"${NOT_SET}\" }\n",
		"json contains": "checks:\n  - command: { run: \"echo '{}'\", json: [{path: sha, contains: \"${NOT_SET}\"}] }\n",
		"json equals":   "checks:\n  - command: { run: \"echo '{}'\", json: [{path: sha, equals: \"${NOT_SET}\"}] }\n",
		"body":          "checks:\n  - http: { url: \"http://x\", body_contains: \"${NOT_SET}\" }\n",
		"aws id":        "checks:\n  - aws_resource: { type: T, id: \"${NOT_SET}\" }\n",
	} {
		p := filepath.Join(dir, "c.yaml")
		os.WriteFile(p, []byte(body), 0o644)
		if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "is the variable set") {
			t.Errorf("%s: an empty expansion must be refused, got %v", name, err)
		}
	}
}

func TestNullPathVariablesAndAbsence(t *testing.T) {
	load := func(body string) (Spec, error) {
		p := filepath.Join(t.TempDir(), "c.yaml")
		os.WriteFile(p, []byte(body), 0o644)
		return Load(p)
	}
	spec, err := load("checks:\n  - command:\n      run: echo\n      json:\n        - { path: a, equals: null }\n        - { path: b, not_equals: null }\n")
	if err != nil {
		t.Fatal(err)
	}
	as := spec.Checks[0].Command.JSON
	if as[0].check(map[string]any{"a": nil}) != nil || as[0].check(map[string]any{"a": 1.0}) == nil {
		t.Error("equals: null should match only null")
	}
	if as[1].check(map[string]any{"b": "x"}) != nil || as[1].check(map[string]any{"b": nil}) == nil {
		t.Error("not_equals: null should reject null")
	}

	t.Setenv("SW_STAGE", "prod")
	os.Unsetenv("SW_UNSET_SVC")
	if _, err := load("checks:\n  - command:\n      run: echo\n      json: [{ path: \"${SW_STAGE}.url\", exists: true }]\n"); err != nil {
		t.Errorf("a variable in a path should load: %v", err)
	}
	for _, bad := range []string{
		"json: [{ path: \"s[name=${SW_UNSET_SVC}].status\", equals: up }]",
		"json: [{ path: a, exists: false, equals: 1 }]",
		"json: [{ path: a, equal: 1 }]",
	} {
		if _, err := load("checks:\n  - command:\n      run: echo\n      " + bad + "\n"); err == nil {
			t.Errorf("%s should be refused", bad)
		}
	}
}

func TestOutcomeBindsExactPlanRead(t *testing.T) {
	plan := "../../testdata/risky-plan.json"
	digest, err := PlanSHA256(plan)
	if err != nil {
		t.Fatal(err)
	}
	check := &TerraformAppliedCheck{Plan: plan, State: stateFromPlan(t, plan, nil)}
	spec := Spec{Checks: []Check{{TerraformApplied: check}}}
	result := Run(spec, time.Now())
	if !result.Passed || result.Checks[0].PlanDigest != digest {
		t.Fatal(result)
	}
	if check.checkedSHA != "" {
		t.Fatal("running checks mutated the shared specification")
	}
	check.Plan = filepath.Join(t.TempDir(), "absent.json")
	result = Run(spec, time.Now())
	if result.Passed || result.Checks[0].PlanDigest != "" {
		t.Fatal("reused a stale digest")
	}
}
