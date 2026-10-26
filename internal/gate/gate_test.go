package gate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tfjson "github.com/hashicorp/terraform-json"
)

func change(typ, addr string, actions tfjson.Actions, before, after map[string]interface{}) *tfjson.ResourceChange {
	var b, a interface{}
	if before != nil {
		b = before
	}
	if after != nil {
		a = after
	}
	return &tfjson.ResourceChange{Address: addr, Type: typ, Mode: tfjson.ManagedResourceMode,
		Change: &tfjson.Change{Actions: actions, Before: b, After: a}}
}

var (
	del     = tfjson.Actions{tfjson.ActionDelete}
	create  = tfjson.Actions{tfjson.ActionCreate}
	update  = tfjson.Actions{tfjson.ActionUpdate}
	replace = tfjson.Actions{tfjson.ActionDelete, tfjson.ActionCreate}
)

func plan(rcs ...*tfjson.ResourceChange) *tfjson.Plan {
	return &tfjson.Plan{FormatVersion: "1.2", ResourceChanges: rcs}
}

func rulesHit(r Result) map[string]Severity {
	out := map[string]Severity{}
	for _, f := range r.Findings {
		k := f.Rule + " " + f.Address
		if cur, ok := out[k]; !f.Waived && (!ok || rank[f.Severity] > rank[cur]) {
			out[k] = f.Severity
		}
	}
	return out
}

func TestRealPlan(t *testing.T) {
	p, sha, err := LoadPlan(filepath.Join("..", "..", "testdata", "risky-plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	r := Evaluate(p, sha, DefaultPolicy(), "")
	if r.Decision != Denied {
		t.Fatalf("decision = %s, want deny", r.Decision)
	}
	want := map[string]Severity{
		"SW005 aws_db_instance.orders":                         Deny,
		"SW006 aws_db_instance.orders":                         Review,
		"SW004 aws_iam_policy.admin":                           Deny,
		"SW004 aws_iam_role.anyone":                            Deny,
		"SW004 aws_iam_role_policy.s3_everything":              Review,
		"SW005 aws_s3_bucket_acl.public":                       Deny,
		"SW003 aws_security_group.db":                          Deny,
		"SW003 aws_vpc_security_group_ingress_rule.everything": Deny,
	}
	got := rulesHit(r)
	for k, sev := range want {
		if got[k] != sev {
			t.Errorf("%s: got %q, want %q", k, got[k], sev)
		}
	}
	if len(r.Findings) != len(want) {
		t.Errorf("got %d findings, want %d (port 443 must not be flagged): %+v", len(r.Findings), len(want), r.Findings)
	}
	if r.Changes.Create != 7 || len(sha) != 64 {
		t.Errorf("summary %+v sha %q", r.Changes, sha)
	}
}

func TestStatefulDestroy(t *testing.T) {
	r := Evaluate(plan(
		change("aws_db_instance", "aws_db_instance.a", del, map[string]interface{}{"skip_final_snapshot": false}, nil),
		change("aws_db_instance", "aws_db_instance.b", del, map[string]interface{}{"skip_final_snapshot": true}, nil),
		change("aws_eks_cluster", "aws_eks_cluster.main", replace, map[string]interface{}{}, map[string]interface{}{}),
		change("aws_instance", "aws_instance.web", del, map[string]interface{}{}, nil),
	), "", DefaultPolicy(), "")
	got := rulesHit(r)
	if got["SW001 aws_db_instance.a"] != Review || got["SW001 aws_db_instance.b"] != Deny || got["SW001 aws_eks_cluster.main"] != Review {
		t.Errorf("unexpected findings %v", got)
	}
	if _, ok := got["SW001 aws_instance.web"]; ok {
		t.Error("a plain EC2 instance is not stateful")
	}
	if r.Changes.Delete != 3 || r.Changes.Replace != 1 {
		t.Errorf("summary %+v", r.Changes)
	}
}

func TestProtectionRemoved(t *testing.T) {
	r := Evaluate(plan(
		change("aws_rds_cluster", "aws_rds_cluster.main", update,
			map[string]interface{}{"deletion_protection": true, "backup_retention_period": 7.0},
			map[string]interface{}{"deletion_protection": false, "backup_retention_period": 0.0}),
	), "", DefaultPolicy(), "")
	n := 0
	for _, f := range r.Findings {
		if f.Rule == "SW002" {
			n++
		}
	}
	if n != 2 || r.Decision != NeedsReview {
		t.Errorf("want 2 SW002 findings and review, got %d and %s", n, r.Decision)
	}
}

func TestExistingOpenRuleIsNotNew(t *testing.T) {
	sg := map[string]interface{}{"ingress": []interface{}{map[string]interface{}{
		"from_port": 22.0, "to_port": 22.0, "protocol": "tcp", "cidr_blocks": []interface{}{"0.0.0.0/0"}}}}
	after := map[string]interface{}{"ingress": sg["ingress"], "description": "changed"}
	r := Evaluate(plan(change("aws_security_group", "aws_security_group.x", update, sg, after)), "", DefaultPolicy(), "")
	if len(r.Findings) != 0 {
		t.Errorf("an already-open rule should not be re-flagged on an unrelated update: %+v", r.Findings)
	}
}

func TestMassDelete(t *testing.T) {
	var rcs []*tfjson.ResourceChange
	for i := 0; i < 12; i++ {
		rcs = append(rcs, change("aws_instance", "aws_instance.n"+string(rune('a'+i)), del, map[string]interface{}{}, nil))
	}
	r := Evaluate(plan(rcs...), "", DefaultPolicy(), "")
	if got := rulesHit(r); got["SW007 (whole plan)"] != Review {
		t.Errorf("want SW007 review, got %v", got)
	}
}

func TestApprovalWaiverAndOverrides(t *testing.T) {
	reviewPlan := plan(change("aws_db_instance", "aws_db_instance.a", del, map[string]interface{}{}, nil))
	if r := Evaluate(reviewPlan, "", DefaultPolicy(), "alice"); r.Decision != Allow || r.ApprovedBy != "alice" {
		t.Errorf("approved review should allow: %+v", r)
	}

	denyPlan := plan(change("aws_s3_bucket_acl", "aws_s3_bucket_acl.site", create, nil, map[string]interface{}{"acl": "public-read"}))
	if r := Evaluate(denyPlan, "", DefaultPolicy(), "alice"); r.Decision != Denied {
		t.Errorf("approval must not override deny, got %s", r.Decision)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "shipwitness.yaml")
	os.WriteFile(path, []byte(`gate:
  rules:
    SW006: { enabled: false }
    SW001: { severity: deny }
  waivers:
    - rule: SW005
      address: "aws_s3_bucket_acl.*"
      reason: "public static website, approved in SEC-12"
`), 0o644)
	pol, err := LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	r := Evaluate(denyPlan, "", pol, "")
	if r.Decision != Allow || !r.Findings[0].Waived || !strings.Contains(r.Findings[0].Reason, "SEC-12") {
		t.Errorf("waiver should allow and record the reason: %+v", r)
	}
	if r := Evaluate(reviewPlan, "", pol, "alice"); r.Decision != Denied {
		t.Errorf("severity override to deny should win over approval, got %s", r.Decision)
	}

	os.WriteFile(path, []byte("gate:\n  waivers:\n    - rule: SW005\n      address: x\n"), 0o644)
	if _, err := LoadPolicy(path); err == nil {
		t.Error("a waiver without a reason must be rejected")
	}
}

func TestMarkdown(t *testing.T) {
	p, sha, _ := LoadPlan(filepath.Join("..", "..", "testdata", "risky-plan.json"))
	md := Markdown(Evaluate(p, sha, DefaultPolicy(), ""))
	for _, want := range []string{"blocked", "aws_iam_policy.admin", "| ⛔ |", "waiver"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
}

func TestLoadPlanRejectsJunk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.json")
	os.WriteFile(path, []byte(`{"hello": "world"}`), 0o644)
	if _, _, err := LoadPlan(path); err == nil {
		t.Error("non-plan JSON should be rejected")
	}
}
