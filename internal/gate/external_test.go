package gate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const checkov = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Checkov","rules":[
 {"id":"CKV_AWS_20","defaultConfiguration":{"level":"error"}},{"id":"CKV_AWS_18","defaultConfiguration":{"level":"warning"}}]}},
 "results":[
  {"ruleId":"CKV_AWS_20","message":{"text":"S3 bucket allows public read"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"main.tf"},"region":{"startLine":12}}}]},
  {"ruleId":"CKV_AWS_18","message":{"text":"S3 access logging is off"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"main.tf"},"region":{"startLine":12}}}]},
  {"ruleId":"CKV_AWS_21","level":"error","message":{"text":"suppressed"},"suppressions":[{"kind":"inSource"}]},
  {"ruleId":"CKV_AWS_19","level":"error","kind":"pass","message":{"text":"passed"}}]}]}`

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "scan.sarif")
	os.WriteFile(p, []byte(body), 0o644)
	return p
}

func TestSARIFFindingsJoinTheDecision(t *testing.T) {
	p, sha, err := ParsePlan("clean", []byte(`{"format_version":"1.2","terraform_version":"1.9.0","planned_values":{"root_module":{}},"resource_changes":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	pol := DefaultPolicy()
	if base := Evaluate(p, sha, pol, Approval{}); base.Decision != Allow {
		t.Fatalf("an empty plan should be allowed, got %s", base.Decision)
	}
	found, sum, err := LoadSARIF(write(t, checkov), pol)
	if err != nil || len(sum) != 64 {
		t.Fatal(err)
	}
	if len(found) != 3 || found[2].Waived || !strings.Contains(found[2].Message, "honor_suppressions") {
		t.Fatalf("a passing result is skipped and a suppressed one still counts, got %+v", found)
	}
	trusting, _ := ParsePolicy("p", []byte("gate:\n  external: { honor_suppressions: true }\n"))
	if kept, _, _ := LoadSARIF(write(t, checkov), trusting); len(kept) != 3 || !kept[2].Waived {
		t.Fatalf("with honor_suppressions a suppressed result is kept as waived, got %+v", kept)
	}
	res := Evaluate(p, sha, pol, Approval{}, found...)
	if res.Decision != NeedsReview {
		t.Errorf("a scanner error should need review, got %s", res.Decision)
	}

	strict, _ := ParsePolicy("p", []byte("gate:\n  external: { error: deny }\n"))
	found, _, _ = LoadSARIF(write(t, checkov), strict)
	if res := Evaluate(p, sha, strict, Approval{}, found...); res.Decision != Denied {
		t.Errorf("external.error: deny should block, got %s", res.Decision)
	}

	waived, _ := ParsePolicy("p", []byte("gate:\n  external: { honor_suppressions: true }\n  waivers:\n    - { rule: \"Checkov:CKV_AWS_20\", address: \"main.tf:12\", reason: public website bucket }\n"))
	found, _, _ = LoadSARIF(write(t, checkov), waived)
	if res := Evaluate(p, sha, waived, Approval{}, found...); res.Decision != Allow {
		t.Errorf("a waived scanner finding should not block, got %s", res.Decision)
	}
}

func TestSARIFThatIsNotAScanIsRefused(t *testing.T) {
	pol := DefaultPolicy()
	if _, _, err := LoadSARIF(write(t, `{"runs":[]}`), pol); err == nil {
		t.Error("a file with no runs means the scanner did not run")
	}
	if _, _, err := LoadSARIF(write(t, `nope`), pol); err == nil {
		t.Error("a file that is not JSON must be refused")
	}
	if _, err := ParsePolicy("p", []byte("gate:\n  external: { error: loud }\n")); err == nil {
		t.Error("an unknown external severity must be rejected")
	}
}

func TestSARIFRuleByIndexAndOddLocations(t *testing.T) {
	doc := `{"runs":[{"tool":{"driver":{"name":"KICS","rules":[{"id":"R1","defaultConfiguration":{"level":"error"}}]}},
	 "results":[{"ruleIndex":0,"message":{"text":"line one\nline | two"},"locations":[{"logicalLocations":[{"name":"x"}]}]}]}]}`
	found, _, err := LoadSARIF(write(t, doc), DefaultPolicy())
	if err != nil || len(found) != 1 {
		t.Fatalf("%v %d", err, len(found))
	}
	f := found[0]
	if f.Rule != "KICS:R1" || f.Severity != Review || f.Address != "KICS" {
		t.Errorf("rule by index should keep its id, level and a usable address: %+v", f)
	}
	md := Markdown(Result{Decision: NeedsReview, Findings: found})
	for _, line := range strings.Split(md, "\n") {
		if strings.Contains(line, "line one") && (strings.Count(line, "|")-strings.Count(line, `\|`)) != 6 {
			t.Errorf("a scanner message must stay in one table cell: %q", line)
		}
	}
}

func TestScannerFindingsStayVisibleAndTunable(t *testing.T) {
	p, sha, _ := ParsePlan("clean", []byte(`{"format_version":"1.2","terraform_version":"1.9.0","planned_values":{"root_module":{}},"resource_changes":[]}`))
	pol, _ := ParsePolicy("p", []byte("gate:\n  external: { honor_suppressions: true }\n"))
	found, _, _ := LoadSARIF(write(t, checkov), pol)
	res := Evaluate(p, "bound", pol, Approval{By: "sam", PlanSHA: sha}, found...)
	res.PlanSHA256, res.ApprovalDigest = sha, "bound"
	md := Markdown(res)
	for _, want := range []string{"CKV_AWS_18", "CKV_AWS_21", "Waived or suppressed", "`bound`"} {
		if !strings.Contains(md, want) {
			t.Errorf("the report should show %s:\n%s", want, md)
		}
	}
	if !strings.Contains(res.ApprovalRejected, "scanner results") {
		t.Errorf("approving only the plan hash should say scanner results differ, got %q", res.ApprovalRejected)
	}

	rejected := strings.Replace(checkov, `{"kind":"inSource"}`, `{"kind":"external","status":"rejected"}`, 1)
	found, _, _ = LoadSARIF(write(t, rejected), pol)
	if found[2].Waived {
		t.Error("a rejected suppression does not suppress")
	}

	off, err := ParsePolicy("p", []byte("gate:\n  external: { honor_suppressions: true }\n  rules:\n    \"Checkov:CKV_AWS_20\": { enabled: false }\n"))
	if err != nil {
		t.Fatal(err)
	}
	found, _, _ = LoadSARIF(write(t, checkov), off)
	if res := Evaluate(p, sha, off, Approval{}, found...); res.Decision != Allow {
		t.Errorf("a scanner rule switched off in policy should not count, got %s", res.Decision)
	}
}
