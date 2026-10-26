package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGateWritesReportIntoNewDirectory(t *testing.T) {
	dir := t.TempDir()
	report := filepath.Join(dir, ".shipwitness", "gate-report.md")
	code := cmdGate([]string{"--plan", "../../testdata/risky-plan.json", "--report", report, "--receipts", filepath.Join(dir, "r")}, io.Discard)
	if code != exitDenied {
		t.Fatalf("exit %d, want %d", code, exitDenied)
	}
	if b, err := os.ReadFile(report); err != nil || !strings.Contains(string(b), "blocked") {
		t.Errorf("report not written: %v", err)
	}
}

func TestApproveAndReuse(t *testing.T) {
	dir := t.TempDir()
	plan := filepath.Join(dir, "plan.json")
	b, _ := os.ReadFile("../../testdata/risky-plan.json")
	// Keep only the review-level change so the plan is approvable.
	s := strings.Replace(string(b), `"publicly_accessible":true`, `"publicly_accessible":false`, -1)
	os.WriteFile(plan, []byte(s), 0o644)
	env := filepath.Join(dir, "approval.env")
	policy := filepath.Join(dir, "p.yaml")
	os.WriteFile(policy, []byte("gate:\n  rules:\n    SW003: { enabled: false }\n    SW004: { enabled: false }\n    SW005: { enabled: false }\n"), 0o644)
	args := []string{"--plan", plan, "--policy", policy, "--receipts", "-"}
	if code := cmdGate(args, io.Discard); code != exitNeedsReview {
		t.Fatalf("want review first, got %d", code)
	}
	if code := cmdGate(append(args, "--approve-as", "bob", "--write-approval", env), io.Discard); code != exitOK {
		t.Fatalf("approve-as should allow, got %d", code)
	}
	raw, _ := os.ReadFile(env)
	var sha string
	for _, l := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(l, "SHIPWITNESS_APPROVED_PLAN="); ok {
			sha = v
		}
	}
	if len(sha) != 64 {
		t.Fatalf("approval file: %q", raw)
	}
	if code := cmdGate(append(args, "--approved-by", "bob", "--approved-plan", sha), io.Discard); code != exitOK {
		t.Errorf("reusing the approval on the same plan should allow, got %d", code)
	}
	os.WriteFile(plan, []byte(strings.Replace(s, `"engine":"postgres"`, `"engine":"mysql"`, 1)), 0o644)
	if code := cmdGate(append(args, "--approved-by", "bob", "--approved-plan", sha), io.Discard); code != exitNeedsReview {
		t.Errorf("the approval must not carry over to a changed plan, got %d", code)
	}
}

func TestRunExitCodes(t *testing.T) {
	dir := t.TempDir()
	checks := filepath.Join(dir, "c.yaml")
	os.WriteFile(checks, []byte("withhold: [API_TOKEN]\nchecks:\n  - file: { path: "+filepath.Join(dir, "out")+" }\n"), 0o644)
	if code := cmdRun([]string{"--checks", checks, "--receipts", "-", "--", "sh", "-c", "exit 2"}); code != exitJobFailed {
		t.Errorf("a failing job must exit %d, not its own code; got %d", exitJobFailed, code)
	}
	if code := cmdRun([]string{"--checks", checks, "--receipts", "-", "--", "true"}); code != exitSilentFailed {
		t.Errorf("exit 0 with nothing produced must be %d, got %d", exitSilentFailed, code)
	}
	if code := cmdRun([]string{"--checks", checks, "--receipts", "-", "--", "sh", "-c", "echo hi > " + filepath.Join(dir, "out")}); code != exitOK {
		t.Errorf("a job that did its work must pass, got %d", code)
	}
}

func TestWrappedJobCantSeeSecrets(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "env.txt")
	checks := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(checks, []byte("withhold: [API_TOKEN]\nchecks:\n  - file: { path: "+out+" }\n  - github_comment: { api: \"http://127.0.0.1:1\", repo: a/b, pull_request: \"1\", token_env: MY_PAT, since_start: false }\n  - github_comment: { api: \"http://127.0.0.1:1\", repo: a/b, pull_request: \"1\", since_start: false }\n  - http: { url: \"http://127.0.0.1:1\", headers: { Authorization: \"Bearer ${API_TOKEN}\" } }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"SHIPWITNESS_SIGNING_KEY", "SHIPWITNESS_GITHUB_TOKEN", "SHIPWITNESS_APPROVED_BY", "SHIPWITNESS_APPROVED_PLAN", "SHIPWITNESS_DEPLOY_TOKEN", "Shipwitness_Mixed_Case", "MY_PAT", "API_TOKEN"} {
		t.Setenv(k, "secret-"+k)
	}
	t.Setenv("CANARY", "visible")
	t.Setenv("SHIPWITNESS_ACTOR", "agent:test")
	t.Setenv("SHIPWITNESS_POLICY_REF", "origin/main")
	t.Setenv("GITHUB_SHA", "abc")
	t.Setenv("GITHUB_REPOSITORY", "")
	cmdRun([]string{"--checks", checks, "--receipts", "-", "--", "sh", "-c", "env > " + out})
	b, err := os.ReadFile(out)
	if err != nil || !strings.Contains(string(b), "CANARY=visible") || !strings.Contains(string(b), "SHIPWITNESS_ACTOR=agent:test") || !strings.Contains(string(b), "SHIPWITNESS_POLICY_REF=origin/main") || !strings.Contains(string(b), "GITHUB_SHA=abc") {
		t.Fatalf("the job did not run or its env was not captured: %v", err)
	}
	if strings.Contains(string(b), "secret-") {
		t.Errorf("the wrapped job saw a secret:\n%s", b)
	}
}
