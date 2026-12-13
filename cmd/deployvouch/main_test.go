package main

import (
	"github.com/dlasisi7/deployvouch/internal/receipt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGateWritesReportIntoNewDirectory(t *testing.T) {
	dir := t.TempDir()
	report := filepath.Join(dir, ".deployvouch", "gate-report.md")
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
		if v, ok := strings.CutPrefix(l, "DEPLOYVOUCH_APPROVED_PLAN="); ok {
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
	for _, k := range []string{"DEPLOYVOUCH_SIGNING_KEY", "DEPLOYVOUCH_GITHUB_TOKEN", "DEPLOYVOUCH_APPROVED_BY", "DEPLOYVOUCH_APPROVED_PLAN", "DEPLOYVOUCH_DEPLOY_TOKEN", "DeployVouch_Mixed_Case", "MY_PAT", "API_TOKEN"} {
		t.Setenv(k, "secret-"+k)
	}
	signing, _, _ := receipt.GenerateKey()
	t.Setenv("DEPLOYVOUCH_SIGNING_KEY", signing)
	t.Setenv("CANARY", "visible")
	t.Setenv("DEPLOYVOUCH_ACTOR", "agent:test")
	t.Setenv("DEPLOYVOUCH_POLICY_REF", "origin/main")
	t.Setenv("GITHUB_SHA", "abc")
	t.Setenv("GITHUB_REPOSITORY", "")
	cmdRun([]string{"--checks", checks, "--receipts", "-", "--", "sh", "-c", "env > " + out})
	b, err := os.ReadFile(out)
	if err != nil || !strings.Contains(string(b), "CANARY=visible") || !strings.Contains(string(b), "DEPLOYVOUCH_ACTOR=agent:test") || !strings.Contains(string(b), "DEPLOYVOUCH_POLICY_REF=origin/main") || !strings.Contains(string(b), "GITHUB_SHA=abc") {
		t.Fatalf("the job did not run or its env was not captured: %v", err)
	}
	if strings.Contains(string(b), "secret-") || strings.Contains(string(b), signing) {
		t.Errorf("the wrapped job saw a secret:\n%s", b)
	}
}

func emptyPolicy(dir string) string {
	p := filepath.Join(dir, "policy.yaml")
	os.WriteFile(p, []byte("gate: {}\n"), 0o644)
	return p
}

func TestGateRefusesWhatItCannotTrust(t *testing.T) {
	dir := t.TempDir()
	plan := filepath.Join(dir, "plan.json")
	os.WriteFile(plan, []byte(`{"format_version":"1.2","terraform_version":"1.9.0","planned_values":{"root_module":{}},"resource_changes":[]}`), 0o644)
	if code := cmdGate([]string{"--plan", plan, "--policy", filepath.Join(dir, "typo.yaml"), "--receipts", "-"}, io.Discard); code != exitError {
		t.Errorf("a policy file that was named and does not exist should stop the gate, got %d", code)
	}
	if code := cmdGate([]string{"--plan", plan, "--policy", emptyPolicy(dir), "--receipts", "-", "--approve-as", "bob\nNODE_OPTIONS=x"}, io.Discard); code != exitError {
		t.Errorf("an approver name with a line break should be refused, got %d", code)
	}
}

func TestApprovalDoesNotCarryToDifferentScanResults(t *testing.T) {
	dir := t.TempDir()
	plan := filepath.Join(dir, "plan.json")
	os.WriteFile(plan, []byte(`{"format_version":"1.2","terraform_version":"1.9.0","planned_values":{"root_module":{}},"resource_changes":[]}`), 0o644)
	scan := func(msg string) string {
		p := filepath.Join(dir, "scan.sarif")
		os.WriteFile(p, []byte(`{"runs":[{"tool":{"driver":{"name":"Checkov"}},"results":[{"ruleId":"CKV_1","level":"error","message":{"text":"`+msg+`"}}]}]}`), 0o644)
		return p
	}
	env := filepath.Join(dir, "approval.env")
	args := []string{"--plan", plan, "--policy", emptyPolicy(dir), "--receipts", "-", "--sarif", scan("first")}
	if code := cmdGate(args, io.Discard); code != exitNeedsReview {
		t.Fatalf("a scanner error should need review, got %d", code)
	}
	if code := cmdGate(append(args, "--approve-as", "bob", "--write-approval", env), io.Discard); code != exitOK {
		t.Fatalf("approving should allow, got %d", code)
	}
	raw, _ := os.ReadFile(env)
	var digest string
	for _, l := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(l, "DEPLOYVOUCH_APPROVED_PLAN="); ok {
			digest = v
		}
	}
	if code := cmdGate(append(args, "--approved-by", "bob", "--approved-plan", digest), io.Discard); code != exitOK {
		t.Errorf("the approval should hold for the same plan and scan, got %d", code)
	}
	scan("a different finding")
	if code := cmdGate(append(args, "--approved-by", "bob", "--approved-plan", digest), io.Discard); code != exitNeedsReview {
		t.Errorf("the approval must not carry over to different scan results, got %d", code)
	}
}

func TestReceiptVerifyNeedsAKey(t *testing.T) {
	dir := t.TempDir()
	priv, pub, _ := receipt.GenerateKey()
	t.Setenv("DEPLOYVOUCH_SIGNING_KEY", priv)
	t.Setenv("DEPLOYVOUCH_PUBLIC_KEY", "")
	if code := cmdGate([]string{"--plan", "../../testdata/risky-plan.json", "--policy", emptyPolicy(dir), "--receipts", dir}, io.Discard); code != exitDenied {
		t.Fatalf("exit %d", code)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "gate-*.json"))
	if len(files) != 1 {
		t.Fatalf("want one receipt, got %v", files)
	}
	if code := cmdReceipt([]string{"verify", "--public-key", pub, files[0]}); code != exitOK {
		t.Errorf("the right key should verify, got %d", code)
	}
	t.Setenv("DEPLOYVOUCH_SIGNING_KEY", "")
	if code := cmdReceipt([]string{"verify", files[0]}); code == exitOK {
		t.Error("verifying with no key proves nothing and must not exit 0")
	}
	t.Setenv("DEPLOYVOUCH_SIGNING_KEY", "not-a-key")
	if code := cmdGate([]string{"--plan", "../../testdata/risky-plan.json", "--receipts", dir}, io.Discard); code != exitError {
		t.Errorf("a malformed signing key must be an error, not an unsigned receipt, got %d", code)
	}
}

func TestBadSigningKeyStopsBeforeTheJobRuns(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	checks := filepath.Join(dir, "c.yaml")
	os.WriteFile(checks, []byte("checks:\n  - file: { path: "+marker+" }\n"), 0o644)
	t.Setenv("DEPLOYVOUCH_SIGNING_KEY", "an-old-hmac-secret")
	if code := cmdRun([]string{"--checks", checks, "--receipts", dir, "--", "touch", marker}); code != exitError {
		t.Fatalf("exit %d, want %d", code, exitError)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the job ran even though its receipt could never be signed")
	}
}

func TestOldSettingNamesAreCaught(t *testing.T) {
	got := oldSettings([]string{"PATH=/bin", "SHIP" + "WITNESS_SIGNING_KEY=x", "DEPLOYVOUCH_ACTOR=a"})
	if len(got) != 1 || !strings.HasSuffix(got[0], "_SIGNING_KEY") {
		t.Errorf("a setting with the old prefix should be reported, got %v", got)
	}
}

func TestRunReceiptKeepsLoadedChecksDigest(t *testing.T) {
	dir := t.TempDir()
	checks := filepath.Join(dir, "checks.yaml")
	if err := os.WriteFile(checks, []byte("checks:\n  - file: {path: '"+checks+"'}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	original, err := receipt.FileSubject(checks)
	if err != nil {
		t.Fatal(err)
	}
	if code := cmdRun([]string{"--checks", checks, "--receipts", dir, "--", "sh", "-c", `echo "# updated" >> "$1"`, "sh", checks}); code != exitOK {
		t.Fatal(code)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "run-*.json"))
	if len(files) != 1 {
		t.Fatal(files)
	}
	env, err := receipt.Read(files[0])
	if err != nil {
		t.Fatal(err)
	}
	statement, err := env.Open(nil)
	if err != nil {
		t.Fatal(err)
	}
	if statement.Subject[0].Digest["sha256"] != original.Digest["sha256"] {
		t.Fatal("receipt used the rewritten checks")
	}
}

func TestVerifyRejectsAdditionalDocuments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checks.yaml")
	if err := os.WriteFile(path, []byte("checks:\n  - file: {path: .}\n---\nchecks:\n  - file: {path: missing}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code := cmdVerify([]string{"--checks", path, "--receipts", "-"}); code != exitError {
		t.Fatalf("unexpected exit %d", code)
	}
}
