package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/dlasisi7/deployvouch/internal/gate"
	"github.com/dlasisi7/deployvouch/internal/receipt"
)

func TestScanStatusAndApproval(t *testing.T) {
	plan := filepath.Join(t.TempDir(), "plan.json")
	if err := os.WriteFile(plan, []byte(`{"format_version":"1.2","terraform_version":"1.9.0","planned_values":{"root_module":{}},"resource_changes":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"DEPLOYVOUCH_APPROVED_BY", "DEPLOYVOUCH_APPROVED_PLAN", "DEPLOYVOUCH_SIGNING_KEY", "DEPLOYVOUCH_POLICY_REF"} {
		t.Setenv(k, "")
	}
	reports := []gate.ScanReport{{Tool: "Checkov", Checks: 4}, {Tool: "Trivy", Checks: 5}}
	scan := func(dir string) ([]gate.ScanReport, error) {
		if dir != "app dir" {
			t.Fatalf("wrong path: %s", dir)
		}
		return reports, nil
	}
	var buf bytes.Buffer
	check := func(want int) {
		t.Helper()
		buf.Reset()
		if code := cmdScan([]string{"--format", "json", "app dir"}, &buf, scan); code != want || !json.Valid(buf.Bytes()) {
			t.Fatalf("%d %s", code, &buf)
		}
	}
	check(exitOK)
	reports[0].Findings = []gate.Finding{{Rule: "Checkov:CKV_1", Address: "main.tf:7", External: true, Severity: gate.Review}}
	check(exitNeedsReview)
	args := []string{"--plan", plan, "--scan", "app dir", "--receipts", "-", "--format", "json"}
	run := func(want int, other ...string) gate.Result {
		t.Helper()
		buf.Reset()
		if code := gateWithScan(append(args, other...), &buf, scan); code != want {
			t.Fatalf("got %d: %s", code, &buf)
		}
		var r gate.Result
		if err := json.Unmarshal(buf.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	before := run(exitNeedsReview)
	if len(before.Scans) != 2 || before.ApprovalDigest == before.PlanSHA256 {
		t.Fatal(before)
	}
	approval := []string{"--approved-by", "reviewer", "--approved-plan", before.ApprovalDigest}
	run(exitOK, approval...)
	reports[0].Findings[0].Address = "other.tf:4"
	run(exitNeedsReview, approval...)
	reports[0].Findings[0].Address = "main.tf:7"
	reports[1].Checks++
	run(exitNeedsReview, approval...)
	reports[1].Findings = []gate.Finding{{Rule: "Trivy:T1", Severity: gate.Deny, External: true}}
	check(exitDenied)
	priv, pub, err := receipt.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEPLOYVOUCH_SIGNING_KEY", priv)
	dir := t.TempDir()
	if got := cmdScan([]string{"--receipts", dir, "app dir"}, &buf, scan); got != exitDenied {
		t.Fatal(got)
	}
	key, err := receipt.ParsePublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	hist, err := loadHistory([]string{dir}, key)
	if err != nil || len(hist) != 1 || hist[0].Kind != "scan" || hist[0].Outcome != "deny" || hist[0].Signature != "valid" || len(hist[0].Subjects) != 2 {
		t.Fatalf("%v %+v", err, hist)
	}
	run(exitDenied, approval...)
	broken := func(string) ([]gate.ScanReport, error) { return nil, errors.New("Checkov did not finish") }
	buf.Reset()
	if gateWithScan(args, &buf, broken) != exitError || buf.Len() != 0 {
		t.Fatal("failed scanner produced a gate decision")
	}
	for _, bad := range [][]string{{"--scan", ""}, {"--scan", "."}, {"--", "stray"}} {
		if gateWithScan(append(args, bad...), &buf, scan) != exitError {
			t.Fatal(bad)
		}
	}
}
