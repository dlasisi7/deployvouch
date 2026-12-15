package main

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlasisi7/deployvouch/internal/receipt"
	"github.com/dlasisi7/deployvouch/internal/verify"
)

func TestReceiptSummaryStates(t *testing.T) {
	subject := receipt.Subject{Name: "checks.yaml", Digest: map[string]string{"sha256": strings.Repeat("1", 64)}}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		want   string
		dir    string
		signer ed25519.PrivateKey
	}{
		{"valid", t.TempDir(), key},
		{"unsigned", t.TempDir(), nil},
		{"skipped", "-", key},
	} {
		t.Run(tc.want, func(t *testing.T) {
			report := verify.Report{Passed: true}
			status, err := writeReceipt(tc.dir, tc.signer, "verify", "verified", report, subject)
			if err != nil || status != tc.want {
				t.Fatalf("status %q, error %v", status, err)
			}
			summary := filepath.Join(t.TempDir(), "result.md")
			if err := (outputOptions{summary: summary}).output("checks", report, "verify", "verified", status); err != nil {
				t.Fatal(err)
			}
			body, err := os.ReadFile(summary)
			if err != nil || !strings.Contains(string(body), "Receipt signature "+tc.want) {
				t.Fatal("summary did not reflect on-disk status", err)
			}
			if tc.want != "valid" {
				return
			}
			files, err := filepath.Glob(filepath.Join(tc.dir, "*.json"))
			if err != nil || len(files) != 1 {
				t.Fatal("expected one saved receipt")
			}
			original, err := receipt.Read(files[0])
			if err != nil {
				t.Fatal(err)
			}
			wrong, _, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := verifySavedReceipt(files[0], original, wrong); err == nil {
				t.Error("accepted wrong verification key")
			}
			other, err := receipt.New("verify", version, "verified", report, []receipt.Subject{subject})
			if err != nil {
				t.Fatal(err)
			}
			replacement, err := other.Seal(key)
			if err != nil {
				t.Fatal(err)
			}
			path, err := receipt.Write(tc.dir, other, replacement)
			if err != nil {
				t.Fatal(err)
			}
			if err := verifySavedReceipt(path, original, pub); err == nil {
				t.Error("accepted a different signed result from the same key")
			}
		})
	}
}

func TestMismatchStopsWrappedCommand(t *testing.T) {
	priv, _, err := receipt.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, pub, err := receipt.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEPLOYVOUCH_SIGNING_KEY", priv)
	t.Setenv("DEPLOYVOUCH_PUBLIC_KEY", pub)
	if _, err := signingKeyFromEnv(); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatal("configured key mismatch was not detected")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	checks := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(checks, []byte("checks:\n  - file: { path: "+marker+" }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code := cmdRun([]string{"--checks", checks, "--receipts", dir, "--", "touch", marker}); code != exitError {
		t.Fatalf("unexpected command exit %d", code)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("command ran before the key check")
	}
}
