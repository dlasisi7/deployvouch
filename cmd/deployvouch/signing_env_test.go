package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlasisi7/deployvouch/internal/receipt"
)

// Run the same entry point as the installed CLI with a disposable key.
func TestIsolatedCLI(t *testing.T) {
	if os.Getenv("DV_TEST_CHILD") != "isolation" {
		return
	}
	os.Args = append([]string{"dv"}, os.Args[3:]...)
	main()
}

func TestKeyStaysWithSigner(t *testing.T) {
	seed, pub, err := receipt.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	checks := filepath.Join(dir, "checks.yaml")
	const probe = `checks:
  - name: public information only
    command:
      run: 'test -z "$DEPLOYVOUCH_SIGNING_KEY" && test -z "$DeployVouch_Signing_Key" && test "$PROBE_TARGET" = local'
`
	if err := os.WriteFile(checks, []byte(probe), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DV_TEST_CHILD", "isolation")
	t.Setenv("DeployVouch_Signing_Key", "dummy")
	t.Setenv("DEPLOYVOUCH_SIGNING_KEY", seed)
	t.Setenv("DEPLOYVOUCH_PUBLIC_KEY", "")
	t.Setenv("PROBE_TARGET", "local")
	run := func(args ...string) ([]byte, error) {
		cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestIsolatedCLI$", "--"}, args...)...)
		return cmd.CombinedOutput()
	}
	out, err := run("verify", "--checks", checks, "--receipts", dir)
	if err != nil || strings.Contains(string(out), seed) {
		t.Fatal("a probe received private signing material or could not see its own settings")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "verify-*.json"))
	if len(files) != 1 {
		t.Fatalf("expected a signed receipt, got %d", len(files))
	}
	if _, err := run("receipt", "verify", files[0]); err != nil {
		t.Fatal("signing-key fallback must still verify the receipt")
	}
	t.Setenv("DEPLOYVOUCH_SIGNING_KEY", "")
	if _, err := run("receipt", "verify", "--public-key", pub, files[0]); err != nil {
		t.Fatal("independent public key did not verify the receipt")
	}
}
