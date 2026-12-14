package main

import (
	"crypto/ed25519"
	"encoding/json"
	"github.com/dlasisi7/deployvouch/internal/receipt"
	"github.com/dlasisi7/deployvouch/internal/verify"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalDemo(t *testing.T) {
	for _, k := range []string{"GITHUB_SHA", "CI_COMMIT_SHA", "GIT_COMMIT"} {
		t.Setenv(k, "")
	}
	if err := demo(nil); err != nil {
		t.Fatal(err)
	}
}
func TestInitDoctorVerify(t *testing.T) {
	for _, k := range []string{"DEPLOYVOUCH_PUBLIC_KEY", "DEPLOYVOUCH_SIGNING_KEY", "GIT_SHA", "DEPLOYVOUCH_STARTED_AT"} {
		t.Setenv(k, "")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "checks.yaml")
	artifact := filepath.Join(dir, "release.json")
	args := []string{"--out", path, "--write", "--file", artifact}
	if err := initChecks(args); err != nil {
		t.Fatal(err)
	}
	if err := initChecks(args); err == nil {
		t.Fatal("overwrite")
	}
	if err := os.WriteFile(artifact, []byte(`{"sha":"old"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if doctor([]string{"--checks", path}) == nil {
		t.Fatal("unset variable")
	}
	t.Setenv("GIT_SHA", "new")
	if err := doctor([]string{"--checks", path}); err != nil {
		t.Fatal(err)
	}
	args = []string{"--checks", path, "--receipts", dir, "--format", "json", "--service", "web"}
	if cmdVerify(args) != 4 {
		t.Fatal("missed stale release")
	}
	if err := os.WriteFile(artifact, []byte(`{"sha":"new"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if cmdVerify(args) != 0 {
		t.Fatal("failed valid release")
	}
	rows, err := loadHistory([]string{dir}, nil)
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	if cmdVerify(append(args, "--service", "unknown")) != 1 {
		t.Fatal("empty selection")
	}
}
func TestSafeReport(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rep := verify.Report{Finished: time.Now(), Project: "test", Owner: "bad|value", Command: []string{"sensitive"}, Checks: []verify.Outcome{{Kind: "http", Name: "sensitive", Detail: "sensitive", Advice: "sensitive"}}}
	st, err := receipt.New("verify", "dev", "silent_failure", rep, []receipt.Subject{{Name: "sensitive", Digest: map[string]string{"sha256": strings.Repeat("a", 64)}}})
	if err != nil {
		t.Fatal(err)
	}
	env, err := st.Seal(key)
	if err != nil {
		t.Fatal(err)
	}
	path, err := receipt.Write(t.TempDir(), st, env)
	if err != nil {
		t.Fatal(err)
	}
	r, err := readResult(path, pub)
	if err != nil || r.Signature != "valid" {
		t.Fatal(err)
	}
	wrong, _, _ := ed25519.GenerateKey(nil)
	if _, err := readResult(path, wrong); err == nil {
		t.Fatal("wrong signing key passed")
	}
	data, _ := json.Marshal(r)
	for _, v := range []string{"sensitive", "bad|value"} {
		if strings.Contains(string(data)+r.markdown(), v) {
			t.Fatal("raw evidence exposed")
		}
	}
	b := r
	b.Outcome = "verified"
	if msg, err := transition(r, b); err != nil || !strings.Contains(msg, "recovered") {
		t.Fatal(msg, err)
	}
	b.Environment = "prod"
	if _, err := transition(r, b); err == nil {
		t.Fatal("mixed environments")
	}
}

func TestServiceSelectionAndReplay(t *testing.T) {
	spec := verify.Spec{Checks: []verify.Check{{Service: "checkout"}, {Service: "other"}, {Name: "shared"}}}
	if err := (outputOptions{service: "checkout"}).selectChecks(&spec, false); err != nil || len(spec.Checks) != 2 || spec.Checks[1].Name != "shared" {
		t.Fatal(spec, err)
	}
	spec.Checks = append(spec.Checks, verify.Check{Fleet: &verify.Fleet{Replay: true}})
	if (outputOptions{}).selectChecks(&spec, false) == nil {
		t.Fatal("replay accepted in production")
	}
	if (outputOptions{replay: true}).selectChecks(&spec, true) == nil {
		t.Fatal("replay accepted for run")
	}
	if err := (outputOptions{replay: true}).selectChecks(&spec, false); err != nil {
		t.Fatal(err)
	}
}

func TestSimulatorTemplate(t *testing.T) {
	raw, err := os.ReadFile("../../site/public/index.html")
	if err != nil {
		t.Fatal(err)
	}
	_, tail, ok := strings.Cut(string(raw), `<pre id="sim-yaml">`)
	if !ok {
		t.Fatal("missing simulator export")
	}
	data, _, ok := strings.Cut(tail, "</pre>")
	if !ok {
		t.Fatal("malformed export")
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_SHA", "7a89b98")
	spec, err := verify.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Checks) != 1 || spec.Checks[0].HTTP == nil || spec.Checks[0].Service != "checkout-api" {
		t.Fatal(spec)
	}
	a := spec.Checks[0].HTTP.JSON
	if len(a) != 1 || a[0].Path != "sha" || a[0].Equals == nil || *a[0].Equals != "7a89b98" {
		t.Fatal("release assertion missing")
	}
}
