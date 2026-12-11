package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGateManifests(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	live := write("live.json", `{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"v1","kind":"Service","metadata":{"name":"web","namespace":"shop"},"spec":{"type":"ClusterIP","ports":[{"port":80}]}}]}`)
	public := write("public.yaml", "apiVersion: v1\nkind: Service\nmetadata: {name: web, namespace: shop}\nspec: {type: LoadBalancer, ports: [{port: 80}]}\n")
	same := write("same.yaml", "apiVersion: v1\nkind: Service\nmetadata: {name: web, namespace: shop}\nspec: {type: ClusterIP, ports: [{port: 80}]}\n")
	empty := write("empty.yaml", "# nothing here\n")
	t.Setenv("DEPLOYVOUCH_POLICY_REF", "")
	run := func(args ...string) (int, string) {
		var out bytes.Buffer
		code := cmdGate(append(args, "--receipts", "-", "--policy", filepath.Join(dir, "none.yaml")), &out)
		return code, out.String()
	}
	write("none.yaml", "")
	if code, out := run("--manifests", public, "--live", live); code != exitNeedsReview || !strings.Contains(out, "Service/shop/web") {
		t.Fatalf("a Service made public needs review: %d %s", code, out)
	}
	if code, out := run("--manifests", same, "--live", live); code != 0 || !strings.Contains(out, "ALLOW") {
		t.Fatalf("an unchanged Service passes: %d %s", code, out)
	}
	if code, _ := run("--manifests", empty, "--live", live); code != exitError {
		t.Fatalf("YAML with no objects must not pass: %d", code)
	}
	for _, args := range [][]string{{}, {"--plan", "p.json", "--manifests", same}, {"--plan", "p.json", "--live", live}} {
		if code, _ := run(args...); code != exitError {
			t.Fatalf("%v: want a usage error, got %d", args, code)
		}
	}
}
