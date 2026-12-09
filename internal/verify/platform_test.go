package verify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeCLI(t *testing.T, target *string, script string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "cli")
	os.WriteFile(p, []byte("#!/bin/sh\n"+script), 0o755)
	old := *target
	*target = p
	t.Cleanup(func() { *target = old })
}

const deployJSON = `{"kind":"Deployment","metadata":{"generation":4},"spec":{"replicas":3,"template":{"spec":{"containers":[{"image":"web:2"}]}}},"status":{"observedGeneration":%s,"replicas":%s,"updatedReplicas":%s,"availableReplicas":%s}}`

func deployment(gen, replicas, updated, available string) string {
	out := deployJSON
	for _, v := range []string{gen, replicas, updated, available} {
		out = strings.Replace(out, "%s", v, 1)
	}
	return "cat <<'EOF'\n" + out + "\nEOF\n"
}

func TestK8sResource(t *testing.T) {
	fakeCLI(t, &kubectlCLI, deployment("4", "3", "3", "3"))
	ok := &K8sResourceCheck{Kind: "deployment", Name: "web", Namespace: "shop", RolledOut: true,
		Expect: asserts(t, `[{path: "spec.template.spec.containers[0].image", equals: "web:2"}]`)}
	if msg, err := ok.check(); err != nil || !strings.Contains(msg, "finished rolling out") {
		t.Errorf("should pass: %q %v", msg, err)
	}
	wrong := &K8sResourceCheck{Kind: "deployment", Name: "web", Expect: asserts(t, `[{path: "spec.template.spec.containers[0].image", equals: "web:3"}]`)}
	if _, err := wrong.check(); err == nil {
		t.Error("the wrong image must fail")
	}
	if _, err := (&K8sResourceCheck{Kind: "deployment", Name: "web", Absent: true}).check(); err == nil {
		t.Error("absent must fail while the object exists")
	}

	for name, script := range map[string]string{
		"old replicas still running": deployment("4", "4", "3", "3"),
		"not all updated":            deployment("4", "3", "1", "3"),
		"not all available":          deployment("4", "3", "3", "2"),
		"controller behind":          deployment("3", "3", "3", "3"),
	} {
		fakeCLI(t, &kubectlCLI, script)
		if _, err := (&K8sResourceCheck{Kind: "deployment", Name: "web", RolledOut: true}).check(); err == nil {
			t.Errorf("%s: a rollout in progress must fail", name)
		}
	}

	fakeCLI(t, &kubectlCLI, `echo '{"kind":"ConfigMap","metadata":{"generation":0},"status":{}}'`)
	if _, err := (&K8sResourceCheck{Kind: "configmap", Name: "c", RolledOut: true}).check(); err == nil {
		t.Error("rolled_out on a ConfigMap must fail")
	}

	fakeCLI(t, &kubectlCLI, `echo 'Error from server (NotFound): deployments.apps "web" not found' >&2; exit 1`)
	if _, err := (&K8sResourceCheck{Kind: "deployment", Name: "web"}).check(); err == nil {
		t.Error("a missing object must fail")
	}
	if _, err := (&K8sResourceCheck{Kind: "deployment", Name: "web", Absent: true}).check(); err != nil {
		t.Errorf("absent should pass when it is gone: %v", err)
	}

	// None of these show the object is gone.
	for _, stderr := range []string{
		`error: You must be logged in to the server (Unauthorized)`,
		`Error from server (Forbidden): deployments.apps "web" is forbidden`,
		`error: the server doesn't have a resource type "deploymentz"`,
		`Unable to connect to the server: dial tcp: lookup cluster: no such host`,
	} {
		fakeCLI(t, &kubectlCLI, "echo '"+strings.ReplaceAll(stderr, "'", "")+"' >&2; exit 1")
		if _, err := (&K8sResourceCheck{Kind: "deployment", Name: "web", Absent: true}).check(); err == nil {
			t.Errorf("%q must not count as absent", stderr)
		}
	}

	if _, err := (&K8sResourceCheck{Kind: "deployment", Name: "--all"}).check(); err == nil {
		t.Error("a name that is a flag must be refused")
	}
}

func TestGCPResource(t *testing.T) {
	fakeCLI(t, &gcloudCLI, `echo "$@" > "$(dirname "$0")/args"; echo '{"name":"main-db","settings":{"backupConfiguration":{"enabled":true}}}'`)
	ok := &GCPResourceCheck{Describe: "sql instances describe main-db", Project: "shop-prod",
		Expect: asserts(t, `[{path: settings.backupConfiguration.enabled, equals: true}]`)}
	if _, err := ok.check(); err != nil {
		t.Errorf("should pass: %v", err)
	}
	args, _ := os.ReadFile(filepath.Join(filepath.Dir(gcloudCLI), "args"))
	if got := strings.TrimSpace(string(args)); got != "sql instances describe main-db --format=json --quiet --project shop-prod" {
		t.Errorf("gcloud was called with %q", got)
	}
	if _, err := (&GCPResourceCheck{Describe: "sql instances describe main-db", Absent: true}).check(); err == nil {
		t.Error("absent must fail while the resource exists")
	}

	for _, bad := range []string{"sql instances delete main-db", "compute instances list", "sql instances describe x --format=yaml", "sql instances describe x --project=p", ""} {
		if _, err := (&GCPResourceCheck{Describe: bad}).check(); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}

	fakeCLI(t, &gcloudCLI, `echo "ERROR: (gcloud.sql.instances.describe) HTTPError 404: The Cloud SQL instance does not exist." >&2; exit 1`)
	if _, err := (&GCPResourceCheck{Describe: "sql instances describe main-db"}).check(); err == nil {
		t.Error("a missing resource must fail")
	}
	if _, err := (&GCPResourceCheck{Describe: "sql instances describe main-db", Absent: true}).check(); err != nil {
		t.Errorf("absent should pass when it is gone: %v", err)
	}

	// A typo in the project, a permission error and a login error prove nothing.
	for _, stderr := range []string{
		`ERROR: (gcloud.compute.instances.describe) Could not fetch resource: - The resource projects/typo was not found`,
		`ERROR: (gcloud.sql.instances.describe) PERMISSION_DENIED: NOT_FOUND or no permission`,
		`ERROR: (gcloud.sql.instances.describe) You do not currently have an active account selected.`,
	} {
		fakeCLI(t, &gcloudCLI, `echo "`+stderr+`" >&2; exit 1`)
		if _, err := (&GCPResourceCheck{Describe: "sql instances describe main-db", Absent: true}).check(); err == nil {
			t.Errorf("%q must not count as absent", stderr)
		}
	}
}

func TestPlatformChecksLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(p, []byte(`checks:
  - name: web rolled out
    k8s_resource: { kind: deployment, name: web, namespace: shop, rolled_out: true }
  - name: old job is gone
    k8s_resource: { kind: cronjob, name: legacy, absent: true }
  - name: db has backups
    gcp_resource:
      describe: sql instances describe main-db
      expect: [{ path: settings.backupConfiguration.enabled, equals: true }]
`), 0o644)
	if _, err := Load(p); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`k8s_resource: { kind: deployment }`,
		`k8s_resource: { kind: deployment, name: web, absent: true, rolled_out: true }`,
		`gcp_resource: { describe: sql instances delete main-db }`,
		`gcp_resource: { describe: sql instances describe x, absent: true, expect: [{ path: a, equals: b }] }`,
	} {
		os.WriteFile(p, []byte("checks:\n  - name: x\n    "+bad+"\n"), 0o644)
		if _, err := Load(p); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}
