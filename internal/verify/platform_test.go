package verify

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

	for _, ok := range []string{"sql instances describe main-db", "gcloud compute instances describe vm --zone us-central1-a", "run services describe site --region us-central1", "beta run services describe site", "deploy releases describe r1 --delivery-pipeline p --region us-central1",
		"compute project-info describe", "app describe", "compute instance-groups managed resize-requests describe rr-1 --group g --zone z", "projects describe p --project-number-hint=1"} {
		if _, err := describeArgs(ok); err != nil {
			t.Errorf("%q should be allowed: %v", ok, err)
		}
	}
	for _, bad := range []string{"sql instances delete main-db", "compute instances list", "sql instances describe x --format=yaml", "sql instances describe x --project=p", "",
		"compute instances delete describe --zone us-central1-a", "compute instances stop vm describe", "compute instances list --filter name=describe",
		"compute instances add-iam-policy-binding describe --member allUsers", "describe", "compute instances --zone z describe vm"} {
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

func TestStatefulSetRollout(t *testing.T) {
	sts := func(strategy string, replicas, updated, ready int, cur, upd string) []byte {
		return []byte(fmt.Sprintf(`{"kind":"StatefulSet","metadata":{"generation":2},"spec":{"replicas":%d,"updateStrategy":%s},"status":{"observedGeneration":2,"replicas":%d,"updatedReplicas":%d,"readyReplicas":%d,"currentRevision":%q,"updateRevision":%q}}`,
			replicas, strategy, replicas, updated, ready, cur, upd))
	}
	rolling := `{"type":"RollingUpdate"}`
	canary := `{"type":"RollingUpdate","rollingUpdate":{"partition":2}}`
	if _, err := rolledOut(sts(rolling, 3, 3, 3, "b", "b")); err != nil {
		t.Errorf("a finished rollout should pass: %v", err)
	}
	if _, err := rolledOut(sts(rolling, 3, 1, 3, "a", "b")); err == nil {
		t.Error("a rollout in progress must fail")
	}
	if _, err := rolledOut(sts(rolling, 3, 3, 3, "a", "b")); err == nil || strings.Contains(err.Error(), "3 of 3") {
		t.Errorf("revisions that differ must fail with a message that makes sense: %v", err)
	}
	if msg, err := rolledOut(sts(canary, 3, 1, 3, "a", "b")); err != nil || !strings.Contains(msg, "partition 2") {
		t.Errorf("a finished canary should pass: %q %v", msg, err)
	}
	if _, err := rolledOut(sts(canary, 3, 0, 3, "a", "b")); err == nil {
		t.Error("a canary that has not moved must fail")
	}
	if _, err := rolledOut(sts(`{"type":"OnDelete"}`, 3, 0, 3, "a", "b")); err == nil || !strings.Contains(err.Error(), "OnDelete") {
		t.Errorf("OnDelete needs its own message: %v", err)
	}
}

func TestK8sAbsentNeedsARealNamespace(t *testing.T) {
	gone := `echo 'Error from server (NotFound): cronjobs.batch "legacy" not found' >&2; exit 1`
	check := &K8sResourceCheck{Kind: "cronjob", Name: "legacy", Namespace: "shpo", Absent: true}

	fakeCLI(t, &kubectlCLI, `case "$2" in namespace) echo 'Error from server (NotFound): namespaces "shpo" not found' >&2; exit 1;; esac; `+gone)
	if _, err := check.check(); err == nil || !strings.Contains(err.Error(), "namespace shpo does not exist") {
		t.Errorf("a namespace that does not exist must not pass an absent check: %v", err)
	}
	fakeCLI(t, &kubectlCLI, `case "$2" in namespace) echo namespace/shpo; exit 0;; esac; `+gone)
	if _, err := check.check(); err != nil {
		t.Errorf("absent should pass in a real namespace: %v", err)
	}
	fakeCLI(t, &kubectlCLI, `case "$2" in namespace) echo 'Error from server (Forbidden): namespaces "shpo" is forbidden' >&2; exit 1;; esac; `+gone)
	if msg, err := check.check(); err != nil || !strings.Contains(msg, "could not confirm") {
		t.Errorf("a reader who can't see namespaces passes with a note: %q %v", msg, err)
	}
}

func TestPlatformFieldsAreWarnedAbout(t *testing.T) {
	t.Setenv("VERIFY_KUBECONFIG", "/tmp/k")
	t.Setenv("GCP_PROJECT", "p")
	p := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(p, []byte(`checks:
  - name: a
    k8s_resource: { kind: deployment, name: web, kubeconfig: "${VERIFY_KUBECONFIG}" }
  - name: b
    gcp_resource: { describe: sql instances describe main-db, project: "${GCP_PROJECT}" }
`), 0o644)
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(s.Warnings, "\n"); !strings.Contains(got, "VERIFY_KUBECONFIG") || !strings.Contains(got, "GCP_PROJECT") {
		t.Errorf("warnings = %q", got)
	}
}

func TestGCPAbsentIsAboutTheResource(t *testing.T) {
	// The instance named in a flag is the thing that is missing, not the database.
	fakeCLI(t, &gcloudCLI, `echo "ERROR: (gcloud.sql.databases.describe) HTTPError 404: The Cloud SQL instance does not exist." >&2; exit 1`)
	child := &GCPResourceCheck{Describe: "sql databases describe orders --instance=main-bd", Absent: true}
	if _, err := child.check(); err == nil || !strings.Contains(err.Error(), "parent") {
		t.Errorf("a missing parent must not pass an absent check: %v", err)
	}
	fakeCLI(t, &gcloudCLI, `echo "ERROR: (gcloud.sql.databases.describe) HTTPError 404: Not Found: database orders" >&2; exit 1`)
	if _, err := child.check(); err != nil {
		t.Errorf("absent should pass when gcloud names the resource: %v", err)
	}
	// The parent's name contains the resource's name; that is still about the parent.
	fakeCLI(t, &gcloudCLI, `echo "ERROR: (gcloud.sql.databases.describe) HTTPError 404: instance prod-db was not found" >&2; exit 1`)
	if _, err := (&GCPResourceCheck{Describe: "sql databases describe prod --instance=prod-db", Absent: true}).check(); err == nil {
		t.Error("a name found only inside the parent's name must not pass")
	}
	// With only a place in the flags there is no parent to mistype.
	fakeCLI(t, &gcloudCLI, `echo "ERROR: (gcloud.compute.instances.describe) Could not fetch resource: was not found" >&2; exit 1`)
	if _, err := (&GCPResourceCheck{Describe: "compute instances describe old-vm --zone us-central1-a", Absent: true}).check(); err != nil {
		t.Errorf("absent should pass: %v", err)
	}
}

func TestSlowCLIRespectsTimeout(t *testing.T) {
	// The wrapper exits when killed; its child keeps the output open, as gcloud's Python does.
	fakeCLI(t, &gcloudCLI, `sleep 30 & wait`)
	start := time.Now()
	_, err := (&GCPResourceCheck{Describe: "sql instances describe main-db", Timeout: time.Second}).check()
	if err == nil || time.Since(start) > 10*time.Second {
		t.Errorf("the timeout must hold: %v after %s", err, time.Since(start))
	}
}

func TestDaemonSetOnDelete(t *testing.T) {
	_, err := rolledOut([]byte(`{"kind":"DaemonSet","metadata":{"generation":1},"spec":{"updateStrategy":{"type":"OnDelete"}},"status":{"observedGeneration":1,"desiredNumberScheduled":3}}`))
	if err == nil || !strings.Contains(err.Error(), "OnDelete") {
		t.Errorf("OnDelete needs its own message: %v", err)
	}
}
