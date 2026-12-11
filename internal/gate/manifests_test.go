package gate

import (
	"strings"
	"testing"
)

const k8sLive = `{"apiVersion":"v1","kind":"List","items":[
 {"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","namespace":"default","uid":"x"},
  "spec":{"replicas":3,"template":{"spec":{"containers":[{"name":"web","image":"nginx:1.27","terminationMessagePath":"/dev/termination-log"}]}}},"status":{"readyReplicas":3}},
 {"apiVersion":"v1","kind":"Service","metadata":{"name":"web","namespace":"default"},"spec":{"type":"ClusterIP","clusterIP":"10.0.0.1","ports":[{"port":80,"protocol":"TCP"}]}},
 {"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"same","namespace":"default","resourceVersion":"9"},"data":{"a":"1"}},
 {"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"data","namespace":"default"},"spec":{}},
 {"apiVersion":"v1","kind":"Namespace","metadata":{"name":"payments"}}
]}`

func k8sEval(t *testing.T, manifests, live, previous string) (Result, map[string]string) {
	t.Helper()
	parse := func(name, s string) []map[string]interface{} {
		if s == "" {
			return nil
		}
		o, err := ParseManifests(name, []byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	l := parse("live", live)
	if l == nil {
		l = []map[string]interface{}{}
	}
	p, sha, err := ManifestPlan(parse("new", manifests), l, parse("previous", previous), "default")
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]string{}
	for _, rc := range p.ResourceChanges {
		actions[rc.Address] = actionName(rc.Change.Actions)
	}
	return Evaluate(p, sha, DefaultPolicy(), Approval{}), actions
}

func hasFinding(r Result, rule, address, text string) bool {
	for _, f := range r.Findings {
		if f.Rule == rule && f.Address == address && strings.Contains(f.Message, text) {
			return true
		}
	}
	return false
}

func TestManifestsRiskyChange(t *testing.T) {
	r, actions := k8sEval(t, `
apiVersion: apps/v1
kind: Deployment
metadata: {name: web}
spec:
  replicas: 0
  template:
    spec:
      hostNetwork: true
      containers:
      - name: web
        image: nginx:1.28
        securityContext: {privileged: true}
---
apiVersion: v1
kind: Service
metadata: {name: web}
spec: {type: LoadBalancer, ports: [{port: 80}]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: ci-admin}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: ci, namespace: default}]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: same}
data: {a: "1"}
`, k8sLive, `
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data}
---
apiVersion: v1
kind: Namespace
metadata: {name: payments}
`)
	want := map[string]string{
		"ClusterRoleBinding/ci-admin": "create", "ConfigMap/default/same": "no-op", "Deployment/default/web": "update",
		"Namespace/payments": "delete", "PersistentVolumeClaim/default/data": "delete", "Service/default/web": "update",
	}
	for k, v := range want {
		if actions[k] != v {
			t.Errorf("%s: action %q, want %q (all: %v)", k, actions[k], v, actions)
		}
	}
	for _, c := range []struct{ rule, address, text string }{
		{"SW011", "Deployment/default/web", "privileged container"},
		{"SW012", "Deployment/default/web", "from 3 to 0"},
		{"SW005", "Service/default/web", "public address"},
		{"SW004", "ClusterRoleBinding/ci-admin", "cluster-admin"},
		{"SW001", "Namespace/payments", "namespace"},
		{"SW001", "PersistentVolumeClaim/default/data", "volume claim"},
	} {
		if !hasFinding(r, c.rule, c.address, c.text) {
			t.Errorf("no %s finding on %s about %q: %+v", c.rule, c.address, c.text, r.Findings)
		}
	}
	if r.Decision == Allow {
		t.Errorf("decision %s, want review or deny", r.Decision)
	}
}

func TestManifestsSafeChangeAllows(t *testing.T) {
	r, actions := k8sEval(t, `
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: default}
spec:
  replicas: 3
  template:
    spec:
      containers: [{name: web, image: "nginx:1.28"}]
`, k8sLive, "")
	if actions["Deployment/default/web"] != "update" || r.Decision != Allow || len(r.Findings) != 0 {
		t.Fatalf("an image bump should pass: %s %v %+v", r.Decision, actions, r.Findings)
	}
}

func TestManifestsOnlyNewRisk(t *testing.T) {
	live := `{"apiVersion":"v1","kind":"Service","metadata":{"name":"lb","namespace":"default"},"spec":{"type":"LoadBalancer","ports":[{"port":80}]}}`
	r, actions := k8sEval(t, "apiVersion: v1\nkind: Service\nmetadata: {name: lb}\nspec: {type: LoadBalancer, ports: [{port: 80}]}\n", live, "")
	if actions["Service/default/lb"] != "no-op" || len(r.Findings) != 0 {
		t.Fatalf("an unchanged public Service is not a new risk: %v %+v", actions, r.Findings)
	}
}

func TestManifestsDeleteNeedsLiveObject(t *testing.T) {
	_, actions := k8sEval(t, "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n",
		`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"a","namespace":"default"}}`,
		"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n---\napiVersion: v1\nkind: Secret\nmetadata: {name: gone-already}\n")
	if _, ok := actions["Secret/default/gone-already"]; ok {
		t.Fatalf("an object the cluster no longer has is not deleted again: %v", actions)
	}
}

func TestManifestsPreviousInWrongNamespace(t *testing.T) {
	prev, _ := ParseManifests("prev", []byte("apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: data}\n"))
	live, _ := ParseManifests("live", []byte(`{"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"data","namespace":"shop"}}`))
	now, _ := ParseManifests("new", []byte("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"))
	if _, _, err := ManifestPlan(now, live, prev, "default"); err == nil || !strings.Contains(err.Error(), "namespace") {
		t.Fatalf("previous objects that match nothing live must stop the gate, not drop the deletions: %v", err)
	}
}

func TestManifestsDroppedFieldIsAChange(t *testing.T) {
	applied := `{\"apiVersion\":\"v1\",\"kind\":\"Service\",\"metadata\":{\"name\":\"lb\",\"namespace\":\"default\"},\"spec\":{\"type\":\"LoadBalancer\",\"loadBalancerSourceRanges\":[\"10.0.0.0/8\"],\"ports\":[{\"port\":80}]}}`
	live := `{"apiVersion":"v1","kind":"Service","metadata":{"name":"lb","namespace":"default","annotations":{"kubectl.kubernetes.io/last-applied-configuration":"` + applied + `"}},
	  "spec":{"type":"LoadBalancer","loadBalancerSourceRanges":["10.0.0.0/8"],"clusterIP":"10.1.2.3","ports":[{"port":80,"protocol":"TCP"}]}}`
	for name, manifest := range map[string]string{
		"dropped":       "apiVersion: v1\nkind: Service\nmetadata: {name: lb}\nspec: {type: LoadBalancer, ports: [{port: 80}]}\n",
		"explicit null": "apiVersion: v1\nkind: Service\nmetadata: {name: lb}\nspec: {type: LoadBalancer, loadBalancerSourceRanges: null, ports: [{port: 80}]}\n",
	} {
		r, actions := k8sEval(t, manifest, live, "")
		if actions["Service/default/lb"] != "update" || !hasFinding(r, "SW005", "Service/default/lb", "public address") {
			t.Errorf("%s: removing the source ranges opens the Service: %v %+v", name, actions, r.Findings)
		}
	}
	r, actions := k8sEval(t, "apiVersion: v1\nkind: Service\nmetadata: {name: lb}\nspec: {type: LoadBalancer, loadBalancerSourceRanges: [10.0.0.0/8], ports: [{port: 80}]}\n", live, "")
	if actions["Service/default/lb"] != "no-op" || len(r.Findings) != 0 {
		t.Errorf("the same Service applied again changes nothing: %v %+v", actions, r.Findings)
	}
}

func TestManifestsDigestIgnoresStatus(t *testing.T) {
	m, _ := ParseManifests("new", []byte("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata: {k: v}\n"))
	sha := func(rv string) string {
		l, _ := ParseManifests("live", []byte(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"a","namespace":"default","resourceVersion":"`+rv+`"},"data":{"k":"old"},"status":{"x":"`+rv+`"}}`))
		_, s, err := ManifestPlan(m, l, nil, "default")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if sha("1") != sha("2") {
		t.Fatal("an approval must survive the cluster bumping resourceVersion or status")
	}
}

func TestInferNamespaceAndArrays(t *testing.T) {
	o, err := ParseManifests("arr", []byte(`[{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"a","namespace":"shop"}},{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"shop"}}]`))
	if err != nil || len(o) != 2 {
		t.Fatalf("a JSON array of objects is read: %v %d", err, len(o))
	}
	if ns := InferNamespace(o); ns != "shop" {
		t.Fatalf("InferNamespace = %q", ns)
	}
}

func TestParseManifestsErrors(t *testing.T) {
	for name, in := range map[string]string{
		"no kind":    "apiVersion: v1\nmetadata: {name: a}\n",
		"no name":    "apiVersion: v1\nkind: ConfigMap\nmetadata: {}\n",
		"not object": "- a\n- b\n",
		"bad yaml":   "kind: [\n",
	} {
		if _, err := ParseManifests(name, []byte(in)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	two := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, namespace: default}\n"
	o, err := ParseManifests("dup", []byte(two))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ManifestPlan(o, []map[string]interface{}{}, nil, "default"); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("the same object twice must be refused: %v", err)
	}
}

func TestManifestsWithoutLastApplied(t *testing.T) {
	// Helm, Argo CD and server-side apply leave no last-applied record.
	live := `{"apiVersion":"v1","kind":"Service","metadata":{"name":"lb","namespace":"default","annotations":{"meta.helm.sh/release-name":"shop"}},
	  "spec":{"type":"LoadBalancer","loadBalancerSourceRanges":["10.0.0.0/8"],"clusterIP":"10.1.2.3","ports":[{"port":80,"protocol":"TCP"}]}}`
	l, _ := ParseManifests("live", []byte(live))
	m, _ := ParseManifests("new", []byte("apiVersion: v1\nkind: Service\nmetadata: {name: lb}\nspec: {type: LoadBalancer, ports: [{port: 80}]}\n"))
	_, _, stats, err := ManifestChanges(ManifestInput{Manifests: m, Live: l, Namespace: "default"})
	if err != nil || stats.Unseen != 1 {
		t.Errorf("without a record of the last apply, the gate must say removals can't be seen: %+v %v", stats, err)
	}
	prev, _ := ParseManifests("prev", []byte("apiVersion: v1\nkind: Service\nmetadata: {name: lb}\nspec: {type: LoadBalancer, loadBalancerSourceRanges: [10.0.0.0/8], ports: [{port: 80}]}\n"))
	p, sha, stats, err := ManifestChanges(ManifestInput{Manifests: m, Live: l, Previous: prev, Namespace: "default"})
	if err != nil || stats.Unseen != 0 {
		t.Fatalf("with --previous the removal is known: %+v %v", stats, err)
	}
	if r := Evaluate(p, sha, DefaultPolicy(), Approval{}); !hasFinding(r, "SW005", "Service/default/lb", "public address") {
		t.Errorf("a Helm upgrade that drops the source range opens the Service: %+v", r.Findings)
	}
	applied, _ := ParseManifests("applied", []byte(`{"apiVersion":"v1","kind":"Service","metadata":{"name":"lb","namespace":"default"},"spec":{"type":"LoadBalancer","clusterIP":"10.1.2.3","ports":[{"port":80,"protocol":"TCP"}]}}`))
	p, sha, _, _ = ManifestChanges(ManifestInput{Manifests: m, Live: l, Applied: applied, Namespace: "default"})
	if r := Evaluate(p, sha, DefaultPolicy(), Approval{}); !hasFinding(r, "SW005", "Service/default/lb", "public address") {
		t.Errorf("the cluster's dry run removing the range opens the Service: %+v", r.Findings)
	}
	r, actions := k8sEval(t, "apiVersion: v1\nkind: Service\nmetadata: {name: lb}\nspec: {type: LoadBalancer, loadBalancerSourceRanges: [10.0.0.0/8], ports: [{port: 80}]}\nstatus: {}\n", live, "")
	if actions["Service/default/lb"] != "no-op" || len(r.Findings) != 0 {
		t.Errorf("the same Service, with status: {} as kubectl create writes it, changes nothing: %v %+v", actions, r.Findings)
	}
}

func TestManifestsContainersByName(t *testing.T) {
	applied := `{\"apiVersion\":\"apps/v1\",\"kind\":\"Deployment\",\"metadata\":{\"name\":\"web\",\"namespace\":\"default\"},\"spec\":{\"template\":{\"spec\":{\"containers\":[{\"name\":\"app\",\"image\":\"a\",\"securityContext\":{\"privileged\":true}},{\"name\":\"side\",\"image\":\"s\"}]}}}}`
	live := `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","namespace":"default","annotations":{"kubectl.kubernetes.io/last-applied-configuration":"` + applied + `"}},
	  "spec":{"template":{"spec":{"containers":[{"name":"app","image":"a","securityContext":{"privileged":true},"resources":{"limits":{"cpu":"1"}}},{"name":"side","image":"s"}]}}}}`
	r, _ := k8sEval(t, "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\nspec:\n  template:\n    spec:\n      containers:\n      - {name: side, image: s}\n      - {name: app, image: a, securityContext: {privileged: true}, resources: {limits: {cpu: 1}}}\n", live, "")
	if len(r.Findings) != 0 {
		t.Errorf("reordering containers adds no risk: %+v", r.Findings)
	}
}

func TestManifestsDigestIgnoresClusterDrift(t *testing.T) {
	m, _ := ParseManifests("new", []byte("apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\nspec: {template: {spec: {containers: [{name: a, image: b}]}}}\n"))
	sha := func(replicas, extra string) string {
		l, _ := ParseManifests("live", []byte(`{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","namespace":"default"},"spec":{"replicas":`+replicas+`,"template":{"spec":{"containers":[{"name":"a","image":"old"}]}}}}`+extra+`]}`))
		_, s, err := ManifestPlan(m, l, nil, "default")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if sha("3", "") != sha("5", `,{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"default"}}`) {
		t.Fatal("an autoscaler or an unrelated pod must not void an approval")
	}
}

func TestManifestsFourthRound(t *testing.T) {
	parse := func(s string) []map[string]interface{} {
		o, err := ParseManifests("t", []byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	// An injected sidecar listed before the app container, with --previous, is not a change.
	m := parse("apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\nspec: {template: {spec: {containers: [{name: app, image: a, resources: {requests: {cpu: 0.5, memory: 1024Mi}}}]}}}\n")
	live := parse(`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","namespace":"default"},"spec":{"template":{"spec":{"containers":[{"name":"istio-proxy","image":"proxy"},{"name":"app","image":"a","resources":{"requests":{"cpu":"500m","memory":"1Gi"}}}]}}}}`)
	p, _, _, err := ManifestChanges(ManifestInput{Manifests: m, Live: live, Previous: m, Namespace: "default"})
	if err != nil || p.ResourceChanges[0].Change.Actions[0] != "no-op" {
		t.Fatalf("a sidecar first and 0.5 written as 500m are no change: %v %v", p.ResourceChanges[0].Change.Actions, err)
	}
	// A list with no merge key is replaced whole, so a dropped resourceNames widens the grant.
	role := parse("apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {name: r}\nrules: [{apiGroups: [''], resources: [secrets], verbs: [get]}]\n")
	liveRole := parse(`{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"name":"r","namespace":"default"},"rules":[{"apiGroups":[""],"resources":["secrets"],"verbs":["get"],"resourceNames":["one"]}]}`)
	p, _, _, _ = ManifestChanges(ManifestInput{Manifests: role, Live: liveRole, Previous: role, Namespace: "default"})
	if rules := objList(obj(obj(p.ResourceChanges[0].Change.After)["manifest"])["rules"]); len(rules) != 1 || rules[0]["resourceNames"] != nil {
		t.Fatalf("the new rule replaces the old one whole: %v", rules)
	}
	// A client-side dry run can't see removals on an object with no last-applied record.
	_, _, stats, _ := ManifestChanges(ManifestInput{Manifests: role, Live: liveRole, Applied: liveRole, Namespace: "default"})
	if stats.Unseen != 1 {
		t.Fatalf("Unseen = %d, want 1", stats.Unseen)
	}
	// Deleting an autoscaled workload keeps its approval when the autoscaler moves.
	prev := parse("apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: gone}\nspec: {template: {spec: {containers: [{name: a, image: b}]}}}\n---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\n")
	sha := func(n string) string {
		l := parse(`{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c","namespace":"default"}},{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"gone","namespace":"default"},"spec":{"replicas":` + n + `,"template":{"spec":{"containers":[{"name":"a","image":"b"}]}}}}]}`)
		_, s, _, err := ManifestChanges(ManifestInput{Manifests: prev[1:], Live: l, Previous: prev, Namespace: "default"})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if sha("4") != sha("6") {
		t.Fatal("an autoscaler moving replicas must not void the approval for deleting the workload")
	}
}

func TestMovingImage(t *testing.T) {
	for img, want := range map[string]bool{
		"nginx": true, "nginx:latest": true, "reg.example.com:5000/app": true, "reg.example.com:5000/app:latest": true,
		"nginx:1.27": false, "reg.example.com:5000/app:2.1": false, "nginx@sha256:abc": false, "ghcr.io/x/y:v1@sha256:abc": false,
	} {
		if unpinned(img) != want {
			t.Errorf("unpinned(%q) = %v, want %v", img, !want, want)
		}
	}
	dep := func(image string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\nspec: {template: {spec: {containers: [{name: web, image: \"" + image + "\"}]}}}\n"
	}
	live := func(image string) string {
		return `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","namespace":"default"},"spec":{"template":{"spec":{"containers":[{"name":"web","image":"` + image + `"}]}}}}`
	}
	if r, _ := k8sEval(t, dep("nginx:latest"), "", ""); !hasFinding(r, "SW019", "Deployment/default/web", "nginx:latest") {
		t.Errorf("a new workload on :latest is flagged: %+v", r.Findings)
	}
	if r, _ := k8sEval(t, dep("nginx"), live("nginx:1.27"), ""); !hasFinding(r, "SW019", "Deployment/default/web", "a tag that moves") {
		t.Errorf("a pinned image changed to no tag is flagged: %+v", r.Findings)
	}
	if r, _ := k8sEval(t, dep("nginx:latest"), live("nginx"), ""); hasFinding(r, "SW019", "Deployment/default/web", "") {
		t.Errorf("an image that already moved is not flagged again: %+v", r.Findings)
	}
	if r, _ := k8sEval(t, dep("nginx:1.28"), live("nginx:latest"), ""); len(r.Findings) != 0 {
		t.Errorf("pinning an image is fine: %+v", r.Findings)
	}
}
