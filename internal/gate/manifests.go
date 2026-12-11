package gate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"sort"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"
	"gopkg.in/yaml.v3"
)

// Kinds that live outside any namespace. Any other kind without a namespace takes the default one.
var clusterScoped = map[string]bool{
	"Namespace": true, "Node": true, "PersistentVolume": true, "ClusterRole": true, "ClusterRoleBinding": true,
	"CustomResourceDefinition": true, "StorageClass": true, "PriorityClass": true, "IngressClass": true,
	"RuntimeClass": true, "APIService": true, "ValidatingWebhookConfiguration": true,
	"MutatingWebhookConfiguration": true, "ValidatingAdmissionPolicy": true,
	"ValidatingAdmissionPolicyBinding": true, "CSIDriver": true, "VolumeSnapshotClass": true,
	"CertificateSigningRequest": true, "VolumeAttachment": true, "FlowSchema": true,
	"PriorityLevelConfiguration": true, "ClusterIssuer": true, "ClusterPolicy": true,
}

// ParseManifests reads Kubernetes objects from YAML (one or more documents) or JSON, including the
// List that `kubectl get -o json` prints.
func ParseManifests(name string, raw []byte) ([]map[string]interface{}, error) {
	var out []map[string]interface{}
	docN := 0
	var add func(doc map[string]interface{}) error
	add = func(doc map[string]interface{}) error {
		if doc == nil {
			return nil
		}
		if strings.HasSuffix(str(doc["kind"]), "List") && doc["items"] != nil {
			for _, item := range objList(doc["items"]) {
				if err := add(item); err != nil {
					return err
				}
			}
			return nil
		}
		meta := obj(doc["metadata"])
		if doc["resource_changes"] != nil || doc["planned_values"] != nil || doc["format_version"] != nil {
			return fmt.Errorf("%s is a Terraform plan, not Kubernetes YAML; pass it with --plan", name)
		}
		if str(doc["kind"]) == "" || (str(meta["name"]) == "" && str(meta["generateName"]) == "") {
			return fmt.Errorf("%s has an object without a kind or a name (document %d), so it can't be judged", name, docN)
		}
		out = append(out, doc)
		return nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	for docN = 1; ; docN++ {
		var doc interface{}
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s is not Kubernetes YAML or JSON: %w", name, err)
		}
		if doc == nil {
			continue
		}
		docs := []interface{}{jsonish(doc)}
		if list, ok := docs[0].([]interface{}); ok {
			docs = list
		}
		for _, d := range docs {
			m, ok := d.(map[string]interface{})
			if !ok {
				return nil, fmt.Errorf("%s has a document that is not an object, so it can't be judged", name)
			}
			if err := add(m); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// jsonish turns what yaml.v3 decodes into the types encoding/json would give, so the rules see
// one shape: numbers as float64, maps keyed by string.
func jsonish(v interface{}) interface{} {
	switch x := v.(type) {
	case map[string]interface{}:
		for k, e := range x {
			x[k] = jsonish(e)
		}
		return x
	case map[interface{}]interface{}:
		m := map[string]interface{}{}
		for k, e := range x {
			m[fmt.Sprint(k)] = jsonish(e)
		}
		return m
	case []interface{}:
		for i, e := range x {
			x[i] = jsonish(e)
		}
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case uint64:
		return float64(x)
	}
	return v
}

func objectKey(o map[string]interface{}, namespace string) (key, address string) {
	kind, meta := str(o["kind"]), obj(o["metadata"])
	name := str(meta["name"])
	if name == "" {
		name = str(meta["generateName"]) + "*"
	}
	ns := str(meta["namespace"])
	if clusterScoped[kind] {
		ns = ""
	} else if ns == "" {
		ns = namespace
	}
	if ns == "" {
		return kind + "/" + name, kind + "/" + name
	}
	return kind + "/" + ns + "/" + name, kind + "/" + ns + "/" + name
}

// predict is the object after an apply: the live one with what the manifest sets laid over it, less
// what an earlier apply set (ref) and the manifest no longer does.
func predict(live, want, ref interface{}) interface{} {
	switch w := want.(type) {
	case map[string]interface{}:
		l, _ := live.(map[string]interface{})
		r, _ := ref.(map[string]interface{})
		out := map[string]interface{}{}
		for k, v := range l {
			out[k] = v
		}
		for k, rv := range r {
			if _, kept := w[k]; kept {
				continue
			}
			// For a map such as annotations, only the keys the last apply set go.
			if rm, ok := rv.(map[string]interface{}); ok {
				if lm, ok := l[k].(map[string]interface{}); ok {
					out[k] = predict(lm, map[string]interface{}{}, rm)
					continue
				}
			}
			delete(out, k)
		}
		for k, v := range w {
			if v == nil {
				delete(out, k)
				continue
			}
			out[k] = predict(l[k], v, r[k])
		}
		return out
	case []interface{}:
		l, _ := live.([]interface{})
		key := mergeKey(l, w)
		if key == "" {
			// Kubernetes replaces a list with no merge key whole.
			return w
		}
		lb, rb, wb := keyed(l, key), keyed(ref, key), keyed(w, key)
		var out []interface{}
		// Live order first, as the server keeps it; entries something else added, such as an
		// injected sidecar, stay unless the last apply set them.
		for _, e := range l {
			id := fmt.Sprint(obj(e)[key])
			if we, mine := wb[id]; mine {
				out = append(out, predict(e, we, rb[id]))
			} else if _, had := rb[id]; !had {
				out = append(out, e)
			}
		}
		for _, e := range w {
			if _, there := lb[fmt.Sprint(obj(e)[key])]; !there {
				out = append(out, e)
			}
		}
		return out
	}
	return want
}

// withNamespace fills in the namespace an object without one is applied to.
func withNamespace(o map[string]interface{}, namespace string) map[string]interface{} {
	meta := obj(o["metadata"])
	if o == nil || clusterScoped[str(o["kind"])] || str(meta["namespace"]) != "" {
		return o
	}
	c, m := map[string]interface{}{}, map[string]interface{}{}
	for k, v := range o {
		c[k] = v
	}
	for k, v := range meta {
		m[k] = v
	}
	m["namespace"] = namespace
	c["metadata"] = m
	return c
}

// mergeKey is the field Kubernetes merges a list of objects by, when every entry has it once.
func mergeKey(lists ...[]interface{}) string {
	for _, key := range []string{"name", "containerPort", "mountPath", "devicePath", "port", "ip"} {
		ok := true
		for _, l := range lists {
			if keyed(l, key) == nil {
				ok = false
			}
		}
		if ok {
			return key
		}
	}
	return ""
}

func keyed(v interface{}, key string) map[string]interface{} {
	l, _ := v.([]interface{})
	out := map[string]interface{}{}
	for _, e := range l {
		m, isObj := e.(map[string]interface{})
		if !isObj || m[key] == nil {
			return nil
		}
		out[fmt.Sprint(m[key])] = e
	}
	if len(out) != len(l) {
		return nil
	}
	return out
}

// compact drops empty values, which the API server leaves out when it stores an object.
func compact(v interface{}) interface{} {
	switch x := v.(type) {
	case map[string]interface{}:
		out := map[string]interface{}{}
		for k, e := range x {
			if c := compact(e); c != nil {
				out[k] = c
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case []interface{}:
		var out []interface{}
		for _, e := range x {
			out = append(out, compact(e))
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case string:
		if x == "" {
			return nil
		}
	}
	return v
}

// removalsSeen reports whether the way the change was worked out can see settings it removes.
// kubectl apply removes only what its last-applied record lists; server-side apply only what
// its own field manager applied.
func removalsSeen(live map[string]interface{}, dryRun, serverSide bool, manager string) bool {
	if !serverSide {
		return lastApplied(live) != nil
	}
	if !dryRun {
		return false
	}
	if manager == "" {
		manager = "kubectl"
	}
	for _, f := range objList(obj(live["metadata"])["managedFields"]) {
		if str(f["operation"]) == "Apply" && str(f["manager"]) != manager {
			return false
		}
	}
	return true
}

var quantityUnits = map[string]float64{"m": 1e-3, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15, "E": 1e18,
	"Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30, "Ti": 1 << 40, "Pi": 1 << 50, "Ei": 1 << 60}

// quantities rewrites resource amounts as numbers, as the API server stores 0.5 as 500m.
func quantities(v interface{}) interface{} {
	switch x := v.(type) {
	case map[string]interface{}:
		out := map[string]interface{}{}
		for k, e := range x {
			if k == "requests" || k == "limits" || k == "capacity" || k == "hard" {
				if m, ok := e.(map[string]interface{}); ok {
					q := map[string]interface{}{}
					for name, amount := range m {
						q[name] = quantity(amount)
					}
					out[k] = q
					continue
				}
			}
			out[k] = quantities(e)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(x))
		for i, e := range x {
			out[i] = quantities(e)
		}
		return out
	}
	return v
}

func quantity(v interface{}) interface{} {
	s := strings.TrimSpace(fmt.Sprint(v))
	for _, unit := range []string{"Ki", "Mi", "Gi", "Ti", "Pi", "Ei", "m", "k", "M", "G", "T", "P", "E"} {
		if n, ok := strings.CutSuffix(s, unit); ok {
			var f float64
			if _, err := fmt.Sscan(n, &f); err == nil {
				return math.Round(f*quantityUnits[unit]*1000) / 1000
			}
			return v
		}
	}
	var f float64
	if _, err := fmt.Sscan(s, &f); err == nil {
		return math.Round(f*1000) / 1000
	}
	return v
}

// lastApplied is what kubectl apply recorded the last time, which is how it knows what to remove.
func lastApplied(live map[string]interface{}) map[string]interface{} {
	var doc map[string]interface{}
	if s := str(obj(obj(live["metadata"])["annotations"])["kubectl.kubernetes.io/last-applied-configuration"]); s != "" {
		json.Unmarshal([]byte(s), &doc)
	}
	return doc
}

// volatile fields change without anyone deploying, so they stay out of the approval digest.
func steady(o map[string]interface{}) map[string]interface{} {
	out := map[string]interface{}{}
	for k, v := range o {
		if k != "status" {
			out[k] = v
		}
	}
	meta := map[string]interface{}{}
	for k, v := range obj(o["metadata"]) {
		switch k {
		case "resourceVersion", "managedFields", "uid", "generation", "creationTimestamp", "selfLink":
		default:
			meta[k] = v
		}
	}
	if ann := obj(meta["annotations"]); ann != nil {
		kept := map[string]interface{}{}
		for k, v := range ann {
			if k != "kubectl.kubernetes.io/last-applied-configuration" {
				kept[k] = v
			}
		}
		meta["annotations"] = kept
	}
	out["metadata"] = meta
	return out
}

// InferNamespace is the one namespace every namespaced live object shares, or "".
func InferNamespace(live []map[string]interface{}) string {
	ns := ""
	for _, o := range live {
		if clusterScoped[str(o["kind"])] {
			continue
		}
		n := str(obj(o["metadata"])["namespace"])
		if n == "" || (ns != "" && n != ns) {
			return ""
		}
		ns = n
	}
	return ns
}

// ManifestInput is a deploy of Kubernetes manifests. Applied, when given, is the API server's own
// dry run of the apply; without it the result is worked out here.
type ManifestInput struct {
	Manifests, Live, Previous, Applied []map[string]interface{}
	Namespace                          string
	ServerSide                         bool   // the dry run used server-side apply
	FieldManager                       string // and applied as this manager
}

// ManifestStats says how much of a manifest plan rests on the cluster's state.
type ManifestStats struct {
	Matched int // manifest objects found running
	Unseen  int // updated objects whose removed settings can't be seen
}

// ManifestPlan is a deploy of manifests as Terraform-shaped changes; previous objects it drops are deleted.
func ManifestPlan(manifests, live, previous []map[string]interface{}, namespace string) (*tfjson.Plan, string, error) {
	p, sha, _, err := ManifestChanges(ManifestInput{Manifests: manifests, Live: live, Previous: previous, Namespace: namespace})
	return p, sha, err
}

func ManifestChanges(in ManifestInput) (*tfjson.Plan, string, ManifestStats, error) {
	var stats ManifestStats
	namespace := in.Namespace
	index := func(objs []map[string]interface{}) map[string]map[string]interface{} {
		m := map[string]map[string]interface{}{}
		for _, o := range objs {
			k, _ := objectKey(o, namespace)
			m[k] = o
		}
		return m
	}
	liveBy, prevBy, appliedBy := index(in.Live), index(in.Previous), index(in.Applied)
	found := false
	for k := range prevBy {
		found = found || liveBy[k] != nil
	}
	if in.Live != nil && len(in.Previous) > 0 && !found {
		return nil, "", stats, fmt.Errorf("none of the previous manifests' objects are in the cluster, so deletions can't be judged; check the namespace (%s) and context", namespace)
	}
	var changes []*tfjson.ResourceChange
	var digest []string
	seen := map[string]bool{}
	add := func(address string, action tfjson.Action, before, after map[string]interface{}, replicas bool) {
		rc := &tfjson.ResourceChange{Address: address, Mode: tfjson.ManagedResourceMode, Type: "kubernetes_manifest",
			Name: address, Change: &tfjson.Change{Actions: tfjson.Actions{action}, AfterUnknown: map[string]interface{}{}}}
		if before != nil {
			rc.Change.Before = map[string]interface{}{"manifest": before}
		}
		if after != nil {
			rc.Change.After = map[string]interface{}{"manifest": after}
		}
		changes = append(changes, rc)
		digest = append(digest, address+" "+string(action)+" "+riskShape(before, replicas)+" "+riskShape(after, replicas))
	}
	for _, o := range in.Manifests {
		k, address := objectKey(o, namespace)
		if seen[k] && !strings.HasSuffix(k, "*") {
			return nil, "", stats, fmt.Errorf("%s appears twice in the manifests", address)
		}
		seen[k] = true
		_, setsReplicas := obj(o["spec"])["replicas"]
		was, exists := liveBy[k]
		if !exists || strings.HasSuffix(k, "*") {
			add(address, tfjson.ActionCreate, nil, o, true)
			continue
		}
		stats.Matched++
		was = steady(was)
		want := withNamespace(o, namespace)
		var after map[string]interface{}
		switch ref := withNamespace(prevBy[k], namespace); {
		case appliedBy[k] != nil:
			after = steady(appliedBy[k])
		case ref != nil:
			after, _ = predict(was, want, ref).(map[string]interface{})
		default:
			if ref = lastApplied(liveBy[k]); ref != nil {
				after, _ = predict(was, want, ref).(map[string]interface{})
			} else {
				after, _ = predict(was, want, nil).(map[string]interface{})
			}
		}
		action := tfjson.ActionUpdate
		if reflect.DeepEqual(compact(quantities(after)), compact(quantities(was))) {
			action = tfjson.ActionNoop
		}
		if prevBy[k] == nil && !removalsSeen(liveBy[k], appliedBy[k] != nil, in.ServerSide, in.FieldManager) {
			stats.Unseen++
		}
		add(address, action, was, after, setsReplicas)
	}
	for _, o := range in.Previous {
		k, address := objectKey(o, namespace)
		if seen[k] {
			continue
		}
		seen[k] = true
		was := o
		if in.Live != nil {
			if was = liveBy[k]; was == nil {
				continue
			}
		}
		_, setsReplicas := obj(o["spec"])["replicas"]
		add(address, tfjson.ActionDelete, steady(was), nil, setsReplicas)
	}
	sort.SliceStable(changes, func(i, j int) bool { return changes[i].Address < changes[j].Address })
	p := &tfjson.Plan{FormatVersion: "1.2", PlannedValues: &tfjson.StateValues{}, ResourceChanges: changes}
	// An approval covers this YAML and the state the rules judged, not values the cluster changes itself.
	sort.Strings(digest)
	raw, err := json.Marshal(map[string]interface{}{"manifests": in.Manifests, "previous": in.Previous, "namespace": namespace, "changes": digest})
	if err != nil {
		return nil, "", stats, err
	}
	sum := sha256.Sum256(raw)
	return p, hex.EncodeToString(sum[:]), stats, nil
}

// riskShape is the part of an object the rules read. Replicas a manifest leaves to an autoscaler are left out.
func riskShape(o map[string]interface{}, replicas bool) string {
	if o == nil {
		return "-"
	}
	kind := str(o["kind"])
	if _, typed := manifestKinds[kind]; !typed || kind == "NetworkPolicy" || kind == "ValidatingWebhookConfiguration" {
		raw, _ := json.Marshal(compact(steady(o)))
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:8])
	}
	shape := typedShape(kind, o)
	if !replicas {
		for _, sp := range objList(shape["spec"]) {
			delete(sp, "replicas")
		}
	}
	raw, _ := json.Marshal(compact(shape))
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}
