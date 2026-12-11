package gate

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"
	"gopkg.in/yaml.v3"
)

var workloadType = regexp.MustCompile(`^kubernetes_(deployment|daemon_set|stateful_set|pod|job|cron_job|replication_controller)(_v1)?$`)

// Host paths that hand a container the node: its root, its container runtime or its kubelet.
var nodePaths = []string{"/", "/etc", "/proc", "/root", "/var/lib/kubelet", "/var/run", "/run"}

func podSpec(typ string, m map[string]interface{}) map[string]interface{} {
	switch {
	case k8sType(typ, "pod"):
		return first(m, "spec")
	case k8sType(typ, "cron_job"):
		return first(m, "spec", "job_template", "spec", "template", "spec")
	}
	return first(m, "spec", "template", "spec")
}

// podRisks lists the ways a pod reaches past its container into the node it runs on.
func podRisks(ps map[string]interface{}) []string {
	var out []string
	for k, what := range map[string]string{"host_network": "the node's network", "host_pid": "the node's process list", "host_ipc": "the node's IPC"} {
		if on, _ := boolAttr(ps, k); on {
			out = append(out, fmt.Sprintf("%s (%s)", what, k))
		}
	}
	for _, c := range append(objList(ps["container"]), objList(ps["init_container"])...) {
		sc := first(c, "security_context")
		if on, _ := boolAttr(sc, "privileged"); on {
			out = append(out, fmt.Sprintf("a privileged container (%s)", str(c["name"])))
		}
		for _, capability := range strList(first(sc, "capabilities")["add"]) {
			if up := strings.ToUpper(capability); up == "SYS_ADMIN" || up == "CAP_SYS_ADMIN" || up == "ALL" {
				out = append(out, fmt.Sprintf("the %s capability (container %s)", capability, str(c["name"])))
			}
		}
	}
	for _, v := range objList(ps["volume"]) {
		path := str(first(v, "host_path")["path"])
		clean := "/" + strings.Trim(path, "/")
		if path != "" && (contains(nodePaths, clean) || strings.HasSuffix(clean, ".sock")) {
			out = append(out, fmt.Sprintf("%s mounted from the node", path))
		}
	}
	sort.Strings(out)
	return out
}

func nodeAccess(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		a := rc.Change.Actions
		if !workloadType.MatchString(rc.Type) || !(a.Create() || a.Update() || a.Replace()) {
			return
		}
		if a.Replace() {
			before = nil
		}
		was := podRisks(podSpec(rc.Type, before))
		var risks []string
		for _, r := range podRisks(podSpec(rc.Type, after)) {
			if !contains(was, r) {
				risks = append(risks, r)
			}
		}
		if len(risks) > 0 {
			out = append(out, Finding{Rule: "SW011", Severity: Review, Address: rc.Address, Action: actionName(a),
				Message: "This workload reaches past its container into the node it runs on. It gets " + strings.Join(risks, ", ") + "."})
		}
	})
	return out
}

// unpinned reports whether an image names a tag that moves: latest, or none, which means latest.
func unpinned(image string) bool {
	if image == "" || strings.Contains(image, "@sha256:") {
		return false
	}
	last := image[strings.LastIndex(image, "/")+1:]
	i := strings.LastIndex(last, ":")
	return i < 0 || last[i+1:] == "latest"
}

func podImages(ps map[string]interface{}) map[string]string {
	out := map[string]string{}
	for _, c := range append(objList(ps["container"]), objList(ps["init_container"])...) {
		if img := str(c["image"]); img != "" {
			out[str(c["name"])] = img
		}
	}
	return out
}

func movingImage(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		a := rc.Change.Actions
		if !workloadType.MatchString(rc.Type) || !(a.Create() || a.Update() || a.Replace()) {
			return
		}
		was := podImages(podSpec(rc.Type, before))
		now := podImages(podSpec(rc.Type, after))
		names := make([]string, 0, len(now))
		for name := range now {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			img := now[name]
			if !unpinned(img) || (was[name] != "" && unpinned(was[name])) {
				continue
			}
			out = append(out, Finding{Rule: "SW019", Severity: Info, Address: rc.Address, Action: actionName(a),
				Message: fmt.Sprintf("Container %s runs %s, a tag that moves: a restart can pull a different image than the one reviewed, and a rollback can't bring the old one back. Pin a version or a digest.", name, img)})
		}
	})
	return out
}

// Kinds read out of kubernetes_manifest and kubectl_manifest, and the typed resource each is judged as.
var manifestKinds = map[string]string{
	"Namespace": "kubernetes_namespace", "PersistentVolumeClaim": "kubernetes_persistent_volume_claim",
	"PersistentVolume": "kubernetes_persistent_volume", "Secret": "kubernetes_secret",
	"CustomResourceDefinition": "kubernetes_custom_resource_definition",
	"ClusterRoleBinding":       "kubernetes_cluster_role_binding", "RoleBinding": "kubernetes_role_binding",
	"ClusterRole": "kubernetes_cluster_role", "Role": "kubernetes_role", "Service": "kubernetes_service",
	"Deployment": "kubernetes_deployment", "DaemonSet": "kubernetes_daemon_set", "StatefulSet": "kubernetes_stateful_set",
	"Pod": "kubernetes_pod", "Job": "kubernetes_job", "CronJob": "kubernetes_cron_job",
	"ReplicationController": "kubernetes_replication_controller",
	"Ingress":               "kubernetes_ingress_v1", "NetworkPolicy": "kubernetes_network_policy_v1",
	"ValidatingWebhookConfiguration": "kubernetes_validating_webhook_configuration_v1",
}

func isManifest(typ string) bool { return typ == "kubernetes_manifest" || typ == "kubectl_manifest" }

func rawManifest(typ string, m map[string]interface{}) map[string]interface{} {
	if typ == "kubernetes_manifest" {
		return obj(m["manifest"])
	}
	for _, k := range []string{"yaml_body_parsed", "yaml_body"} {
		var doc map[string]interface{}
		if s := str(m[k]); s != "" && yaml.Unmarshal([]byte(s), &doc) == nil && doc != nil {
			return doc
		}
	}
	return nil
}

func one(m map[string]interface{}) []interface{} { return []interface{}{m} }

func podShape(ps map[string]interface{}) map[string]interface{} {
	containers := func(v interface{}) []interface{} {
		var out []interface{}
		for _, c := range objList(v) {
			sc := obj(c["securityContext"])
			out = append(out, map[string]interface{}{"name": c["name"], "image": c["image"], "security_context": one(map[string]interface{}{
				"privileged": sc["privileged"], "capabilities": one(map[string]interface{}{"add": obj(sc["capabilities"])["add"]}),
			})})
		}
		return out
	}
	var volumes []interface{}
	for _, v := range objList(ps["volumes"]) {
		if hp := obj(v["hostPath"]); hp != nil {
			volumes = append(volumes, map[string]interface{}{"host_path": one(map[string]interface{}{"path": hp["path"]})})
		}
	}
	return map[string]interface{}{
		"host_network": ps["hostNetwork"], "host_pid": ps["hostPID"], "host_ipc": ps["hostIPC"],
		"automount_service_account_token": ps["automountServiceAccountToken"],
		"container":                       containers(ps["containers"]), "init_container": containers(ps["initContainers"]), "volume": volumes,
	}
}

// typedShape rewrites the parts of a raw manifest the rules read into the shape the typed
// Kubernetes resources use, so one set of rules judges both.
func typedShape(kind string, d map[string]interface{}) map[string]interface{} {
	if d == nil {
		return nil
	}
	meta, spec := obj(d["metadata"]), obj(d["spec"])
	out := map[string]interface{}{"metadata": one(map[string]interface{}{
		"name": meta["name"], "namespace": meta["namespace"], "annotations": meta["annotations"], "labels": meta["labels"],
	})}
	template := func(s map[string]interface{}) []interface{} {
		return one(map[string]interface{}{"template": one(map[string]interface{}{"spec": one(podShape(obj(obj(s["template"])["spec"])))})})
	}
	switch kind {
	case "ClusterRoleBinding", "RoleBinding":
		out["role_ref"], out["subject"] = one(obj(d["roleRef"])), d["subjects"]
	case "ClusterRole", "Role":
		var rules []interface{}
		for _, r := range objList(d["rules"]) {
			rules = append(rules, map[string]interface{}{"api_groups": r["apiGroups"], "resources": r["resources"], "verbs": r["verbs"]})
		}
		out["rule"] = rules
	case "Service":
		out["spec"] = one(map[string]interface{}{"type": spec["type"], "load_balancer_source_ranges": spec["loadBalancerSourceRanges"]})
	case "PersistentVolume":
		out["spec"] = one(map[string]interface{}{"persistent_volume_reclaim_policy": spec["persistentVolumeReclaimPolicy"]})
	case "Pod":
		out["spec"] = one(podShape(spec))
	case "CronJob":
		out["spec"] = one(map[string]interface{}{"job_template": one(map[string]interface{}{"spec": template(obj(obj(spec["jobTemplate"])["spec"]))})})
	case "Deployment", "DaemonSet", "StatefulSet", "Job", "ReplicationController":
		out["spec"] = template(spec)
		obj(objList(out["spec"])[0])["replicas"] = spec["replicas"]
	case "Ingress":
		var hosts []interface{}
		for _, r := range objList(spec["rules"]) {
			hosts = append(hosts, map[string]interface{}{"host": r["host"]})
		}
		out["spec"] = one(map[string]interface{}{"rule": hosts, "tls": spec["tls"]})
	}
	return out
}

// manifestAsTyped returns a raw manifest as the typed resource of its kind. Other resources,
// and kinds no rule reads, come back unchanged.
func manifestAsTyped(rc *tfjson.ResourceChange) *tfjson.ResourceChange {
	if !isManifest(rc.Type) {
		return rc
	}
	before, after := rawManifest(rc.Type, obj(rc.Change.Before)), rawManifest(rc.Type, obj(rc.Change.After))
	kind := str(after["kind"])
	if kind == "" {
		kind = str(before["kind"])
	}
	typ, ok := manifestKinds[kind]
	if !ok {
		return rc
	}
	typed := *rc
	typed.Type = typ
	typed.Change = &tfjson.Change{Actions: rc.Change.Actions, AfterUnknown: map[string]interface{}{}}
	if b := typedShape(kind, before); b != nil {
		typed.Change.Before = b
	}
	if a := typedShape(kind, after); a != nil {
		typed.Change.After = a
	}
	return &typed
}

// manifestUnknown reports a raw manifest whose contents depend on apply-time values, when it
// is of a kind the rules would have read, or its kind isn't known either.
func manifestUnknown(p *tfjson.Plan, _ Policy) []Finding {
	stored := map[string]bool{"Namespace": true, "PersistentVolumeClaim": true, "PersistentVolume": true, "Secret": true, "CustomResourceDefinition": true}
	var out []Finding
	for _, rc := range p.ResourceChanges {
		if rc == nil || rc.Change == nil || rc.Mode != tfjson.ManagedResourceMode || !isManifest(rc.Type) {
			continue
		}
		a := rc.Change.Actions
		if !(a.Create() || a.Update() || a.Replace()) {
			continue
		}
		au := obj(rc.Change.AfterUnknown)
		doc := rawManifest(rc.Type, obj(rc.Change.After))
		kind := str(doc["kind"])
		unknownBody := anyTrue(au["manifest"])
		if rc.Type == "kubectl_manifest" {
			unknownBody = doc == nil && (anyTrue(au["yaml_body"]) || anyTrue(au["yaml_body_parsed"]))
		}
		if _, read := manifestKinds[kind]; unknownBody && (kind == "" || (read && !stored[kind])) {
			out = append(out, unknownFinding("SW004", rc, "Part of this manifest"))
		}
	}
	return out
}

var helmNodeKeys = map[string]bool{"privileged": true, "hostnetwork": true, "hostpid": true, "hostipc": true}

// helmAsks reads a Helm release's values for settings that reach into the node, and for a
// load balancer. It reads only the values: the chart's templates are never rendered.
func helmAsks(m map[string]interface{}) (node []string, lb bool) {
	seen := map[string]bool{}
	note := func(path, key string, v interface{}) {
		if helmNodeKeys[strings.ToLower(key)] && (v == true || v == "true") && !seen[path] {
			seen[path] = true
			node = append(node, path)
		}
		lb = lb || (strings.EqualFold(key, "type") && v == "LoadBalancer")
	}
	var walk func(path string, v interface{})
	walk = func(path string, v interface{}) {
		switch x := v.(type) {
		case map[string]interface{}:
			for k, val := range x {
				at := strings.TrimPrefix(path+"."+k, ".")
				note(at, k, val)
				walk(at, val)
			}
		case []interface{}:
			for _, e := range x {
				walk(path, e)
			}
		}
	}
	for _, doc := range strList(m["values"]) {
		var d map[string]interface{}
		if yaml.Unmarshal([]byte(doc), &d) == nil {
			walk("", d)
		}
	}
	for _, k := range []string{"set", "set_sensitive"} {
		for _, s := range objList(m[k]) {
			name := str(s["name"])
			note(name, name[strings.LastIndex(name, ".")+1:], s["value"])
		}
	}
	sort.Strings(node)
	return node, lb
}

func helmNode(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		a := rc.Change.Actions
		if rc.Type != "helm_release" || !(a.Create() || a.Update() || a.Replace()) {
			return
		}
		if a.Replace() {
			before = nil
		}
		if unknown(rc, "values", "set", "set_sensitive") {
			out = append(out, Finding{Rule: "SW011", Severity: Info, Address: rc.Address, Action: actionName(a),
				Message: "Some of this release's values are not known until apply, so they were not read."})
		}
		was, _ := helmAsks(before)
		var asks []string
		now, _ := helmAsks(after)
		for _, k := range now {
			if !contains(was, k) {
				asks = append(asks, k)
			}
		}
		if len(asks) > 0 {
			out = append(out, Finding{Rule: "SW011", Severity: Review, Address: rc.Address, Action: actionName(a),
				Message: "The chart's values turn on " + strings.Join(asks, ", ") + ". The chart's templates are not read here, so check what that gives its pods on the node."})
		}
	})
	return out
}
