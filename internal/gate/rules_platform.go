package gate

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"
)

func init() {
	for k, v := range map[string]string{
		"google_sql_database":                 "a Cloud SQL database",
		"google_spanner_instance":             "a Spanner instance",
		"google_spanner_database":             "a Spanner database",
		"google_bigtable_instance":            "a Bigtable instance",
		"google_bigtable_table":               "a Bigtable table",
		"google_bigquery_dataset":             "a BigQuery dataset",
		"google_bigquery_table":               "a BigQuery table",
		"google_firestore_database":           "a Firestore database",
		"google_alloydb_cluster":              "an AlloyDB cluster",
		"google_alloydb_instance":             "an AlloyDB instance",
		"google_redis_instance":               "a Memorystore Redis instance",
		"google_filestore_instance":           "a Filestore instance",
		"google_compute_disk":                 "a persistent disk",
		"google_kms_crypto_key":               "a KMS key (data encrypted with it becomes unreadable)",
		"google_container_cluster":            "a GKE cluster",
		"google_secret_manager_secret":        "a Secret Manager secret",
		"google_dns_managed_zone":             "a Cloud DNS zone",
		"google_artifact_registry_repository": "an Artifact Registry repository",
		"kubernetes_stateful_set":             "a Kubernetes StatefulSet",
		"kubernetes_secret":                   "a Kubernetes secret",
		"helm_release":                        "a Helm release (and everything it installed)",
	} {
		stateful[k] = v
	}
	// The Kubernetes provider has a _v1 name for each of these.
	for _, k := range []string{"persistent_volume_claim", "persistent_volume", "namespace", "stateful_set", "secret"} {
		stateful["kubernetes_"+k+"_v1"] = stateful["kubernetes_"+k]
	}
}

func both(fns ...func(*tfjson.Plan, Policy) []Finding) func(*tfjson.Plan, Policy) []Finding {
	return func(p *tfjson.Plan, pol Policy) []Finding {
		var out []Finding
		for _, fn := range fns {
			out = append(out, fn(p, pol)...)
		}
		return out
	}
}

func first(m map[string]interface{}, keys ...string) map[string]interface{} {
	for _, k := range keys {
		l := objList(m[k])
		if len(l) == 0 {
			return nil
		}
		m = l[0]
	}
	return m
}

// unknownAt reports whether the value at path.key is computed at apply time.
func unknownAt(au map[string]interface{}, key string, path ...string) bool {
	cur := au
	for _, p := range path {
		if b, ok := cur[p].(bool); ok {
			return b
		}
		l := objList(cur[p])
		if len(l) == 0 {
			return false
		}
		cur = l[0]
	}
	return anyTrue(cur[key])
}

func k8sType(typ, base string) bool {
	return typ == "kubernetes_"+base || typ == "kubernetes_"+base+"_v1"
}

// platformProtection covers the GCP settings that guard data without being called deletion_protection.
// unk reports a setting that was on and whose new value isn't known until apply.
func platformProtection(rc *tfjson.ResourceChange, before, after map[string]interface{}, add, unk func(string)) {
	au := obj(rc.Change.AfterUnknown)
	turnedOff := func(what, key string, path ...string) bool {
		if b, ok := boolAttr(first(before, path...), key); !ok || !b {
			return false
		}
		if a, ok := boolAttr(first(after, path...), key); ok {
			return !a
		}
		if unknownAt(au, key, path...) {
			unk(what)
			return false
		}
		// The setting or its whole block was removed, which puts it back to off.
		return true
	}
	switch rc.Type {
	case "google_sql_database_instance":
		if turnedOff("Whether automated backups stay on", "enabled", "settings", "backup_configuration") {
			add("Automated backups are turned off (settings.backup_configuration.enabled goes from true to false).")
		}
		if turnedOff("Whether deletion protection stays on", "deletion_protection_enabled", "settings") {
			add("settings.deletion_protection_enabled goes from true to false.")
		}
	case "google_storage_bucket":
		if turnedOff("Whether object versioning stays on", "enabled", "versioning") {
			add("Object versioning is turned off, so overwritten and deleted objects can no longer be recovered.")
		}
	case "google_spanner_database":
		if turnedOff("Whether drop protection stays on", "enable_drop_protection") {
			add("enable_drop_protection goes from true to false.")
		}
	}
}

var portRange = regexp.MustCompile(`^(\d+)(?:-(\d+))?$`)

// gcpFirewallRules lists what a firewall rule lets in from the whole internet.
func gcpFirewallRules(m map[string]interface{}) []ingress {
	if dir, _ := strAttr(m, "direction"); strings.EqualFold(dir, "EGRESS") {
		return nil
	}
	if off, _ := boolAttr(m, "disabled"); off {
		return nil
	}
	var res []ingress
	for _, c := range strList(m["source_ranges"]) {
		if c != "0.0.0.0/0" && c != "::/0" {
			continue
		}
		for _, a := range objList(m["allow"]) {
			proto, _ := strAttr(a, "protocol")
			proto = strings.ToLower(proto)
			ports := strList(a["ports"])
			switch {
			case proto == "all":
				res = append(res, ingress{cidr: c, allProto: true})
			case proto != "tcp" && proto != "udp" && proto != "sctp" && proto != "6" && proto != "17" && proto != "132":
				// icmp and the like carry no ports.
			case len(ports) == 0:
				res = append(res, ingress{cidr: c, from: 0, to: 65535, proto: proto})
			default:
				for _, p := range ports {
					g := portRange.FindStringSubmatch(strings.TrimSpace(p))
					if g == nil {
						continue
					}
					from, _ := strconv.Atoi(g[1])
					to := from
					if g[2] != "" {
						to, _ = strconv.Atoi(g[2])
					}
					res = append(res, ingress{cidr: c, from: from, to: to, proto: proto})
				}
			}
		}
	}
	return res
}

var (
	gcpIAM       = regexp.MustCompile(`^google_.+_iam_(member|binding)$`)
	gcpIAMPolicy = regexp.MustCompile(`^google_.+_iam_policy$`)
	gcpWide      = regexp.MustCompile(`^google_(project|folder|organization)_iam_`)
	// Serving the public is what these roles are for, so it is a review, not a block.
	publicByDesign = map[string]bool{"roles/run.invoker": true, "roles/cloudfunctions.invoker": true}
)

type gcpBinding struct {
	role    string
	members []string
}

func gcpBindings(typ string, m map[string]interface{}) []gcpBinding {
	if m == nil {
		return nil
	}
	if gcpIAMPolicy.MatchString(typ) {
		var doc struct {
			Bindings []struct {
				Role    string
				Members []string
			}
		}
		data, _ := strAttr(m, "policy_data")
		if json.Unmarshal([]byte(data), &doc) != nil {
			return nil
		}
		var out []gcpBinding
		for _, b := range doc.Bindings {
			out = append(out, gcpBinding{b.Role, b.Members})
		}
		return out
	}
	role, _ := strAttr(m, "role")
	members := strList(m["members"])
	if one, _ := strAttr(m, "member"); one != "" {
		members = append(members, one)
	}
	return []gcpBinding{{role, members}}
}

func isEveryone(member string) bool {
	return member == "allUsers" || member == "allAuthenticatedUsers"
}

func platformBroad(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		a := rc.Change.Actions
		if !(a.Create() || a.Update() || a.Replace()) {
			return
		}
		// A replacement is a new object, often on another project, bucket or namespace,
		// so nothing it grants counts as already there.
		if a.Replace() {
			before = nil
		}
		add := func(sev Severity, msg string) {
			out = append(out, Finding{Rule: "SW004", Severity: sev, Address: rc.Address, Action: actionName(a), Message: msg})
		}
		switch {
		case gcpWide.MatchString(rc.Type) && (gcpIAM.MatchString(rc.Type) || gcpIAMPolicy.MatchString(rc.Type)):
			if unknown(rc, "role", "policy_data") {
				out = append(out, unknownFinding("SW004", rc, "The role being granted"))
			}
			had := map[string]bool{}
			for _, b := range gcpBindings(rc.Type, before) {
				for _, m := range b.members {
					had[b.role+" "+m] = true
				}
			}
			scope := strings.TrimPrefix(gcpWide.FindString(rc.Type), "google_")
			scope = strings.TrimSuffix(scope, "_iam_")
			for _, b := range gcpBindings(rc.Type, after) {
				var added []string
				for _, m := range b.members {
					if !had[b.role+" "+m] {
						added = append(added, m)
					}
				}
				if len(added) == 0 {
					continue
				}
				to := strings.Join(added, ", ")
				switch b.role {
				case "roles/owner":
					add(Deny, fmt.Sprintf("Grants roles/owner on the whole %s to %s, which is full control including who else has access.", scope, to))
				case "roles/editor":
					add(Review, fmt.Sprintf("Grants roles/editor on the whole %s to %s, which can change almost every resource in it.", scope, to))
				}
			}
		case k8sType(rc.Type, "cluster_role_binding"), k8sType(rc.Type, "role_binding"):
			au := obj(rc.Change.AfterUnknown)
			subjectUnknown := false
			if b, ok := au["subject"].(bool); ok && b {
				subjectUnknown = true
			}
			for _, su := range objList(au["subject"]) {
				subjectUnknown = subjectUnknown || anyTrue(su["kind"]) || anyTrue(su["name"])
			}
			if unknownAt(au, "name", "role_ref") || subjectUnknown {
				out = append(out, unknownFinding("SW004", rc, "The role being bound, or who it is bound to"))
			}
			name, _ := strAttr(first(after, "role_ref"), "name")
			was, _ := strAttr(first(before, "role_ref"), "name")
			had := map[string]bool{}
			if was == name {
				for _, s := range objList(before["subject"]) {
					had[subjectKey(s)] = true
				}
			}
			var added []string
			for _, s := range objList(after["subject"]) {
				if had[subjectKey(s)] {
					continue
				}
				who, _ := strAttr(s, "name")
				kind, _ := strAttr(s, "kind")
				added = append(added, who)
				if (kind == "Group" && (who == "system:unauthenticated" || who == "system:authenticated")) || (kind == "User" && who == "system:anonymous") {
					add(Deny, fmt.Sprintf("Binds %s to %s, so anyone who can reach the cluster API gets that role.", name, who))
					return
				}
			}
			if name == "cluster-admin" && len(added) > 0 {
				to := strings.Join(added, ", ")
				if k8sType(rc.Type, "cluster_role_binding") {
					add(Review, fmt.Sprintf("Binds cluster-admin across the whole cluster to %s, which is full control of it.", to))
				} else {
					add(Review, fmt.Sprintf("Binds cluster-admin inside this namespace to %s, which is full control of everything in it.", to))
				}
			}
		case k8sType(rc.Type, "cluster_role"), k8sType(rc.Type, "role"):
			for _, r := range objList(after["rule"]) {
				if contains(strList(r["verbs"]), "*") && contains(strList(r["resources"]), "*") && contains(strList(r["api_groups"]), "*") {
					if rulesHaveWildcard(before) {
						return
					}
					add(Review, "This role allows every verb on every resource in every API group, the same as cluster-admin.")
					return
				}
			}
		}
	})
	return out
}

func subjectKey(s map[string]interface{}) string {
	return str(s["kind"]) + "/" + str(s["namespace"]) + "/" + str(s["name"])
}

func rulesHaveWildcard(m map[string]interface{}) bool {
	for _, r := range objList(m["rule"]) {
		if contains(strList(r["verbs"]), "*") && contains(strList(r["resources"]), "*") && contains(strList(r["api_groups"]), "*") {
			return true
		}
	}
	return false
}

var internalLB = []string{
	"service.beta.kubernetes.io/aws-load-balancer-internal",
	"service.beta.kubernetes.io/azure-load-balancer-internal",
}

func lbIsInternal(meta map[string]interface{}) bool {
	ann := obj(meta["annotations"])
	for _, k := range internalLB {
		if v := str(ann[k]); v != "" && v != "false" {
			return true
		}
	}
	for _, k := range []string{"networking.gke.io/load-balancer-type", "cloud.google.com/load-balancer-type"} {
		if strings.EqualFold(str(ann[k]), "Internal") {
			return true
		}
	}
	return strings.EqualFold(str(ann["service.beta.kubernetes.io/aws-load-balancer-scheme"]), "internal")
}

// lbIsPublic reports whether a Service is a load balancer anyone can reach.
func lbIsPublic(m map[string]interface{}) bool {
	spec := first(m, "spec")
	if typ, _ := strAttr(spec, "type"); typ != "LoadBalancer" {
		return false
	}
	ranges := strList(spec["load_balancer_source_ranges"])
	open := len(ranges) == 0 || contains(ranges, "0.0.0.0/0") || contains(ranges, "::/0")
	return open && !lbIsInternal(first(m, "metadata"))
}

func platformPublic(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		a := rc.Change.Actions
		if !(a.Create() || a.Update() || a.Replace()) {
			return
		}
		// A replacement is a new object, often on another project, bucket or namespace,
		// so nothing it grants counts as already there.
		if a.Replace() {
			before = nil
		}
		add := func(sev Severity, msg string) {
			out = append(out, Finding{Rule: "SW005", Severity: sev, Address: rc.Address, Action: actionName(a), Message: msg})
		}
		switch {
		case gcpIAM.MatchString(rc.Type) || gcpIAMPolicy.MatchString(rc.Type):
			if unknown(rc, "member", "members", "policy_data") {
				out = append(out, unknownFinding("SW005", rc, "Who the role is granted to"))
			}
			had := map[string]bool{}
			for _, b := range gcpBindings(rc.Type, before) {
				for _, m := range b.members {
					had[b.role+" "+m] = true
				}
			}
			for _, b := range gcpBindings(rc.Type, after) {
				for _, m := range b.members {
					if !isEveryone(m) || had[b.role+" "+m] {
						continue
					}
					who := "anyone on the internet"
					if m == "allAuthenticatedUsers" {
						who = "anyone with a Google account"
					}
					if publicByDesign[b.role] {
						add(Review, fmt.Sprintf("Grants %s to %s, so %s can call it. Fine for a public service, wrong for an internal one.", b.role, m, who))
					} else {
						add(Deny, fmt.Sprintf("Grants %s to %s, so %s gets that access.", b.role, m, who))
					}
				}
			}
		case rc.Type == "google_storage_bucket_acl" || rc.Type == "google_storage_default_object_acl" || rc.Type == "google_storage_object_acl":
			if unknown(rc, "predefined_acl", "role_entity") {
				out = append(out, unknownFinding("SW005", rc, "The ACL"))
			}
			if acl, _ := strAttr(after, "predefined_acl"); acl != "" {
				was, _ := strAttr(before, "predefined_acl")
				switch norm := strings.ToLower(strings.ReplaceAll(acl, "-", "")); {
				case was == acl:
				case strings.HasPrefix(norm, "publicread"):
					add(Deny, fmt.Sprintf("The ACL is %s, so anyone on the internet can read it.", acl))
				case norm == "authenticatedread":
					add(Deny, fmt.Sprintf("The ACL is %s, so anyone with a Google account can read it.", acl))
				}
			}
			old := strList(before["role_entity"])
			for _, e := range strList(after["role_entity"]) {
				if (strings.HasSuffix(e, ":allUsers") || strings.HasSuffix(e, ":allAuthenticatedUsers")) && !contains(old, e) {
					add(Deny, fmt.Sprintf("The ACL entry %s opens it to everyone.", e))
				}
			}
		case rc.Type == "google_storage_bucket":
			if was, _ := strAttr(before, "public_access_prevention"); was == "enforced" {
				if now, _ := strAttr(after, "public_access_prevention"); now != "enforced" {
					add(Review, "public_access_prevention is no longer enforced, so a public grant on this bucket would take effect.")
				}
			}
		case rc.Type == "google_sql_database_instance":
			old := map[string]bool{}
			for _, n := range objList(first(before, "settings", "ip_configuration")["authorized_networks"]) {
				old[str(n["value"])] = true
			}
			for _, n := range objList(first(after, "settings", "ip_configuration")["authorized_networks"]) {
				if v := str(n["value"]); (v == "0.0.0.0/0" || v == "::/0") && !old[v] {
					add(Deny, fmt.Sprintf("Authorizes %s, so the database accepts connections from the whole internet.", v))
				}
			}
		case rc.Type == "google_container_cluster":
			old := map[string]bool{}
			for _, n := range objList(first(before, "master_authorized_networks_config")["cidr_blocks"]) {
				old[str(n["cidr_block"])] = true
			}
			for _, n := range objList(first(after, "master_authorized_networks_config")["cidr_blocks"]) {
				if v := str(n["cidr_block"]); v == "0.0.0.0/0" && !old[v] {
					add(Review, "The Kubernetes API endpoint is open to 0.0.0.0/0.")
				}
			}
		case k8sType(rc.Type, "service"):
			au := obj(rc.Change.AfterUnknown)
			if unknownAt(au, "type", "spec") {
				out = append(out, unknownFinding("SW005", rc, "The Service type"))
				return
			}
			if typ, _ := strAttr(first(after, "spec"), "type"); typ != "LoadBalancer" {
				return
			}
			if unknownAt(au, "load_balancer_source_ranges", "spec") || unknownAt(au, "annotations", "metadata") {
				out = append(out, unknownFinding("SW005", rc, "Who can reach this LoadBalancer Service"))
				return
			}
			if lbIsPublic(before) {
				return
			}
			if lbIsPublic(after) {
				add(Review, "This LoadBalancer Service has no source range limit and no internal annotation, so the cloud gives it a public address open to everyone.")
			}
		}
	})
	return out
}
