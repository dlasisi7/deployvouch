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
		"google_sql_database":                   "a Cloud SQL database",
		"google_spanner_instance":               "a Spanner instance",
		"google_spanner_database":               "a Spanner database",
		"google_bigtable_instance":              "a Bigtable instance",
		"google_bigtable_table":                 "a Bigtable table",
		"google_bigquery_dataset":               "a BigQuery dataset",
		"google_bigquery_table":                 "a BigQuery table",
		"google_firestore_database":             "a Firestore database",
		"google_alloydb_cluster":                "an AlloyDB cluster",
		"google_alloydb_instance":               "an AlloyDB instance",
		"google_redis_instance":                 "a Memorystore Redis instance",
		"google_filestore_instance":             "a Filestore instance",
		"google_compute_disk":                   "a persistent disk",
		"google_kms_crypto_key":                 "a KMS key (data encrypted with it becomes unreadable)",
		"google_container_cluster":              "a GKE cluster",
		"google_secret_manager_secret":          "a Secret Manager secret",
		"google_dns_managed_zone":               "a Cloud DNS zone",
		"google_artifact_registry_repository":   "an Artifact Registry repository",
		"google_project":                        "a GCP project (and everything in it)",
		"google_kms_crypto_key_version":         "a KMS key version (data encrypted with it becomes unreadable)",
		"google_secret_manager_secret_version":  "a Secret Manager secret version",
		"google_pubsub_subscription":            "a Pub/Sub subscription (unread messages are lost)",
		"google_service_account":                "a service account (everything that runs as it loses access)",
		"azurerm_user_assigned_identity":        "a managed identity (everything that runs as it loses access)",
		"kubernetes_custom_resource_definition": "a CustomResourceDefinition (and every object of that kind)",
		"kubernetes_stateful_set":               "a Kubernetes StatefulSet",
		"kubernetes_secret":                     "a Kubernetes secret",
		"helm_release":                          "a Helm release (and everything it installed)",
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
		for _, k := range []string{"point_in_time_recovery_enabled", "binary_log_enabled"} {
			if turnedOff("Whether point-in-time recovery stays on", k, "settings", "backup_configuration") {
				add("Point-in-time recovery is turned off (settings.backup_configuration." + k + "), so the database can only be restored to its last backup.")
			}
		}
	case "google_storage_bucket":
		if turnedOff("Whether object versioning stays on", "enabled", "versioning") {
			add("Object versioning is turned off, so overwritten and deleted objects can no longer be recovered.")
		}
		if was := first(before, "retention_policy"); was != nil && !anyTrue(au["retention_policy"]) {
			old, _ := numAttr(was, "retention_period")
			switch now := first(after, "retention_policy"); {
			case now == nil:
				add("The retention policy is removed, so objects can be deleted before the retention period ends.")
			default:
				if n, ok := numAttr(now, "retention_period"); ok && n < old {
					add(fmt.Sprintf("retention_period drops from %g seconds to %g, so objects can be deleted sooner.", old, n))
				}
			}
		}
	case "kubernetes_persistent_volume", "kubernetes_persistent_volume_v1":
		if str(first(before, "spec")["persistent_volume_reclaim_policy"]) == "Retain" && str(first(after, "spec")["persistent_volume_reclaim_policy"]) == "Delete" {
			add("The reclaim policy goes from Retain to Delete, so the disk is deleted when its claim is.")
		}
	case "google_spanner_database":
		if turnedOff("Whether drop protection stays on", "enable_drop_protection") {
			add("enable_drop_protection goes from true to false.")
		}
	}
}

var portRange = regexp.MustCompile(`^(\d+)(?:-(\d+))?$`)

type l4 struct {
	proto string
	ports []string
}

// gcpOpen pairs each wide source with what the rule lets through.
func gcpOpen(sources []string, allows []l4) []ingress {
	var res []ingress
	for _, c := range sources {
		for _, a := range allows {
			proto := strings.ToLower(a.proto)
			switch {
			case proto == "all":
				res = append(res, ingress{cidr: c, allProto: true})
			case proto != "tcp" && proto != "udp" && proto != "sctp" && proto != "6" && proto != "17" && proto != "132":
				// icmp and the like carry no ports.
			case len(a.ports) == 0:
				res = append(res, ingress{cidr: c, from: 0, to: 65535, proto: proto})
			default:
				for _, p := range a.ports {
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

// gcpSources lists the wide sources of an enabled ingress firewall rule. A rule that names no
// range, tag or service account lets in every address.
func gcpSources(m, au map[string]interface{}) []string {
	if dir, _ := strAttr(m, "direction"); strings.EqualFold(dir, "EGRESS") {
		return nil
	}
	if off, _ := boolAttr(m, "disabled"); off {
		return nil
	}
	set := 0
	for _, k := range []string{"source_ranges", "source_tags", "source_service_accounts"} {
		set += len(strList(m[k]))
		if anyTrue(au[k]) {
			set++
		}
	}
	if set == 0 {
		return []string{gcpNoSource}
	}
	return wideRanges(strList(m["source_ranges"]))
}

func gcpFirewallRules(m, au map[string]interface{}) []ingress {
	var allows []l4
	for _, a := range objList(m["allow"]) {
		allows = append(allows, l4{str(a["protocol"]), strList(a["ports"])})
	}
	return gcpOpen(gcpSources(m, au), allows)
}

// gcpPolicyRules reads a firewall policy rule, which keeps its sources and ports under match.
func gcpPolicyRules(m map[string]interface{}) []ingress {
	if !strings.EqualFold(str(m["direction"]), "INGRESS") || !strings.EqualFold(str(m["action"]), "allow") {
		return nil
	}
	if off, _ := boolAttr(m, "disabled"); off {
		return nil
	}
	match := first(m, "match")
	var allows []l4
	for _, a := range objList(match["layer4_configs"]) {
		allows = append(allows, l4{str(a["ip_protocol"]), strList(a["ports"])})
	}
	return gcpOpen(wideRanges(strList(match["src_ip_ranges"])), allows)
}

// gcpTargetsWidened reports whether a firewall rule that was limited to some instances now
// reaches others.
func gcpTargetsWidened(before, after map[string]interface{}) bool {
	was := append(strList(before["target_tags"]), strList(before["target_service_accounts"])...)
	now := append(strList(after["target_tags"]), strList(after["target_service_accounts"])...)
	if len(was) == 0 {
		return false
	}
	for _, t := range now {
		if !contains(was, t) {
			return true
		}
	}
	return len(now) == 0
}

var (
	gcpIAM       = regexp.MustCompile(`^google_.+_iam_(member|binding)$`)
	gcpIAMPolicy = regexp.MustCompile(`^google_.+_iam_policy$`)
	gcpWide      = regexp.MustCompile(`^google_(project|folder|organization|billing_account)_iam_`)
	// Serving the public is what these roles are for, so it is a review, not a block.
	publicByDesign = map[string]bool{"roles/run.invoker": true, "roles/cloudfunctions.invoker": true}
	// Roles whose holder can act as other identities or rewrite who has access.
	gcpEscalation = map[string]bool{
		"roles/iam.serviceAccountTokenCreator": true, "roles/iam.serviceAccountUser": true, "roles/iam.serviceAccountAdmin": true,
		"roles/iam.serviceAccountKeyAdmin": true, "roles/iam.securityAdmin": true, "roles/iam.roleAdmin": true,
		"roles/iam.organizationRoleAdmin": true, "roles/iam.workloadIdentityPoolAdmin": true,
		"roles/resourcemanager.projectIamAdmin": true, "roles/resourcemanager.folderAdmin": true,
		"roles/resourcemanager.folderIamAdmin": true, "roles/resourcemanager.organizationAdmin": true,
	}
	// Roles every cluster hands to everyone on purpose; they read version and discovery data only.
	openByDesign = map[string]bool{
		"system:public-info-viewer": true, "system:discovery": true, "system:basic-user": true,
		"system:service-account-issuer-discovery": true,
	}
	strongRoles = map[string]bool{"cluster-admin": true, "admin": true, "edit": true}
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
		azureBroad(rc, before, after, add, func(what string) { out = append(out, unknownFinding("SW004", rc, what)) })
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
			scope = strings.ReplaceAll(strings.TrimSuffix(scope, "_iam_"), "_", " ")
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
				default:
					if gcpEscalation[b.role] {
						add(Review, fmt.Sprintf("Grants %s on the whole %s to %s, which the holder can use to give themselves more access.", b.role, scope, to))
					} else if strings.HasPrefix(b.role, "roles/") && strings.HasSuffix(strings.ToLower(b.role), "admin") {
						add(Review, fmt.Sprintf("Grants %s on the whole %s to %s, which is full control of that service everywhere in it.", b.role, scope, to))
					}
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
			cluster := k8sType(rc.Type, "cluster_role_binding")
			var added, everySA, defaultSA []string
			for _, s := range objList(after["subject"]) {
				if had[subjectKey(s)] {
					continue
				}
				who, _ := strAttr(s, "name")
				kind, _ := strAttr(s, "kind")
				added = append(added, who)
				switch {
				case (kind == "Group" && (who == "system:unauthenticated" || who == "system:authenticated")) || (kind == "User" && who == "system:anonymous"):
					if !openByDesign[name] {
						add(Deny, fmt.Sprintf("Binds %s to %s, so anyone who can reach the cluster API gets that role.", name, who))
					}
					return
				case kind == "Group" && who == "system:serviceaccounts":
					everySA = append(everySA, who)
				case kind == "ServiceAccount" && who == "default":
					defaultSA = append(defaultSA, who)
				}
			}
			where := "inside this namespace"
			if cluster {
				where = "across the whole cluster"
			}
			switch to := strings.Join(added, ", "); {
			case len(added) == 0:
			case name == "cluster-admin" && cluster:
				add(Review, fmt.Sprintf("Binds cluster-admin across the whole cluster to %s, which is full control of it.", to))
			case name == "cluster-admin":
				add(Review, fmt.Sprintf("Binds cluster-admin inside this namespace to %s, which is full control of everything in it.", to))
			case len(everySA) > 0 && !openByDesign[name]:
				add(Review, fmt.Sprintf("Binds %s %s to system:serviceaccounts, which is every service account in the cluster.", name, where))
			case strongRoles[name] && cluster:
				add(Review, fmt.Sprintf("Binds %s across the whole cluster to %s, which can change workloads in every namespace.", name, to))
			case strongRoles[name] && len(defaultSA) > 0:
				add(Review, fmt.Sprintf("Binds %s to the default service account, so every pod in the namespace that names no service account gets it.", name))
			}
		case k8sType(rc.Type, "cluster_role"), k8sType(rc.Type, "role"):
			was := roleRisks(before)
			var risks []string
			for _, r := range roleRisks(after) {
				if !contains(was, r) {
					risks = append(risks, r)
				}
			}
			if len(risks) > 0 {
				add(Review, "This role "+strings.Join(risks, "; and ")+".")
			}
		case rc.Type == "google_container_cluster":
			if on, _ := boolAttr(after, "enable_legacy_abac"); on {
				if was, _ := boolAttr(before, "enable_legacy_abac"); !was {
					add(Review, "enable_legacy_abac is true, which lets permissions be granted outside Kubernetes RBAC.")
				}
			}
		case rc.Type == "aws_iam_access_key" || rc.Type == "google_service_account_key":
			if a.Create() || a.Replace() {
				add(Review, "Creates a long-lived access key. Whoever holds it has that identity's access until the key is deleted.")
			}
		}
	})
	return out
}

func subjectKey(s map[string]interface{}) string {
	return str(s["kind"]) + "/" + str(s["namespace"]) + "/" + str(s["name"])
}

// roleRisks lists what in a Role or ClusterRole amounts to control beyond the resources it names.
func roleRisks(m map[string]interface{}) []string {
	var out []string
	note := func(r string) {
		if !contains(out, r) {
			out = append(out, r)
		}
	}
	for _, r := range objList(m["rule"]) {
		verbs, res, groups := strList(r["verbs"]), strList(r["resources"]), strList(r["api_groups"])
		write := contains(verbs, "*")
		for _, v := range []string{"create", "update", "patch", "delete", "deletecollection"} {
			write = write || contains(verbs, v)
		}
		switch {
		case contains(verbs, "*") && contains(res, "*") && contains(groups, "*"):
			note("allows every verb on every resource in every API group, the same as cluster-admin")
		case contains(res, "*") && write && contains(groups, "*"):
			note("can change every resource in every API group")
		case contains(res, "*") && write && contains(groups, ""):
			note("can change every resource in the core API group, which includes secrets and pods")
		}
		var up []string
		for _, v := range []string{"escalate", "bind", "impersonate"} {
			if contains(verbs, v) {
				up = append(up, v)
			}
		}
		if len(up) > 0 {
			note("allows " + strings.Join(up, " and ") + ", which the holder can use to give themselves more access")
		}
	}
	return out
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
	_, wide := firstWide(ranges)
	open := len(ranges) == 0 || wide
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
		// so nothing it grants counts as already there. A setting that was on is still read
		// from the old object.
		orig := before
		if a.Replace() {
			before = nil
		}
		au := obj(rc.Change.AfterUnknown)
		add := func(sev Severity, msg string) {
			out = append(out, Finding{Rule: "SW005", Severity: sev, Address: rc.Address, Action: actionName(a), Message: msg})
		}
		azurePublic(rc, orig, before, after, add, func(what string) { out = append(out, unknownFinding("SW005", rc, what)) })
		switch {
		case gcpIAM.MatchString(rc.Type) || gcpIAMPolicy.MatchString(rc.Type):
			if unknown(rc, "member", "members", "policy_data") && !(unknown(rc, "member") && grantsOwnAccount(p, rc)) {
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
				if now, _ := strAttr(after, "public_access_prevention"); now == "" && unknown(rc, "public_access_prevention") {
					out = append(out, unknownFinding("SW005", rc, "Whether public_access_prevention stays enforced"))
				} else if now != "enforced" {
					add(Review, "public_access_prevention is no longer enforced, so a public grant on this bucket would take effect.")
				}
			}
			if was, _ := boolAttr(orig, "uniform_bucket_level_access"); was {
				if now, ok := boolAttr(after, "uniform_bucket_level_access"); ok && !now {
					add(Review, "uniform_bucket_level_access is turned off, so per-object ACLs count again and a single object can be made public.")
				}
			}
		case rc.Type == "google_bigquery_dataset" || rc.Type == "google_bigquery_dataset_access":
			open := func(m map[string]interface{}) []string {
				entries := objList(m["access"])
				if rc.Type == "google_bigquery_dataset_access" && m != nil {
					entries = []map[string]interface{}{m}
				}
				var out []string
				for _, e := range entries {
					for _, k := range []string{"special_group", "iam_member"} {
						if v := str(e[k]); isEveryone(v) {
							out = append(out, v)
						}
					}
				}
				return out
			}
			if rc.Type == "google_bigquery_dataset_access" && unknown(rc, "special_group", "iam_member") {
				out = append(out, unknownFinding("SW005", rc, "Who the dataset is shared with"))
			}
			was := open(before)
			for _, who := range open(after) {
				if !contains(was, who) {
					reach := "anyone on the internet"
					if who == "allAuthenticatedUsers" {
						reach = "anyone with a Google account"
					}
					add(Deny, fmt.Sprintf("Shares the dataset with %s, so %s can query it.", who, reach))
				}
			}
		case rc.Type == "google_sql_database_instance":
			old := map[string]bool{}
			for _, n := range objList(first(before, "settings", "ip_configuration")["authorized_networks"]) {
				old[str(n["value"])] = true
			}
			for _, n := range objList(first(after, "settings", "ip_configuration")["authorized_networks"]) {
				v := str(n["value"])
				if size, ok := wideRange(v); ok && !old[v] {
					add(Deny, fmt.Sprintf("Authorizes %s, so the database accepts connections from %s.", v, size))
				}
			}
			for _, n := range objList(first(au, "settings", "ip_configuration")["authorized_networks"]) {
				if anyTrue(n["value"]) {
					out = append(out, unknownFinding("SW005", rc, "An authorized network"))
					break
				}
			}
			if was, ok := boolAttr(first(orig, "settings", "ip_configuration"), "ipv4_enabled"); ok && !was {
				if now, _ := boolAttr(first(after, "settings", "ip_configuration"), "ipv4_enabled"); now {
					add(Review, "ipv4_enabled goes from false to true, so the database gets a public IP address.")
				}
			}
		case rc.Type == "google_container_cluster":
			old := map[string]bool{}
			for _, n := range objList(first(before, "master_authorized_networks_config")["cidr_blocks"]) {
				old[str(n["cidr_block"])] = true
			}
			for _, n := range objList(first(after, "master_authorized_networks_config")["cidr_blocks"]) {
				v := str(n["cidr_block"])
				if _, ok := wideRange(v); ok && !old[v] {
					add(Review, fmt.Sprintf("The Kubernetes API endpoint is open to %s.", v))
				}
			}
			for _, n := range objList(first(au, "master_authorized_networks_config")["cidr_blocks"]) {
				if anyTrue(n["cidr_block"]) {
					out = append(out, unknownFinding("SW005", rc, "A network allowed to reach the Kubernetes API endpoint"))
					break
				}
			}
			man, oldMan := first(after, "master_authorized_networks_config"), first(orig, "master_authorized_networks_config")
			if oldMan != nil && man == nil && !unknown(rc, "master_authorized_networks_config") {
				add(Review, "master_authorized_networks_config is removed, so the Kubernetes API endpoint is no longer limited to the listed networks.")
			}
			if on, _ := boolAttr(man, "gcp_public_cidrs_access_enabled"); on {
				if was, _ := boolAttr(first(before, "master_authorized_networks_config"), "gcp_public_cidrs_access_enabled"); !was {
					add(Review, "gcp_public_cidrs_access_enabled is true, so any Google Cloud public address can reach the Kubernetes API endpoint.")
				}
			}
			if was, _ := boolAttr(first(orig, "private_cluster_config"), "enable_private_nodes"); was {
				if now, _ := boolAttr(first(after, "private_cluster_config"), "enable_private_nodes"); !now && !unknownAt(au, "enable_private_nodes", "private_cluster_config") {
					add(Review, "Private nodes are turned off, so the cluster's nodes get public addresses.")
				}
			}
		case k8sType(rc.Type, "service"):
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
				msg := "This LoadBalancer Service has no source range limit and no internal annotation, so the cloud gives it a public address open to everyone."
				if c, wide := firstWide(strList(first(after, "spec")["load_balancer_source_ranges"])); wide {
					msg = fmt.Sprintf("This LoadBalancer Service allows %s and has no internal annotation, so its public address is open to %s.", c, rangeSize(c))
				}
				add(Review, msg)
			}
		}
	})
	return out
}
