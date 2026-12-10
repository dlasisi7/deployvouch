package gate

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"
)

type Rule struct {
	ID      string
	Title   string
	Default Severity
	Check   func(*tfjson.Plan, Policy) []Finding
}

// Rules lists the built-in checks, for docs and `deployvouch rules`.
func Rules() []Rule { return rules }

var rules = []Rule{
	{"SW001", "Stateful resource destroyed or replaced", Review, statefulDestroy},
	{"SW002", "Data protection turned off", Review, protectionRemoved},
	{"SW003", "Ingress opened to the internet", Review, openIngress},
	{"SW004", "IAM or resource policy too broad", Review, both(broadPolicy, platformBroad)},
	{"SW005", "Resource made public", Deny, both(madePublic, platformPublic)},
	{"SW006", "Encryption at rest turned off", Review, encryptionOff},
	{"SW007", "Many resources destroyed in one change", Review, massDelete},
	{"SW008", "Inbound rules not known until apply", Info, ingressUnknown},
	{"SW009", "CDN taken down or its protection weakened", Review, edgeWeakened},
}

var stateful = map[string]string{
	"aws_db_instance":                    "an RDS database",
	"aws_rds_cluster":                    "an Aurora cluster",
	"aws_rds_cluster_instance":           "an Aurora instance",
	"aws_rds_global_cluster":             "an Aurora global cluster",
	"aws_docdb_cluster":                  "a DocumentDB cluster",
	"aws_dynamodb_table":                 "a DynamoDB table",
	"aws_elasticache_cluster":            "an ElastiCache cluster",
	"aws_elasticache_replication_group":  "an ElastiCache replication group",
	"aws_s3_bucket":                      "an S3 bucket",
	"aws_efs_file_system":                "an EFS file system",
	"aws_ebs_volume":                     "an EBS volume",
	"aws_kms_key":                        "a KMS key (data encrypted with it becomes unreadable)",
	"aws_eks_cluster":                    "an EKS cluster",
	"aws_iam_openid_connect_provider":    "an OIDC provider (every role trusting it stops working)",
	"aws_secretsmanager_secret":          "a Secrets Manager secret",
	"aws_opensearch_domain":              "an OpenSearch domain",
	"aws_redshift_cluster":               "a Redshift cluster",
	"aws_msk_cluster":                    "an MSK cluster",
	"aws_backup_vault":                   "a backup vault",
	"aws_route53_zone":                   "a Route 53 hosted zone",
	"google_sql_database_instance":       "a Cloud SQL instance",
	"google_storage_bucket":              "a GCS bucket",
	"azurerm_mssql_database":             "an Azure SQL database",
	"azurerm_postgresql_flexible_server": "an Azure PostgreSQL server",
	"azurerm_storage_account":            "an Azure storage account",
	"kubernetes_persistent_volume_claim": "a Kubernetes volume claim",
	"kubernetes_persistent_volume":       "a Kubernetes persistent volume",
	"kubernetes_namespace":               "a Kubernetes namespace (and everything in it)",
}

var sensitivePorts = map[int]string{
	22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle",
	27017: "MongoDB", 6379: "Redis", 11211: "Memcached", 9200: "Elasticsearch", 5439: "Redshift",
	2379: "etcd", 10250: "kubelet", 5984: "CouchDB", 9092: "Kafka",
}

var sortedPorts = func() []int {
	var ps []int
	for p := range sensitivePorts {
		ps = append(ps, p)
	}
	sort.Ints(ps)
	return ps
}()

func managed(p *tfjson.Plan, fn func(rc *tfjson.ResourceChange, before, after map[string]interface{})) {
	for _, rc := range p.ResourceChanges {
		if rc == nil || rc.Change == nil || rc.Mode != tfjson.ManagedResourceMode || rc.Change.Actions.NoOp() || rc.Change.Actions.Read() {
			continue
		}
		fn(rc, obj(rc.Change.Before), obj(rc.Change.After))
	}
}

func statefulDestroy(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		a := rc.Change.Actions
		what, ok := stateful[rc.Type]
		if !ok || !(a.Delete() || a.Replace()) {
			return
		}
		f := Finding{Rule: "SW001", Severity: Review, Address: rc.Address, Action: actionName(a)}
		verb := "destroys"
		if a.Replace() {
			verb = "replaces (destroys and recreates)"
		}
		f.Message = fmt.Sprintf("This %s %s. Anything stored in it can be lost.", verb, what)
		if skip, ok := boolAttr(before, "skip_final_snapshot"); ok && skip {
			f.Severity = Deny
			f.Message += " skip_final_snapshot is true, so no final snapshot will be taken."
		}
		if fd, ok := boolAttr(before, "force_destroy"); ok && fd && (rc.Type == "aws_s3_bucket" || rc.Type == "google_storage_bucket") {
			f.Severity = Deny
			f.Message += " force_destroy is true, so every object in the bucket is deleted with it."
		}
		out = append(out, f)
	})
	return out
}

func protectionRemoved(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		if !rc.Change.Actions.Update() && !rc.Change.Actions.Replace() {
			return
		}
		add := func(msg string) {
			out = append(out, Finding{Rule: "SW002", Severity: Review, Address: rc.Address, Action: actionName(rc.Change.Actions), Message: msg})
		}
		if b, ok := boolAttr(before, "deletion_protection"); ok && b {
			if a, ok := boolAttr(after, "deletion_protection"); ok && !a {
				add("deletion_protection goes from true to false.")
			}
		}
		if a, ok := boolAttr(after, "skip_final_snapshot"); ok && a {
			if b, _ := boolAttr(before, "skip_final_snapshot"); !b {
				add("skip_final_snapshot becomes true, so a later destroy takes no final snapshot.")
			}
		}
		if b, ok := numAttr(before, "backup_retention_period"); ok && b > 0 {
			if a, ok := numAttr(after, "backup_retention_period"); ok && a == 0 {
				add(fmt.Sprintf("backup_retention_period drops from %g days to 0, which turns automated backups off.", b))
			}
		}
		if a, ok := boolAttr(after, "force_destroy"); ok && a {
			if b, _ := boolAttr(before, "force_destroy"); !b {
				add("force_destroy becomes true, so a later destroy deletes the contents too.")
			}
		}
		platformProtection(rc, before, after, add, func(what string) {
			out = append(out, unknownFinding("SW002", rc, what))
		})
	})
	return out
}

// wideRange reports whether a source range is too wide to be one network: everything, or an
// IPv4 block wider than /8 or an IPv6 block wider than /7, which no private range is.
func wideRange(c string) (string, bool) {
	p, err := netip.ParsePrefix(strings.TrimSpace(c))
	if err != nil {
		return "", false
	}
	switch {
	case p.Bits() == 0:
		return "the whole internet", true
	case p.Addr().Is4() && p.Bits() < 8, p.Addr().Is6() && p.Bits() < 7:
		return "a large part of the internet", true
	}
	return "", false
}

// wideRanges picks out the ranges that are wide on their own. When none is, it adds up what
// the list covers, so the internet cut into /8 blocks is still caught.
func wideRanges(cidrs []string) []string {
	var out []string
	var v4, v6 float64
	for _, c := range cidrs {
		if _, ok := wideRange(c); ok {
			out = append(out, c)
		} else if p, err := netip.ParsePrefix(strings.TrimSpace(c)); err == nil {
			share := math.Pow(2, -float64(p.Bits()))
			if p.Addr().Is4() {
				v4 += share
			} else {
				v6 += share
			}
		}
	}
	// Public IPv6 is 2000::/3, an eighth of the space.
	if len(out) == 0 && (v4 >= 0.5 || v6 >= 1.0/16) {
		out = append(out, fmt.Sprintf("%d ranges combined", len(cidrs)))
	}
	return out
}

func rangeSize(label string) string {
	if size, ok := wideRange(label); ok {
		return size
	}
	return "a large part of the internet"
}

func firstWide(cidrs []string) (string, bool) {
	if w := wideRanges(cidrs); len(w) > 0 {
		return w[0], true
	}
	return "", false
}

type ingress struct {
	cidr     string
	from, to int
	allProto bool
	proto    string // set for GCP firewall rules, where one rule lists several protocols
}

func openIngress(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		if !(rc.Change.Actions.Create() || rc.Change.Actions.Update() || rc.Change.Actions.Replace()) {
			return
		}
		if cidrUnknown(rc) {
			out = append(out, unknownFinding("SW003", rc, "The allowed source range"))
		}
		was := map[ingress]bool{}
		for _, r := range openRules(rc.Type, before) {
			was[r] = true
		}
		for _, r := range openRules(rc.Type, after) {
			if was[r] {
				continue
			}
			sev, why := Review, fmt.Sprintf("ports %d-%d", r.from, r.to)
			if r.from == r.to {
				why = fmt.Sprintf("port %d", r.from)
			}
			switch {
			case r.allProto || (r.from <= 0 && r.to >= 65535):
				sev, why = Deny, "every port"
			case r.from == r.to && (r.from == 80 || r.from == 443):
				continue
			default:
				for _, port := range sortedPorts {
					if port >= r.from && port <= r.to {
						if r.from == r.to {
							sev, why = Deny, fmt.Sprintf("%s (%s)", why, sensitivePorts[port])
						} else {
							sev, why = Deny, fmt.Sprintf("%s, which includes %s on %d", why, sensitivePorts[port], port)
						}
						break
					}
				}
			}
			out = append(out, Finding{Rule: "SW003", Severity: sev, Address: rc.Address, Action: actionName(rc.Change.Actions),
				Message: fmt.Sprintf("Opens %s to %s, which is %s.", why, r.cidr, rangeSize(r.cidr))})
		}
	})
	return out
}

func cidrUnknown(rc *tfjson.ResourceChange) bool {
	switch rc.Type {
	case "aws_security_group":
		// A group with no inline rules plans `ingress` as wholly unknown; that isn't an open range.
		au := obj(rc.Change.AfterUnknown)
		for _, r := range objList(au["ingress"]) {
			if anyTrue(r["cidr_blocks"]) || anyTrue(r["ipv6_cidr_blocks"]) {
				return true
			}
		}
	case "aws_security_group_rule":
		t, _ := strAttr(obj(rc.Change.After), "type")
		return t == "ingress" && unknown(rc, "cidr_blocks", "ipv6_cidr_blocks")
	case "aws_vpc_security_group_ingress_rule":
		return unknown(rc, "cidr_ipv4", "cidr_ipv6")
	case "google_compute_firewall":
		return unknown(rc, "source_ranges")
	}
	return false
}

func openRules(typ string, m map[string]interface{}) []ingress {
	if m == nil {
		return nil
	}
	collect := func(r map[string]interface{}, cidrKeys ...string) []ingress {
		var res []ingress
		from, _ := numAttr(r, "from_port")
		to, _ := numAttr(r, "to_port")
		proto, _ := strAttr(r, "protocol")
		if proto == "" {
			proto, _ = strAttr(r, "ip_protocol")
		}
		for _, k := range cidrKeys {
			for _, c := range wideRanges(strList(r[k])) {
				res = append(res, ingress{cidr: c, from: int(from), to: int(to), allProto: proto == "-1" || proto == "all"})
			}
		}
		return res
	}
	switch typ {
	case "aws_security_group":
		var res []ingress
		for _, r := range objList(m["ingress"]) {
			res = append(res, collect(r, "cidr_blocks", "ipv6_cidr_blocks")...)
		}
		return res
	case "aws_security_group_rule":
		if t, _ := strAttr(m, "type"); t != "ingress" {
			return nil
		}
		return collect(m, "cidr_blocks", "ipv6_cidr_blocks")
	case "aws_vpc_security_group_ingress_rule":
		return collect(m, "cidr_ipv4", "cidr_ipv6")
	case "google_compute_firewall":
		return gcpFirewallRules(m)
	}
	return nil
}

var policyAttrs = map[string]string{
	"aws_iam_policy":            "policy",
	"aws_iam_role_policy":       "policy",
	"aws_iam_user_policy":       "policy",
	"aws_iam_group_policy":      "policy",
	"aws_iam_role":              "assume_role_policy",
	"aws_s3_bucket_policy":      "policy",
	"aws_sqs_queue_policy":      "policy",
	"aws_sns_topic_policy":      "policy",
	"aws_ecr_repository_policy": "policy",
	"aws_lambda_permission":     "",
}

func broadPolicy(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		attr, ok := policyAttrs[rc.Type]
		if !ok || !(rc.Change.Actions.Create() || rc.Change.Actions.Update() || rc.Change.Actions.Replace()) {
			return
		}
		if rc.Type == "aws_lambda_permission" {
			if unknown(rc, "principal") {
				out = append(out, unknownFinding("SW004", rc, "The principal allowed to invoke the function"))
			}
			if pr, _ := strAttr(after, "principal"); pr == "*" {
				out = append(out, Finding{Rule: "SW004", Severity: Deny, Address: rc.Address, Action: actionName(rc.Change.Actions),
					Message: "Lets any AWS account or anonymous caller invoke this function (principal is *)."})
			}
			return
		}
		doc, _ := strAttr(after, attr)
		prev, _ := strAttr(before, attr)
		if doc == "" && unknown(rc, attr) {
			out = append(out, unknownFinding("SW004", rc, "The policy document"))
			return
		}
		if doc == "" || doc == prev {
			return
		}
		trust := attr == "assume_role_policy"
		resourcePolicy := rc.Type != "aws_iam_policy" && rc.Type != "aws_iam_role_policy" && rc.Type != "aws_iam_user_policy" && rc.Type != "aws_iam_group_policy"
		for _, s := range statements(doc) {
			if !strings.EqualFold(str(s["Effect"]), "Allow") {
				continue
			}
			add := func(sev Severity, msg string) {
				out = append(out, Finding{Rule: "SW004", Severity: sev, Address: rc.Address, Action: actionName(rc.Change.Actions), Message: msg})
			}
			_, hasCond := s["Condition"]
			if (trust || resourcePolicy) && anyPrincipal(s["Principal"]) && !hasCond {
				if trust {
					add(Deny, "The trust policy lets anyone assume this role (Principal is *, no Condition).")
				} else {
					add(Deny, "The resource policy allows anyone (Principal is *, no Condition), which makes it public.")
				}
				continue
			}
			if trust {
				continue
			}
			actions, resources := strList(s["Action"]), strList(s["Resource"])
			allRes := contains(resources, "*")
			switch {
			case contains(actions, "*") && allRes:
				add(Deny, "Grants every action on every resource (Action * and Resource *), which is full admin.")
			case contains(actions, "*"):
				add(Review, "Grants every action (Action *) on the listed resources.")
			case s["NotAction"] != nil:
				add(Review, "Uses NotAction with Allow, which grants everything except the listed actions.")
			case allRes && serviceWildcards(actions) != "":
				add(Review, fmt.Sprintf("Grants %s on every resource (Resource *).", serviceWildcards(actions)))
			}
		}
	})
	return out
}

func madePublic(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		a := rc.Change.Actions
		add := func(sev Severity, msg string) {
			out = append(out, Finding{Rule: "SW005", Severity: sev, Address: rc.Address, Action: actionName(a), Message: msg})
		}
		if a.Delete() && rc.Type == "aws_s3_bucket_public_access_block" {
			add(Review, "Removes the bucket's public access block, so a public ACL or policy would take effect.")
			return
		}
		if !(a.Create() || a.Update() || a.Replace()) {
			return
		}
		switch rc.Type {
		case "aws_db_instance", "aws_rds_cluster_instance":
			if unknown(rc, "publicly_accessible") {
				out = append(out, unknownFinding("SW005", rc, "Whether the database is publicly accessible"))
			}
			if pub, _ := boolAttr(after, "publicly_accessible"); pub {
				if was, _ := boolAttr(before, "publicly_accessible"); !was {
					add(Deny, "publicly_accessible becomes true, so the database gets a public endpoint.")
				}
			}
		case "aws_s3_bucket_public_access_block":
			var off []string
			for _, k := range []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"} {
				if v, ok := boolAttr(after, k); ok && !v {
					if b, _ := boolAttr(before, k); b || before == nil {
						off = append(off, k)
					}
				}
			}
			if len(off) > 0 {
				add(Review, fmt.Sprintf("Public access protection is off: %s.", strings.Join(off, ", ")))
			}
		case "aws_s3_bucket_acl":
			if unknown(rc, "acl") {
				out = append(out, unknownFinding("SW005", rc, "The bucket ACL"))
			}
			if acl, _ := strAttr(after, "acl"); acl == "public-read" || acl == "public-read-write" {
				add(Deny, fmt.Sprintf("The bucket ACL is %s, so anyone on the internet can read it.", acl))
			}
		case "aws_eks_cluster":
			for _, vc := range objList(after["vpc_config"]) {
				if pub, _ := boolAttr(vc, "endpoint_public_access"); pub {
					c, ok := firstWide(strList(vc["public_access_cidrs"]))
					old := first(before, "vpc_config")
					if was, _ := boolAttr(old, "endpoint_public_access"); was && contains(strList(old["public_access_cidrs"]), c) {
						continue
					}
					if ok {
						add(Review, fmt.Sprintf("The Kubernetes API endpoint is public and open to %s.", c))
					}
				}
			}
		}
	})
	return out
}

func encryptionOff(p *tfjson.Plan, _ Policy) []Finding {
	keys := map[string]string{
		"aws_db_instance": "storage_encrypted", "aws_rds_cluster": "storage_encrypted", "aws_docdb_cluster": "storage_encrypted",
		"aws_ebs_volume": "encrypted", "aws_efs_file_system": "encrypted",
	}
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		k, ok := keys[rc.Type]
		a := rc.Change.Actions
		if !ok || !(a.Create() || a.Replace() || a.Update()) {
			return
		}
		if v, ok := boolAttr(after, k); ok && !v {
			if b, _ := boolAttr(before, k); b || a.Create() || a.Replace() {
				out = append(out, Finding{Rule: "SW006", Severity: Review, Address: rc.Address, Action: actionName(a),
					Message: fmt.Sprintf("%s is false, so data is stored unencrypted.", k)})
			}
		}
	})
	return out
}

// A security group with no inline rules and one whose dynamic rules depend on apply-time values
// look the same in a plan, so this is a notice by default. Teams can raise it in policy.
func ingressUnknown(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, _, after map[string]interface{}) {
		a := rc.Change.Actions
		if rc.Type != "aws_security_group" || !(a.Create() || a.Update() || a.Replace()) {
			return
		}
		if b, ok := obj(rc.Change.AfterUnknown)["ingress"].(bool); ok && b {
			if _, known := after["ingress"]; !known {
				out = append(out, Finding{Rule: "SW008", Severity: Info, Address: rc.Address, Action: actionName(a),
					Message: "Its inbound rules aren't known until apply. That's normal when rules are managed separately, but a dynamic block built from apply-time values would also look like this."})
			}
		}
	})
	return out
}

func massDelete(p *tfjson.Plan, pol Policy) []Finding {
	var gone []string
	managed(p, func(rc *tfjson.ResourceChange, _, _ map[string]interface{}) {
		if rc.Change.Actions.Delete() || rc.Change.Actions.Replace() {
			gone = append(gone, rc.Address)
		}
	})
	if len(gone) < pol.MaxDeletes {
		return nil
	}
	sort.Strings(gone)
	return []Finding{{Rule: "SW007", Severity: Review, Address: "(whole plan)", Action: "delete",
		Message: fmt.Sprintf("Destroys or replaces %d resources at once (limit %d). Check this is the stack you meant to target.", len(gone), pol.MaxDeletes)}}
}

func statements(doc string) []map[string]interface{} {
	var d map[string]interface{}
	if json.Unmarshal([]byte(doc), &d) != nil {
		return nil
	}
	switch st := d["Statement"].(type) {
	case []interface{}:
		return objList(st)
	case map[string]interface{}:
		return []map[string]interface{}{st}
	}
	return nil
}

func anyPrincipal(v interface{}) bool {
	switch p := v.(type) {
	case string:
		return p == "*"
	case map[string]interface{}:
		for _, x := range p {
			if contains(strList(x), "*") {
				return true
			}
		}
	}
	return false
}

func serviceWildcards(actions []string) string {
	var w []string
	for _, a := range actions {
		if strings.HasSuffix(a, ":*") {
			w = append(w, a)
		}
	}
	return strings.Join(w, ", ")
}

// unknown reports whether any of the keys is computed at apply time, anywhere inside its value.
func unknown(rc *tfjson.ResourceChange, keys ...string) bool {
	au := obj(rc.Change.AfterUnknown)
	for _, k := range keys {
		if anyTrue(au[k]) {
			return true
		}
	}
	return false
}

func anyTrue(v interface{}) bool {
	switch x := v.(type) {
	case bool:
		return x
	case []interface{}:
		for _, e := range x {
			if anyTrue(e) {
				return true
			}
		}
	case map[string]interface{}:
		for _, e := range x {
			if anyTrue(e) {
				return true
			}
		}
	}
	return false
}

func unknownFinding(rule string, rc *tfjson.ResourceChange, what string) Finding {
	return Finding{Rule: rule, Severity: Review, Address: rc.Address, Action: actionName(rc.Change.Actions),
		Message: fmt.Sprintf("%s is not known until apply (it depends on something created in this plan), so it can't be checked. Review it by hand, or apply the dependency first.", what)}
}

func obj(v interface{}) map[string]interface{} {
	m, _ := v.(map[string]interface{})
	return m
}

func objList(v interface{}) []map[string]interface{} {
	var out []map[string]interface{}
	if l, ok := v.([]interface{}); ok {
		for _, x := range l {
			if m, ok := x.(map[string]interface{}); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

func str(v interface{}) string {
	s, _ := v.(string)
	return s
}

func strList(v interface{}) []string {
	switch x := v.(type) {
	case string:
		if x == "" {
			return nil
		}
		return []string{x}
	case []interface{}:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func boolAttr(m map[string]interface{}, k string) (bool, bool) {
	b, ok := m[k].(bool)
	return b, ok
}

func numAttr(m map[string]interface{}, k string) (float64, bool) {
	n, ok := m[k].(float64)
	return n, ok
}

func strAttr(m map[string]interface{}, k string) (string, bool) {
	s, ok := m[k].(string)
	return s, ok
}
