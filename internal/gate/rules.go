package gate

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"reflect"
	"regexp"
	"sort"
	"strconv"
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
	{"SW001", "Stateful resource destroyed or replaced", Review, both(statefulDestroy, anyStateful)},
	{"SW002", "Data protection turned off", Review, both(protectionRemoved, bySetting("SW002"), historyGaps("SW002"))},
	{"SW003", "Ingress opened to the internet", Review, both(openIngress, surfaceIngress, bySetting("SW003"))},
	{"SW004", "IAM or resource policy too broad", Review, both(broadPolicy, platformBroad, defaultIdentity, manifestUnknown, bySetting("SW004"), historyGaps("SW004"))},
	{"SW005", "Resource made public", Deny, both(madePublic, platformPublic, surfacePublic, bySetting("SW005"), historyGaps("SW005"))},
	{"SW006", "Encryption at rest turned off", Review, both(encryptionOff, moreEncryption, bySetting("SW006"))},
	{"SW007", "Many resources destroyed in one change", Review, massDelete},
	{"SW008", "Inbound rules not known until apply", Info, ingressUnknown},
	{"SW009", "CDN taken down or its protection weakened", Review, both(edgeWeakened, historyGaps("SW009"))},
	{"SW010", "Audit logging or threat detection turned off", Review, both(auditOff, bySetting("SW010"), historyGaps("SW010"))},
	{"SW011", "Workload given control of its node", Review, both(nodeAccess, helmNode)},
	{"SW012", "Running service taken down", Review, both(servingDown, historyGaps("SW012"))},
	{"SW013", "Encryption in transit weakened", Review, both(transitWeakened, bySetting("SW013"))},
	{"SW014", "Cluster safeguard turned off", Review, safeguardOff},
	{"SW015", "Version downgraded", Review, bySetting("SW015")},
	{"SW016", "Resource dropped from state", Info, forgotten},
	{"SW017", "Sign-in weakened", Review, bySetting("SW017")},
	{"SW018", "Branch protection weakened", Review, branchWeakened},
	{"SW019", "Container image tag that moves", Info, movingImage},
}

var stateful = map[string]string{
	"aws_db_instance":                     "an RDS database",
	"aws_rds_cluster":                     "an Aurora cluster",
	"aws_rds_cluster_instance":            "an Aurora instance",
	"aws_rds_global_cluster":              "an Aurora global cluster",
	"aws_docdb_cluster":                   "a DocumentDB cluster",
	"aws_docdb_cluster_instance":          "a DocumentDB instance",
	"aws_dynamodb_table":                  "a DynamoDB table",
	"aws_elasticache_cluster":             "an ElastiCache cluster",
	"aws_elasticache_replication_group":   "an ElastiCache replication group",
	"aws_s3_bucket":                       "an S3 bucket",
	"aws_efs_file_system":                 "an EFS file system",
	"aws_ebs_volume":                      "an EBS volume",
	"aws_kms_key":                         "a KMS key (data encrypted with it becomes unreadable)",
	"aws_eks_cluster":                     "an EKS cluster",
	"aws_iam_openid_connect_provider":     "an OIDC provider (every role trusting it stops working)",
	"aws_iam_role":                        "an IAM role (everything that assumes it loses access)",
	"aws_secretsmanager_secret":           "a Secrets Manager secret",
	"aws_opensearch_domain":               "an OpenSearch domain",
	"aws_redshift_cluster":                "a Redshift cluster",
	"aws_msk_cluster":                     "an MSK cluster",
	"aws_backup_vault":                    "a backup vault",
	"aws_route53_zone":                    "a Route 53 hosted zone",
	"aws_db_snapshot":                     "an RDS snapshot (a backup)",
	"aws_db_cluster_snapshot":             "an Aurora snapshot (a backup)",
	"aws_ebs_snapshot":                    "an EBS snapshot (a backup)",
	"aws_neptune_cluster":                 "a Neptune cluster",
	"aws_neptune_cluster_instance":        "a Neptune instance",
	"aws_memorydb_cluster":                "a MemoryDB cluster",
	"aws_elasticsearch_domain":            "an Elasticsearch domain",
	"aws_opensearchserverless_collection": "an OpenSearch Serverless collection",
	"aws_redshiftserverless_namespace":    "a Redshift Serverless namespace",
	"aws_dynamodb_global_table":           "a DynamoDB global table",
	"aws_keyspaces_table":                 "a Keyspaces table",
	"aws_qldb_ledger":                     "a QLDB ledger",
	"aws_timestreamwrite_database":        "a Timestream database",
	"aws_timestreamwrite_table":           "a Timestream table",
	"aws_kinesis_stream":                  "a Kinesis stream (unread records are lost)",
	"aws_sqs_queue":                       "an SQS queue (unread messages are lost)",
	"aws_mq_broker":                       "an MQ broker",
	"aws_ecr_repository":                  "an ECR repository (and the images in it)",
	"aws_cloudwatch_log_group":            "a CloudWatch log group (and its logs)",
	"aws_cognito_user_pool":               "a Cognito user pool (and every user in it)",
	"aws_ssm_parameter":                   "an SSM parameter",
	"aws_fsx_lustre_file_system":          "an FSx file system",
	"aws_fsx_windows_file_system":         "an FSx file system",
	"aws_fsx_ontap_file_system":           "an FSx file system",
	"aws_fsx_openzfs_file_system":         "an FSx file system",
	"aws_glue_catalog_database":           "a Glue catalog database",
	"aws_lightsail_database":              "a Lightsail database",
	"google_sql_database_instance":        "a Cloud SQL instance",
	"google_storage_bucket":               "a GCS bucket",
	"azurerm_mssql_database":              "an Azure SQL database",
	"azurerm_postgresql_flexible_server":  "an Azure PostgreSQL server",
	"azurerm_storage_account":             "an Azure storage account",
	"kubernetes_persistent_volume_claim":  "a Kubernetes volume claim",
	"kubernetes_persistent_volume":        "a Kubernetes persistent volume",
	"kubernetes_namespace":                "a Kubernetes namespace (and everything in it)",
}

var sensitivePorts = map[int]string{
	22: "SSH", 23: "Telnet", 135: "Windows RPC", 139: "NetBIOS", 445: "SMB", 2375: "the Docker API", 2376: "the Docker API",
	5900: "VNC", 5985: "WinRM", 5986: "WinRM", 6443: "the Kubernetes API", 9042: "Cassandra", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle",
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
		rc = manifestAsTyped(rc)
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

// Settings that guard data when true. Null or missing after the change means off.
var guards = map[string]string{
	"deletion_protection":         "deletion_protection",
	"deletion_protection_enabled": "deletion_protection_enabled",
	"enable_deletion_protection":  "enable_deletion_protection",
	"enable_key_rotation":         "enable_key_rotation (automatic key rotation)",
	"purge_protection_enabled":    "purge_protection_enabled",
}

func protectionRemoved(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		a := rc.Change.Actions
		addSev := func(sev Severity, msg string) {
			out = append(out, Finding{Rule: "SW002", Severity: sev, Address: rc.Address, Action: actionName(a), Message: msg})
		}
		add := func(msg string) { addSev(Review, msg) }
		unk := func(what string) { out = append(out, unknownFinding("SW002", rc, what)) }
		if a.Delete() {
			switch rc.Type {
			case "aws_s3_bucket_versioning":
				if str(first(before, "versioning_configuration")["status"]) == "Enabled" {
					add("Removes the bucket's versioning setting, so overwritten and deleted objects may no longer be recoverable.")
				}
			case "aws_backup_vault_lock_configuration":
				add("Removes the backup vault lock, so recovery points in the vault can be deleted.")
			case "azurerm_management_lock":
				add("Removes a management lock, so what it protected can be deleted or changed.")
			}
			return
		}
		if a.Create() && !a.Replace() {
			if rc.Type == "aws_db_instance" || rc.Type == "aws_rds_cluster" {
				if n, ok := numAttr(after, "backup_retention_period"); ok && n == 0 {
					addSev(Info, "This database is created with backup_retention_period 0, so it has no automated backups.")
				}
			}
			return
		}
		if !a.Update() && !a.Replace() {
			return
		}
		keys := make([]string, 0, len(guards))
		for k := range guards {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if b, ok := boolAttr(before, k); !ok || !b {
				continue
			}
			if on, ok := boolAttr(after, k); ok && on {
				continue
			} else if !ok && unknown(rc, k) {
				unk("Whether " + guards[k] + " stays on")
				continue
			}
			add(guards[k] + " goes from true to false.")
		}
		if a, ok := boolAttr(after, "skip_final_snapshot"); ok && a {
			if b, _ := boolAttr(before, "skip_final_snapshot"); !b {
				add("skip_final_snapshot becomes true, so a later destroy takes no final snapshot.")
			}
		} else if !ok && unknown(rc, "skip_final_snapshot") {
			if b, ok := boolAttr(before, "skip_final_snapshot"); ok && !b {
				unk("Whether a final snapshot is still taken on destroy")
			}
		}
		if b, ok := numAttr(before, "backup_retention_period"); ok && b > 0 {
			switch a, ok := numAttr(after, "backup_retention_period"); {
			case ok && a == 0:
				add(fmt.Sprintf("backup_retention_period drops from %g days to 0, which turns automated backups off.", b))
			case ok && a < b:
				add(fmt.Sprintf("backup_retention_period drops from %g days to %g, so older backups are deleted.", b, a))
			case !ok && unknown(rc, "backup_retention_period"):
				unk("How long backups are kept")
			}
		}
		for _, k := range []string{"force_destroy", "delete_contents_on_destroy"} {
			if a, ok := boolAttr(after, k); ok && a {
				if b, _ := boolAttr(before, k); !b {
					add(k + " becomes true, so a later destroy deletes the contents too.")
				}
			}
		}
		if a, ok := boolAttr(after, "delete_automated_backups"); ok && a {
			if b, ok := boolAttr(before, "delete_automated_backups"); ok && !b {
				add("delete_automated_backups becomes true, so automated backups are removed when the database is deleted.")
			}
		}
		switch rc.Type {
		case "aws_dynamodb_table":
			if on, _ := boolAttr(first(before, "point_in_time_recovery"), "enabled"); on {
				if now, _ := boolAttr(first(after, "point_in_time_recovery"), "enabled"); !now {
					if unknownAt(obj(rc.Change.AfterUnknown), "enabled", "point_in_time_recovery") {
						unk("Whether point-in-time recovery stays on")
					} else {
						add("Point-in-time recovery is turned off, so the table can no longer be restored to an earlier moment.")
					}
				}
			}
		case "aws_s3_bucket_versioning":
			if str(first(before, "versioning_configuration")["status"]) == "Enabled" {
				if now := str(first(after, "versioning_configuration")["status"]); now != "Enabled" && !unknown(rc, "versioning_configuration") {
					add("Bucket versioning goes from Enabled to " + now + ", so overwritten and deleted objects can no longer be recovered.")
				}
			}
		case "aws_kms_key":
			if on, ok := boolAttr(before, "is_enabled"); ok && on {
				if now, ok := boolAttr(after, "is_enabled"); ok && !now {
					add("The KMS key is disabled, so nothing encrypted with it can be read until it is enabled again.")
				}
			}
		case "aws_cloudwatch_log_group":
			was, _ := numAttr(before, "retention_in_days")
			now, ok := numAttr(after, "retention_in_days")
			// 0 means keep forever.
			if ok && now > 0 && (was == 0 || now < was) {
				add(fmt.Sprintf("retention_in_days becomes %g, so older logs are deleted.", now))
			}
		}
		platformProtection(rc, before, after, add, unk)
		azureProtection(rc, before, after, add)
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

// Sources that mean every address without being written as a range.
const (
	gcpNoSource   = "0.0.0.0/0 (no source is set, which GCP reads as every address)"
	azureAny      = "any source (*)"
	azureInternet = "the Internet service tag"
)

func rangeSize(label string) string {
	if size, ok := wideRange(label); ok {
		return size
	}
	if label == gcpNoSource || label == azureAny || label == azureInternet {
		return "the whole internet"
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
	proto    string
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
		au := obj(rc.Change.AfterUnknown)
		if rc.Type == "google_compute_firewall" && unknown(rc, "allow") && len(gcpSources(after, au)) > 0 {
			out = append(out, unknownFinding("SW003", rc, "What this rule lets in"))
		}
		// A replaced rule is a new one, possibly on another security group. So is a firewall
		// rule that now applies to more instances.
		if rc.Change.Actions.Replace() || (rc.Type == "google_compute_firewall" && gcpTargetsWidened(before, after)) {
			before = nil
		}
		was := openRules(rc.Type, before, nil)
		for _, r := range openRules(rc.Type, after, au) {
			if alreadyOpen(r, was) {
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

// alreadyOpen reports whether an earlier rule let in the same range on at least these ports.
func alreadyOpen(r ingress, was []ingress) bool {
	for _, w := range was {
		if w.cidr != r.cidr {
			continue
		}
		if w.allProto || (!r.allProto && (w.proto == r.proto || w.proto == "*") && w.from <= r.from && w.to >= r.to) {
			return true
		}
	}
	return false
}

func cidrUnknown(rc *tfjson.ResourceChange) bool {
	switch rc.Type {
	case "aws_security_group", "aws_default_security_group":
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
	case "google_compute_firewall_policy_rule", "google_compute_network_firewall_policy_rule", "google_compute_region_network_firewall_policy_rule":
		return unknownAt(obj(rc.Change.AfterUnknown), "src_ip_ranges", "match")
	case "azurerm_network_security_rule":
		return unknown(rc, "source_address_prefix", "source_address_prefixes")
	case "azurerm_network_security_group":
		for _, r := range objList(obj(rc.Change.AfterUnknown)["security_rule"]) {
			if anyTrue(r["source_address_prefix"]) || anyTrue(r["source_address_prefixes"]) {
				return true
			}
		}
	}
	return false
}

// openRules lists what a rule lets in from ranges too wide to be one network. au is the plan's
// record of values not known until apply, or nil for the state before the change.
func openRules(typ string, m, au map[string]interface{}) []ingress {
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
		proto = strings.ToLower(proto)
		switch proto {
		case "6":
			proto = "tcp"
		case "17":
			proto = "udp"
		case "icmp", "icmpv6", "1", "58":
			// No ports to open; from_port and to_port hold the ICMP type and code.
			return nil
		}
		all := proto == "-1" || proto == "all"
		for _, k := range cidrKeys {
			for _, c := range wideRanges(strList(r[k])) {
				res = append(res, ingress{cidr: c, from: int(from), to: int(to), allProto: all, proto: proto})
			}
		}
		return res
	}
	switch typ {
	case "aws_security_group", "aws_default_security_group":
		var res []ingress
		for _, r := range objList(m["ingress"]) {
			res = append(res, collect(r, "cidr_blocks", "ipv6_cidr_blocks")...)
		}
		return res
	case "aws_security_group_rule":
		// A type that isn't known yet is read as ingress.
		if t, known := strAttr(m, "type"); known && t != "ingress" {
			return nil
		}
		return collect(m, "cidr_blocks", "ipv6_cidr_blocks")
	case "aws_vpc_security_group_ingress_rule":
		return collect(m, "cidr_ipv4", "cidr_ipv6")
	case "google_compute_firewall":
		return gcpFirewallRules(m, au)
	case "google_compute_firewall_policy_rule", "google_compute_network_firewall_policy_rule", "google_compute_region_network_firewall_policy_rule":
		return gcpPolicyRules(m)
	case "azurerm_network_security_rule":
		return azureRule(m)
	case "azurerm_network_security_group":
		var res []ingress
		for _, r := range objList(m["security_rule"]) {
			res = append(res, azureRule(r)...)
		}
		return res
	}
	return nil
}

var policyAttrs = map[string]string{
	"aws_iam_policy":                            "policy",
	"aws_iam_role_policy":                       "policy",
	"aws_iam_user_policy":                       "policy",
	"aws_iam_group_policy":                      "policy",
	"aws_ssoadmin_permission_set_inline_policy": "inline_policy",
	"aws_iam_role":                              "assume_role_policy",
	"aws_s3_bucket_policy":                      "policy",
	"aws_s3_bucket":                             "policy",
	"aws_sqs_queue_policy":                      "policy",
	"aws_sqs_queue":                             "policy",
	"aws_sns_topic_policy":                      "policy",
	"aws_sns_topic":                             "policy",
	"aws_ecr_repository_policy":                 "policy",
	"aws_kms_key":                               "policy",
	"aws_kms_key_policy":                        "policy",
	"aws_secretsmanager_secret_policy":          "policy",
	"aws_efs_file_system_policy":                "policy",
	"aws_glacier_vault":                         "access_policy",
	"aws_opensearch_domain":                     "access_policies",
	"aws_opensearch_domain_policy":              "access_policies",
	"aws_elasticsearch_domain":                  "access_policies",
	"aws_elasticsearch_domain_policy":           "access_policies",
	"aws_cloudwatch_log_resource_policy":        "policy_document",
	"aws_lambda_permission":                     "",
}

// Types that fill in their own policy when none is given, so an unknown one means nothing.
var computedPolicy = map[string]bool{
	"aws_s3_bucket": true, "aws_sqs_queue": true, "aws_sns_topic": true, "aws_kms_key": true,
	"aws_opensearch_domain": true, "aws_elasticsearch_domain": true,
}

var identityPolicy = map[string]bool{
	"aws_iam_policy": true, "aws_iam_role_policy": true, "aws_iam_user_policy": true, "aws_iam_group_policy": true,
	"aws_ssoadmin_permission_set_inline_policy": true,
}

var attachArn = map[string]string{
	"aws_iam_role_policy_attachment":         "policy_arn",
	"aws_iam_user_policy_attachment":         "policy_arn",
	"aws_iam_group_policy_attachment":        "policy_arn",
	"aws_iam_policy_attachment":              "policy_arn",
	"aws_ssoadmin_managed_policy_attachment": "managed_policy_arn",
}

// Managed policies that amount to control of the account. true means full admin.
var powerful = map[string]bool{
	"AdministratorAccess": true, "IAMFullAccess": false, "PowerUserAccess": false,
	"AWSOrganizationsFullAccess": false, "SecurityAudit": false,
}

func managedPolicy(arn string) (name string, admin, hit bool) {
	i := strings.LastIndex(arn, "/")
	if !strings.Contains(arn, ":iam::aws:policy/") || i < 0 {
		return "", false, false
	}
	name = arn[i+1:]
	admin, hit = powerful[name]
	if name == "SecurityAudit" {
		hit = false
	}
	return name, admin, hit
}

// Actions that let whoever holds them give themselves more access.
var escalation = map[string]bool{
	"iam:passrole": true, "iam:createaccesskey": true, "iam:attachrolepolicy": true, "iam:attachuserpolicy": true,
	"iam:attachgrouppolicy": true, "iam:putrolepolicy": true, "iam:putuserpolicy": true, "iam:putgrouppolicy": true,
	"iam:createpolicyversion": true, "iam:setdefaultpolicyversion": true, "iam:updateassumerolepolicy": true,
	"iam:createloginprofile": true, "iam:updateloginprofile": true, "iam:addusertogroup": true, "sts:assumerole": true,
}

func escalating(actions []string) []string {
	var out []string
	for _, a := range actions {
		l := strings.ToLower(a)
		wild := strings.HasPrefix(l, "iam:") && strings.Contains(l, "*") && l != "iam:*" &&
			!strings.HasPrefix(l, "iam:get") && !strings.HasPrefix(l, "iam:list") && !strings.HasPrefix(l, "iam:generate") && !strings.HasPrefix(l, "iam:simulate")
		if escalation[l] || wild {
			out = append(out, a)
		}
	}
	return out
}

var everyOfService = regexp.MustCompile(`^arn:[^:]*:[^:]*:[^:]*:[^:]*:\*$`)

func allResources(resources []string) bool {
	for _, r := range resources {
		if r == "*" || everyOfService.MatchString(r) {
			return true
		}
	}
	return false
}

// emptyCondition reports whether a Condition narrows nothing: only a TLS requirement,
// a wildcard value or a source range that covers the internet.
func emptyCondition(v interface{}) bool {
	cond := obj(v)
	for op, block := range cond {
		// A negated test with a wildcard matches nobody, which is as narrow as it gets.
		if strings.Contains(op, "Not") {
			return false
		}
		for key, val := range obj(block) {
			vals := strList(val)
			if b, ok := val.(bool); ok {
				vals = []string{fmt.Sprint(b)}
			}
			switch k := strings.ToLower(key); {
			case k == "aws:securetransport":
			case k == "aws:sourceip":
				if _, wide := firstWide(vals); !wide {
					return false
				}
			case len(vals) > 0 && allStars(vals):
			default:
				return false
			}
		}
	}
	return true
}

func allStars(vals []string) bool {
	for _, v := range vals {
		if strings.Trim(v, "*") != "" {
			return false
		}
	}
	return true
}

func sameJSON(a, b string) bool {
	var x, y interface{}
	if json.Unmarshal([]byte(a), &x) != nil || json.Unmarshal([]byte(b), &y) != nil {
		return a == b
	}
	return reflect.DeepEqual(x, y)
}

// checkDoc reports what one policy document grants too widely.
func checkDoc(doc string, trust, identity bool, add func(Severity, string)) {
	if !json.Valid([]byte(doc)) {
		add(Review, "The policy document is not valid JSON, so it can't be checked.")
		return
	}
	for _, s := range statements(doc) {
		if !strings.EqualFold(str(s["Effect"]), "Allow") {
			continue
		}
		open := s["Condition"] == nil || emptyCondition(s["Condition"])
		if !identity {
			switch {
			case s["NotPrincipal"] != nil:
				add(Deny, "Uses NotPrincipal with Allow, which lets in everyone except the listed principals.")
			case anyPrincipal(s["Principal"]) && open && trust:
				add(Deny, "The trust policy lets anyone assume this role (Principal is * or any account, with no Condition that narrows it).")
			case anyPrincipal(s["Principal"]) && open:
				add(Deny, "The resource policy allows anyone (Principal is * or any account, with no Condition that narrows it), which makes it public.")
			case trust && open && webIdentity(s["Principal"]) != "":
				add(Review, fmt.Sprintf("The trust policy accepts every identity from %s, with no Condition on the subject or audience. For a shared provider such as GitHub Actions that is every repository on it.", webIdentity(s["Principal"])))
			case trust:
			case contains(strList(s["Action"]), "*"):
				add(Review, "Grants every action (Action *) to the listed principals.")
			case s["NotAction"] != nil:
				add(Review, "Uses NotAction with Allow, which grants everything except the listed actions.")
			}
			continue
		}
		actions, resources := strList(s["Action"]), strList(s["Resource"])
		allRes := allResources(resources) || s["NotResource"] != nil
		lower := strings.ToLower(strings.Join(actions, " "))
		switch {
		case contains(actions, "*") && allRes:
			add(Deny, "Grants every action on every resource (Action * and Resource *), which is full admin.")
		case contains(strings.Fields(lower), "iam:*") && allRes:
			add(Deny, "Grants iam:* on every resource, which lets the holder give themselves full admin.")
		case contains(actions, "*"):
			add(Review, "Grants every action (Action *) on the listed resources.")
		case s["NotAction"] != nil:
			add(Review, "Uses NotAction with Allow, which grants everything except the listed actions.")
		case allRes && serviceWildcards(actions) != "":
			add(Review, fmt.Sprintf("Grants %s on every resource.", serviceWildcards(actions)))
		case allRes && len(escalating(actions)) > 0:
			add(Review, fmt.Sprintf("Grants %s on every resource, which the holder can use to give themselves more access.", strings.Join(escalating(actions), ", ")))
		}
	}
}

func broadPolicy(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		a := rc.Change.Actions
		if !(a.Create() || a.Update() || a.Replace()) {
			return
		}
		if a.Replace() {
			before = nil
		}
		add := func(sev Severity, msg string) {
			out = append(out, Finding{Rule: "SW004", Severity: sev, Address: rc.Address, Action: actionName(a), Message: msg})
		}
		grant := func(arn string) {
			switch name, admin, hit := managedPolicy(arn); {
			case hit && admin:
				add(Deny, fmt.Sprintf("Attaches the AWS managed policy %s, which is full admin.", name))
			case hit:
				add(Review, fmt.Sprintf("Attaches the AWS managed policy %s, which is close to full control of the account.", name))
			}
		}
		if key, ok := attachArn[rc.Type]; ok {
			if unknown(rc, key) && !attachesOwnPolicy(p, rc, key) {
				out = append(out, unknownFinding("SW004", rc, "The policy being attached"))
			}
			if arn := str(after[key]); arn != str(before[key]) {
				grant(arn)
			}
			return
		}
		attr, ok := policyAttrs[rc.Type]
		if !ok {
			return
		}
		if rc.Type == "aws_lambda_permission" {
			if unknown(rc, "principal") {
				out = append(out, unknownFinding("SW004", rc, "The principal allowed to invoke the function"))
			}
			pr, _ := strAttr(after, "principal")
			narrowed := str(after["source_arn"]) != "" || str(after["source_account"]) != "" || str(after["principal_org_id"]) != ""
			if was, _ := strAttr(before, "principal"); (pr == "*" || strings.Contains(pr, "::*:")) && !narrowed && was != pr {
				add(Deny, "Lets any AWS account or anonymous caller invoke this function (principal is * or any account).")
			}
			return
		}
		if rc.Type == "aws_iam_role" {
			old := strList(before["managed_policy_arns"])
			for _, arn := range strList(after["managed_policy_arns"]) {
				if !contains(old, arn) {
					grant(arn)
				}
			}
			had := map[string]string{}
			for _, ip := range objList(before["inline_policy"]) {
				had[str(ip["name"])] = str(ip["policy"])
			}
			for _, ip := range objList(after["inline_policy"]) {
				if doc := str(ip["policy"]); doc != "" && !sameJSON(doc, had[str(ip["name"])]) {
					checkDoc(doc, false, true, add)
				}
			}
		}
		doc, _ := strAttr(after, attr)
		prev, _ := strAttr(before, attr)
		if doc == "" && unknown(rc, attr) && !computedPolicy[rc.Type] {
			docs, ok := sourceDocs(p, rc, attr)
			if !ok {
				out = append(out, unknownFinding("SW004", rc, "The policy document"))
				return
			}
			// Parts of the document are still unknown, so it is read from what it is written with.
			// What the policy before the change already allowed is not new.
			had := map[string]bool{}
			if prev != "" {
				checkDoc(prev, attr == "assume_role_policy", identityPolicy[rc.Type], func(_ Severity, msg string) { had[msg] = true })
			}
			for _, d := range docs {
				checkDoc(d, attr == "assume_role_policy", identityPolicy[rc.Type], func(sev Severity, msg string) {
					if !had[msg] {
						add(sev, msg)
					}
				})
			}
			return
		}
		if doc == "" || sameJSON(doc, prev) {
			return
		}
		checkDoc(doc, attr == "assume_role_policy", identityPolicy[rc.Type], add)
	})
	return out
}

var everyoneGroups = map[string]string{
	"http://acs.amazonaws.com/groups/global/AllUsers":           "anyone on the internet",
	"http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "anyone with an AWS account",
}

// s3Public lists who a bucket or object ACL opens it to, for each way the provider spells an ACL.
func s3Public(m map[string]interface{}) []string {
	var out []string
	switch acl := str(m["acl"]); acl {
	case "public-read", "public-read-write":
		out = append(out, "the ACL is "+acl+", so anyone on the internet can reach it")
	case "authenticated-read":
		out = append(out, "the ACL is authenticated-read, so anyone with an AWS account can read it")
	}
	grants := objList(m["grant"])
	for _, pol := range objList(m["access_control_policy"]) {
		grants = append(grants, objList(pol["grant"])...)
	}
	for _, g := range grants {
		uri := str(g["uri"])
		if gr := first(g, "grantee"); gr != nil {
			uri = str(gr["uri"])
		}
		if who, ok := everyoneGroups[uri]; ok {
			out = append(out, "a grant gives access to "+who)
		}
	}
	return out
}

// granteeUnknown reports whether who an ACL grants to is not known yet. The display names in
// an ACL are always filled in at apply, so they don't count.
func granteeUnknown(acp interface{}) bool {
	if b, ok := acp.(bool); ok {
		return b
	}
	for _, pol := range objList(acp) {
		if b, ok := pol["grant"].(bool); ok && b {
			return true
		}
		for _, g := range objList(pol["grant"]) {
			if b, ok := g["grantee"].(bool); ok && b {
				return true
			}
			for _, gr := range objList(g["grantee"]) {
				if anyTrue(gr["uri"]) || anyTrue(gr["type"]) {
					return true
				}
			}
		}
	}
	return false
}

var publicFlag = map[string]string{
	"aws_db_instance": "database", "aws_rds_cluster_instance": "database", "aws_redshift_cluster": "cluster",
	"aws_neptune_cluster_instance": "database", "aws_dms_replication_instance": "replication instance", "aws_mq_broker": "broker",
}

// Types that pick the setting themselves when it is left out, so on a new one unknown means unset.
var computedPublic = map[string]bool{"aws_rds_cluster_instance": true, "aws_dms_replication_instance": true}

func madePublic(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		a := rc.Change.Actions
		add := func(sev Severity, msg string) {
			out = append(out, Finding{Rule: "SW005", Severity: sev, Address: rc.Address, Action: actionName(a), Message: msg})
		}
		pab := rc.Type == "aws_s3_bucket_public_access_block" || rc.Type == "aws_s3_account_public_access_block"
		if a.Delete() && pab {
			add(Review, "Removes the public access block, so a public ACL or policy would take effect.")
			return
		}
		if !(a.Create() || a.Update() || a.Replace()) {
			return
		}
		if a.Replace() {
			before = nil
		}
		if what, ok := publicFlag[rc.Type]; ok {
			if unknown(rc, "publicly_accessible") && !(computedPublic[rc.Type] && before == nil) {
				out = append(out, unknownFinding("SW005", rc, "Whether the "+what+" is publicly accessible"))
			}
			if pub, _ := boolAttr(after, "publicly_accessible"); pub {
				if was, _ := boolAttr(before, "publicly_accessible"); !was {
					add(Deny, fmt.Sprintf("publicly_accessible becomes true, so the %s gets a public endpoint.", what))
				}
			}
		}
		switch rc.Type {
		case "aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block":
			var off, unk []string
			for _, k := range []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"} {
				if v, ok := boolAttr(after, k); ok && !v {
					if b, _ := boolAttr(before, k); b || before == nil {
						off = append(off, k)
					}
				} else if !ok && unknown(rc, k) {
					unk = append(unk, k)
				}
			}
			if len(off) > 0 {
				add(Review, fmt.Sprintf("Public access protection is off: %s.", strings.Join(off, ", ")))
			}
			if len(unk) > 0 {
				out = append(out, unknownFinding("SW005", rc, "Public access protection ("+strings.Join(unk, ", ")+")"))
			}
		case "aws_s3_bucket_acl", "aws_s3_bucket", "aws_s3_object", "aws_s3_bucket_object", "aws_s3_object_copy":
			// Only the standalone ACL resource is checked for unknowns: buckets and objects
			// always plan their computed acl as unknown.
			if rc.Type == "aws_s3_bucket_acl" && (unknown(rc, "acl") || (str(after["acl"]) == "" && granteeUnknown(obj(rc.Change.AfterUnknown)["access_control_policy"]))) {
				out = append(out, unknownFinding("SW005", rc, "The ACL"))
			}
			was := s3Public(before)
			for _, why := range s3Public(after) {
				if !contains(was, why) {
					add(Deny, "This becomes public: "+why+".")
				}
			}
		case "aws_eks_cluster":
			open := func(m map[string]interface{}) (string, bool) {
				vc := first(m, "vpc_config")
				if pub, _ := boolAttr(vc, "endpoint_public_access"); !pub {
					return "", false
				}
				cidrs := strList(vc["public_access_cidrs"])
				// With no list, AWS opens the endpoint to 0.0.0.0/0.
				if len(cidrs) == 0 {
					return "0.0.0.0/0 (no public_access_cidrs are set)", true
				}
				return firstWide(cidrs)
			}
			au := obj(rc.Change.AfterUnknown)
			if pub, known := boolAttr(first(after, "vpc_config"), "endpoint_public_access"); known && !pub {
				return
			}
			if unknownAt(au, "public_access_cidrs", "vpc_config") || unknownAt(au, "endpoint_public_access", "vpc_config") {
				if _, was := open(before); !was {
					add(Review, "The Kubernetes API endpoint may be public, and who can reach it is not known until apply. When public_access_cidrs is left unset, AWS opens the endpoint to 0.0.0.0/0.")
				}
				return
			}
			if c, ok := open(after); ok {
				if _, was := open(before); !was {
					add(Review, fmt.Sprintf("The Kubernetes API endpoint is public and open to %s.", c))
				}
			}
		case "aws_lambda_function_url":
			if str(after["authorization_type"]) == "NONE" && str(before["authorization_type"]) != "NONE" {
				add(Review, "The function URL has authorization_type NONE, so anyone on the internet can call it. Fine for a public endpoint, wrong for an internal one.")
			}
		case "aws_ami_launch_permission":
			if str(after["group"]) == "all" {
				add(Deny, "Shares the AMI with every AWS account.")
			}
		case "aws_db_snapshot", "aws_db_cluster_snapshot":
			if contains(strList(after["shared_accounts"]), "all") && !contains(strList(before["shared_accounts"]), "all") {
				add(Deny, "Shares the snapshot with every AWS account, so anyone can restore a copy of the database.")
			}
		case "aws_ssm_document":
			if perm := obj(after["permissions"]); str(perm["account_ids"]) == "all" && str(obj(before["permissions"])["account_ids"]) != "all" {
				add(Deny, "Shares the SSM document with every AWS account.")
			}
		case "aws_sagemaker_notebook_instance":
			if str(after["direct_internet_access"]) == "Enabled" && str(before["direct_internet_access"]) != "Enabled" {
				add(Review, "direct_internet_access is Enabled, so the notebook has its own route to the internet.")
			}
		}
	})
	return out
}

var encryptionKeys = map[string]string{
	"aws_db_instance": "storage_encrypted", "aws_rds_cluster": "storage_encrypted", "aws_docdb_cluster": "storage_encrypted",
	"aws_neptune_cluster": "storage_encrypted", "aws_ebs_volume": "encrypted", "aws_efs_file_system": "encrypted",
	"aws_redshift_cluster": "encrypted", "aws_elasticache_replication_group": "at_rest_encryption_enabled",
	"aws_ebs_encryption_by_default": "enabled", "aws_opensearch_domain": "", "aws_elasticsearch_domain": "",
}

func encryptionOff(p *tfjson.Plan, _ Policy) []Finding {
	keys := encryptionKeys
	nested := map[string]bool{"aws_opensearch_domain": true, "aws_elasticsearch_domain": true}
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		k, ok := keys[rc.Type]
		a := rc.Change.Actions
		if !ok || !(a.Create() || a.Replace() || a.Update()) {
			return
		}
		name := k
		if nested[rc.Type] {
			k, name = "enabled", "encrypt_at_rest.enabled"
			before, after = first(before, "encrypt_at_rest"), first(after, "encrypt_at_rest")
			if unknownAt(obj(rc.Change.AfterUnknown), "enabled", "encrypt_at_rest") {
				out = append(out, unknownFinding("SW006", rc, "Whether encryption at rest is on"))
			}
		} else if unknown(rc, k) {
			// Created from a snapshot, the value follows the snapshot and shows as unknown.
			if b, ok := boolAttr(before, k); ok && b {
				out = append(out, unknownFinding("SW006", rc, "Whether encryption at rest stays on"))
			}
		}
		if v, ok := boolAttr(after, k); ok && !v {
			if b, _ := boolAttr(before, k); b || a.Create() || a.Replace() {
				out = append(out, Finding{Rule: "SW006", Severity: Review, Address: rc.Address, Action: actionName(a),
					Message: fmt.Sprintf("%s is false, so data is stored unencrypted.", name)})
			}
		}
	})
	return out
}

var auditTypes = map[string]string{
	"aws_cloudtrail":                       "a CloudTrail trail",
	"aws_guardduty_detector":               "the GuardDuty detector",
	"aws_config_configuration_recorder":    "the AWS Config recorder",
	"aws_flow_log":                         "a VPC flow log",
	"aws_securityhub_account":              "Security Hub",
	"aws_organizations_policy_attachment":  "an organization policy attachment (a guardrail on member accounts)",
	"google_logging_project_sink":          "a log sink",
	"google_logging_organization_sink":     "a log sink",
	"google_logging_folder_sink":           "a log sink",
	"google_project_iam_audit_config":      "the audit log configuration",
	"google_organization_iam_audit_config": "the audit log configuration",
	"google_folder_iam_audit_config":       "the audit log configuration",
	"google_org_policy_policy":             "an organization policy (a guardrail)",
	"google_project_organization_policy":   "an organization policy (a guardrail)",
	"google_folder_organization_policy":    "an organization policy (a guardrail)",
	"google_organization_policy":           "an organization policy (a guardrail)",
	"azurerm_monitor_diagnostic_setting":   "a diagnostic setting",
}

func auditOff(p *tfjson.Plan, _ Policy) []Finding {
	off := map[string][]string{
		"aws_cloudtrail":                           {"enable_logging", "enable_log_file_validation"},
		"aws_guardduty_detector":                   {"enable"},
		"aws_config_configuration_recorder_status": {"is_enabled"},
	}
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		a := rc.Change.Actions
		add := func(msg string) {
			out = append(out, Finding{Rule: "SW010", Severity: Review, Address: rc.Address, Action: actionName(a), Message: msg})
		}
		if what, ok := auditTypes[rc.Type]; ok && a.Delete() {
			add(fmt.Sprintf("This destroys %s, so what it recorded or enforced stops.", what))
			return
		}
		if what, ok := auditTypes[rc.Type]; ok && a.Replace() {
			if !a.CreateBeforeDestroy() {
				add(fmt.Sprintf("This replaces (destroys and recreates) %s, so nothing is recorded or enforced until the new one is in place.", what))
			}
			for _, k := range off[rc.Type] {
				if now, ok := boolAttr(after, k); ok && !now {
					add(k + " is false on the new one, so it stays off after the replacement.")
				}
			}
		}
		if !a.Update() {
			return
		}
		if rc.Type == "aws_eks_cluster" && contains(strList(before["enabled_cluster_log_types"]), "audit") &&
			!contains(strList(after["enabled_cluster_log_types"]), "audit") && !unknown(rc, "enabled_cluster_log_types") {
			add("audit is removed from enabled_cluster_log_types, so the cluster stops recording who did what through its API.")
		}
		if rc.Type == "google_org_policy_policy" {
			enforced := func(m map[string]interface{}) bool {
				for _, r := range objList(first(m, "spec")["rules"]) {
					if strings.EqualFold(str(r["enforce"]), "TRUE") {
						return true
					}
				}
				return false
			}
			if enforced(before) && !enforced(after) && !unknown(rc, "spec") {
				add("No rule in the policy is enforced any more, so the guardrail no longer applies.")
			}
		}
		if strings.HasSuffix(rc.Type, "organization_policy") {
			if gone, _ := turnedOff(rc, before, after, "enforced", "boolean_policy"); gone {
				add("boolean_policy.enforced goes from true to false, so the guardrail no longer applies.")
			}
		}
		for _, k := range off[rc.Type] {
			if b, ok := boolAttr(before, k); ok && b {
				if now, ok := boolAttr(after, k); ok && !now {
					add(k + " goes from true to false.")
				}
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
		if countsAsDelete(rc) {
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
			for _, who := range strList(x) {
				// arn:aws:iam::*:root is every account.
				if who == "*" || strings.Contains(who, "::*:") {
					return true
				}
			}
		}
	}
	return false
}

// webIdentity names the OIDC provider a trust statement federates with, if any.
func webIdentity(v interface{}) string {
	for _, who := range strList(obj(v)["Federated"]) {
		if i := strings.Index(who, ":oidc-provider/"); i >= 0 {
			return who[i+len(":oidc-provider/"):]
		}
	}
	return ""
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

// boolAttr also reads "true" and "false", which some providers use for a yes-or-no setting.
func boolAttr(m map[string]interface{}, k string) (bool, bool) {
	switch v := m[k].(type) {
	case bool:
		return v, true
	case string:
		if b, err := strconv.ParseBool(v); err == nil && (v == "true" || v == "false") {
			return b, true
		}
	}
	return false, false
}

func numAttr(m map[string]interface{}, k string) (float64, bool) {
	switch n := m[k].(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case string:
		if f, err := strconv.ParseFloat(n, 64); err == nil {
			return f, true
		}
	}
	return 0, false
}

func strAttr(m map[string]interface{}, k string) (string, bool) {
	s, ok := m[k].(string)
	return s, ok
}
