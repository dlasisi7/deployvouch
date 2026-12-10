package gate

import (
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"
)

// The rules in this file read a setting by its name on every resource type, for the types
// that have no rule of their own.

const byName = " The setting was read by its name, not by a rule written for this type."

var (
	publicKeys = map[string]bool{"publicly_accessible": true, "is_public": true, "anonymous_pull_enabled": true, "anonymous_auth_enabled": true,
		"anonymous_connections_enabled": true, "allow_unauthenticated_identities": true, "node_public_ip_enabled": true, "enable_node_public_ip": true, "enable_public_access": true}
	policyKey  = regexp.MustCompile(`^(policy|policy_document|policy_text|resource_policy|access_policy|access_policies|assume_role_policy|.+_policy)$`)
	sharedKeys = map[string]bool{"principal": true, "principals": true, "account_ids": true, "allowed_principals": true, "shared_accounts": true}
	plainKeys  = map[string]bool{"encrypted": true, "storage_encrypted": true, "at_rest_encryption_enabled": true, "encryption_at_host_enabled": true,
		"infrastructure_encryption_enabled": true, "kms_encrypted": true, "encryption_enabled": true}
	kmsKey    = regexp.MustCompile(`^(.+_)?kms_(master_)?key(_id|_arn|_name|_identifier|_self_link)?$|^kms_arn$|^(customer_)?encryption_key_arn$|^disk_encryption_set_id$`)
	rangeKeys = map[string]bool{"cidr_blocks": true, "ipv6_cidr_blocks": true, "cidr_ipv4": true, "cidr_ipv6": true, "cidrs": true, "source_ranges": true,
		"src_ip_ranges": true, "source_addresses": true, "source_address_prefix": true, "source_address_prefixes": true, "ip_rules": true,
		"ip_range_filter": true, "allowed_ips": true, "allowed_ip_ranges": true, "allowed_cidr_blocks": true, "allowed_cidrs": true,
		"ingress_cidr_blocks": true, "authorized_ip_ranges": true, "public_access_cidrs": true, "inbound_cidrs": true, "trusted_ip_ranges": true, "allowed_ip_addresses": true, "cidr_ip": true, "source_cidr_block": true}
	outbound    = regexp.MustCompile(`egress|outbound|destination|dest_`)
	transitKeys = map[string]bool{"enforce_https": true, "https_only": true, "require_ssl": true, "ssl_enforcement_enabled": true, "transit_encryption_enabled": true,
		"encryption_in_transit_enabled": true, "in_transit_encryption_enabled": true, "tls_enabled": true, "require_secure_transport": true, "require_https": true, "end_to_end_tls_encryption_enabled": true,
		"enable_inter_container_traffic_encryption": true}
	tlsVersionKey = regexp.MustCompile(`^(scm_)?(min|minimum|minimal)_tls(_protocol)?_version$|^tls_min(imum)?_version$|^ssl_minimal_tls_version_enforced$`)
	weakTLSValue  = map[string]bool{"TLS1_0": true, "TLS1_1": true, "1.0": true, "1.1": true, "TLS_1_0": true, "TLS_1_1": true, "TLSv1": true,
		"TLSv1.1": true, "TLS1.0": true, "TLS1.1": true, "TLS10": true, "TLS11": true, "Disabled": true, "TLSEnforcementDisabled": true}
	loggingKeys = map[string]bool{"enable_logging": true, "logging_enabled": true, "is_logging_enabled": true, "audit_log_enabled": true,
		"flow_logs_enabled": true, "enable_flow_logs": true, "enable_log_file_validation": true, "enable_stackdriver_logging": true,
		"enable_cloud_logging": true, "enable_interaction_logging": true, "builtin_logging_enabled": true}
	logListKeys  = map[string]bool{"enabled_cloudwatch_logs_exports": true, "log_types": true, "enabled_log_types": true, "enabled_cluster_log_types": true}
	retentionKey = regexp.MustCompile(`retention|recovery_window|deletion_window`)
	// Retention of something other than the data, and keys where 0 means keep forever.
	notRetention  = regexp.MustCompile(`^backup_retention_period$|performance_insights`)
	foreverAtZero = regexp.MustCompile(`retention(_in)?_days$`)
	moreGuards    = map[string]bool{"termination_protection": true, "disable_api_termination": true, "delete_protection": true,
		"soft_delete_enabled": true, "object_lock_enabled": true, "prevent_destroy": true, "enable_termination_protection": true}
	// Settings that weaken sign-in when they stop being true, and when they start being true.
	authOnKeys = map[string]bool{"iam_database_authentication_enabled": true, "client_certificate_enabled": true, "mutual_tls_enabled": true,
		"local_authentication_disabled": true, "disable_local_auth": true, "local_auth_disabled": true, "azuread_authentication_only": true,
		"disable_password_authentication": true, "mtls_connection_required": true, "auth_enabled": true, "require_authentication": true,
		"aad_auth_enabled": true, "tls_client_cert_enabled": true}
	authOffKeys = map[string]bool{"shared_access_key_enabled": true, "local_auth_enabled": true, "local_authentication_enabled": true, "basic_auth_enabled": true, "enable_basic_auth": true,
		"ftp_publish_basic_authentication_enabled": true, "webdeploy_publish_basic_authentication_enabled": true}
	authTypeKeys = map[string]bool{"authorization_type": true, "auth_type": true, "authentication_type": true, "authorization": true}
	versionKeys  = map[string]bool{"engine_version": true, "kubernetes_version": true, "min_master_version": true, "node_version": true,
		"database_version": true, "cluster_version": true, "orchestrator_version": true}
	// Maps whose keys are names the author chose, not settings.
	freeMaps = map[string]bool{"tags": true, "tags_all": true, "labels": true, "effective_labels": true, "terraform_labels": true, "annotations": true,
		"variables": true, "environment": true, "app_settings": true, "parameters": true, "properties": true, "metadata": true, "data": true,
		"values": true, "triggers": true, "input": true, "output": true}
)

// settingClass names the kind of risk a setting's name stands for, or "".
func settingClass(key string) string {
	switch {
	case publicKeys[key] || key == "public_network_access" || key == "public_network_access_enabled":
		return "public"
	case sharedKeys[key] || key == "allow_external_principals":
		return "sharing"
	case plainKeys[key] || key == "encryption_disabled" || kmsKey.MatchString(key):
		return "encryption"
	case rangeKeys[key]:
		return "range"
	case transitKeys[key] || key == "insecure_skip_tls_verify" || tlsVersionKey.MatchString(key):
		return "transit"
	case loggingKeys[key] || logListKeys[key]:
		return "logging"
	case authOnKeys[key] || authOffKeys[key] || authTypeKeys[key]:
		return "auth"
	case versionKeys[key] || key == "version":
		return "version"
	case key == "deletion_policy" || guards[key] != "" || moreGuards[key] || retentionKey.MatchString(key):
		return "protection"
	case policyKey.MatchString(key):
		return "policy"
	}
	return ""
}

// Types whose own rule already reads the settings of a class, so the by-name rule stays out.
var owned = map[string]map[string]bool{"public": {}, "policy": {}, "sharing": {}, "encryption": {}, "range": {}, "transit": {}, "logging": {}, "auth": {},
	"protection": {}}

func init() {
	for t := range publicFlag {
		owned["public"][t] = true
	}
	for t := range policyAttrs {
		owned["policy"][t], owned["sharing"][t] = true, true
	}
	for t := range encryptionKeys {
		owned["encryption"][t] = true
	}
	for t := range volumeTypes {
		owned["encryption"][t] = true
	}
	for class, types := range map[string][]string{
		"public": {"aws_opensearch_domain"},
		// An endpoint policy open to every principal is the default and is scoped by the network.
		"policy":     {"aws_vpc_endpoint", "aws_vpc_endpoint_policy"},
		"sharing":    {"aws_ssm_document", "aws_db_snapshot", "aws_db_cluster_snapshot", "aws_ami_launch_permission"},
		"encryption": {"aws_rds_cluster_instance", "aws_docdb_cluster_instance", "aws_neptune_cluster_instance", "aws_sqs_queue", "aws_sns_topic", "aws_kinesis_stream", "aws_s3_bucket"},
		"range": {"aws_security_group", "aws_default_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule",
			"aws_vpc_security_group_egress_rule", "aws_network_acl", "aws_default_network_acl", "aws_network_acl_rule", "aws_ec2_managed_prefix_list",
			"aws_ec2_managed_prefix_list_entry", "aws_eks_cluster", "google_compute_firewall", "google_compute_firewall_policy_rule",
			"google_compute_network_firewall_policy_rule", "google_compute_region_network_firewall_policy_rule", "google_container_cluster",
			"google_sql_database_instance", "google_compute_security_policy", "azurerm_network_security_rule", "azurerm_network_security_group", "azurerm_cosmosdb_account",
			"azurerm_kubernetes_cluster"},
		"transit": {"aws_lb_listener", "aws_alb_listener", "aws_elasticache_replication_group", "aws_msk_cluster", "aws_opensearch_domain",
			"aws_elasticsearch_domain", "google_sql_database_instance", "google_compute_ssl_policy", "google_redis_instance"},
		"protection": {"google_sql_database_instance", "google_storage_bucket", "aws_cloudwatch_log_group", "azurerm_storage_account"},
		"logging":    {"aws_cloudtrail", "aws_guardduty_detector", "aws_config_configuration_recorder_status", "aws_eks_cluster"},
		"auth":       {"aws_api_gateway_method", "aws_apigatewayv2_route", "aws_lambda_function_url"},
	} {
		for _, t := range types {
			owned[class][t] = true
		}
	}
}

type setting struct {
	path, key string
	was, now  interface{}
	unknown   bool
	top       bool
	// The blocks around the setting after the change, outermost first.
	scope []map[string]interface{}
}

var blockNames = []string{"name", "id", "device_name", "key", "priority", "rule_number"}

// pairBlocks matches each changed block after the change with the block it was before. A block
// with no match is new (nil twin). Blocks before the change that nothing matches are returned
// as removed. Unchanged blocks are left out.
func pairBlocks(blocks, old []map[string]interface{}) (changed []int, twins map[int]map[string]interface{}, removed []map[string]interface{}) {
	used := make([]bool, len(old))
	twins = map[int]map[string]interface{}{}
	for i, b := range blocks {
		same := false
		for j, o := range old {
			if !used[j] && reflect.DeepEqual(o, b) {
				used[j], same = true, true
				break
			}
		}
		if !same {
			changed = append(changed, i)
		}
	}
	var unnamed []int
	for _, i := range changed {
		named := false
		for _, k := range blockNames {
			v := blocks[i][k]
			if v == nil {
				continue
			}
			named = true
			for j, o := range old {
				if !used[j] && reflect.DeepEqual(o[k], v) {
					used[j], twins[i] = true, o
					break
				}
			}
			break
		}
		if !named {
			unnamed = append(unnamed, i)
		}
	}
	var free []int
	for j := range old {
		if !used[j] {
			free = append(free, j)
		}
	}
	// Blocks with no name are paired in order. Any left over are new, or removed.
	n := 0
	for ; n < len(unnamed) && n < len(free); n++ {
		twins[unnamed[n]] = old[free[n]]
	}
	for _, j := range free[n:] {
		removed = append(removed, old[j])
	}
	return changed, twins, removed
}

// eachSetting walks the object after the change next to the one before it. A removed block is
// walked with nothing after it, so a guard inside it reads as turned off.
func eachSetting(before, after, au map[string]interface{}, path string, scope []map[string]interface{}, allUnknown bool, fn func(setting)) {
	keys := make([]string, 0, len(after)+len(before))
	for k := range after {
		keys = append(keys, k)
	}
	for k := range before {
		if _, ok := after[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		was, now := before[k], after[k]
		if freeMaps[k] {
			continue
		}
		unk, _ := au[k].(bool)
		unk = unk || allUnknown
		if nv, ok := now.(map[string]interface{}); ok {
			eachSetting(obj(was), nv, obj(au[k]), path+k+".", append(scope, nv), unk, fn)
			continue
		}
		if wv, ok := was.(map[string]interface{}); ok && now == nil {
			eachSetting(wv, nil, nil, path+k+".", scope, unk, fn)
			continue
		}
		blocks, old := objList(now), objList(was)
		if len(blocks) == 0 && len(old) == 0 {
			fn(setting{path + k, k, was, now, unk || anyTrue(au[k]), path == "", scope})
			continue
		}
		unks := objList(au[k])
		changed, twins, removed := pairBlocks(blocks, old)
		for _, i := range changed {
			var u map[string]interface{}
			if i < len(unks) {
				u = unks[i]
			}
			eachSetting(twins[i], blocks[i], u, path+k+".", append(scope, blocks[i]), unk, fn)
		}
		for _, o := range removed {
			eachSetting(o, nil, nil, path+k+".", scope, unk, fn)
		}
	}
}

func isTrue(v interface{}) bool  { return v == true || v == "true" }
func isFalse(v interface{}) bool { return v == false || v == "false" }

var (
	digits  = regexp.MustCompile(`\d+`)
	letters = regexp.MustCompile(`[^A-Za-z]+`)
)

// olderVersion reports whether b is a lower version than a, comparing their numbers in order.
// Versions of different products ("Elasticsearch_7.10", "OpenSearch_1.3") are not compared.
func olderVersion(a, b string) bool {
	if !strings.EqualFold(letters.ReplaceAllString(a, ""), letters.ReplaceAllString(b, "")) {
		return false
	}
	as, bs := digits.FindAllString(a, -1), digits.FindAllString(b, -1)
	for i := 0; i < len(as) && i < len(bs); i++ {
		var x, y int
		fmt.Sscan(as[i], &x)
		fmt.Sscan(bs[i], &y)
		if x != y {
			return y < x
		}
	}
	return false
}

// notInbound reports whether a block around the setting says it is outbound, or that it denies.
func notInbound(s setting) bool {
	for _, b := range s.scope {
		for _, k := range []string{"type", "direction", "traffic_direction"} {
			if v := strings.ToLower(str(b[k])); v == "egress" || v == "outbound" {
				return true
			}
		}
		for _, k := range []string{"action", "rule_action", "access"} {
			if strings.HasPrefix(strings.ToLower(str(b[k])), "deny") {
				return true
			}
		}
	}
	return false
}

// The Azure settings transitWeakened reads on every azurerm type.
var azureTransit = map[string]bool{"https_traffic_only_enabled": true, "enable_https_traffic_only": true, "https_only": true,
	"ssl_enforcement_enabled": true, "min_tls_version": true, "minimum_tls_version": true}

// bySetting returns the findings of one rule from the by-name pass.
func bySetting(rule string) func(*tfjson.Plan, Policy) []Finding {
	return func(p *tfjson.Plan, _ Policy) []Finding {
		var out []Finding
		managed(p, func(rc *tfjson.ResourceChange, orig, after map[string]interface{}) {
			a := rc.Change.Actions
			if !(a.Create() || a.Update() || a.Replace()) {
				return
			}
			add := func(id string, sev Severity, msg string) {
				if id == rule {
					out = append(out, Finding{Rule: id, Severity: sev, Address: rc.Address, Action: actionName(a), Message: msg + byName})
				}
			}
			late := func(id, what string) {
				if id == rule {
					out = append(out, unknownFinding(id, rc, what))
				}
			}
			mine := func(class string) bool { return !owned[class][rc.Type] }
			azure := strings.HasPrefix(rc.Type, "azurerm_")
			root := []map[string]interface{}{after}
			eachSetting(orig, after, obj(rc.Change.AfterUnknown), "", root, false, func(s setting) {
				// A replaced resource is new, so what it had before does not excuse what it has now.
				old := s.was
				if a.Replace() {
					old = nil
				}
				// was true, and is now false or gone
				dropped := isTrue(s.was) && !isTrue(s.now) && !s.unknown
				maybe := isTrue(s.was) && s.unknown
				stays := "Whether " + s.path + " stays on"
				switch class := settingClass(s.key); {
				case class == "public" && mine(class):
					// azurePublic reads this one on every Azure type.
					if s.key == "public_network_access_enabled" && (azure || !isFalse(old)) {
						return
					}
					switch {
					case s.unknown && isFalse(s.was) && a.Update():
						late("SW005", "Whether "+s.path+" stays off")
					case (isTrue(s.now) && !isTrue(old)) || (s.now == "Enabled" && old == "Disabled"):
						add("SW005", Review, fmt.Sprintf("%s becomes %v, which by its name opens this to the public.", s.path, s.now))
					}
				case class == "sharing" && mine(class):
					for _, who := range strList(s.now) {
						if (who == "*" || who == "all") && !contains(strList(old), who) {
							add("SW005", Review, fmt.Sprintf("%s is %s, which shares this with everyone.", s.path, who))
						}
					}
					if s.key == "allow_external_principals" && isTrue(s.now) && isFalse(old) {
						add("SW005", Review, s.path+" goes from false to true, so it can be shared outside the organization.")
					}
				case class == "policy" && mine(class) && mine("sharing"):
					if s.unknown {
						if a.Update() && len(statements(str(s.was))) > 0 {
							late("SW004", "The new "+s.path)
						}
						return
					}
					doc := str(s.now)
					if len(statements(doc)) == 0 || sameJSON(str(old), doc) {
						return
					}
					checkDoc(doc, false, false, func(sev Severity, msg string) { add("SW004", sev, s.path+": "+msg) })
				case class == "encryption" && mine(class):
					switch {
					case s.key == "encryption_disabled" && isTrue(s.now) && !isTrue(old):
						add("SW006", Review, s.path+" becomes true, so data is stored unencrypted.")
					case plainKeys[s.key] && dropped:
						add("SW006", Review, s.path+" goes from true to false, so data is stored unencrypted.")
					case plainKeys[s.key] && maybe:
						late("SW006", stays)
					case s.top && (s.key == "encrypted" || s.key == "storage_encrypted") && isFalse(s.now) && !a.Update():
						add("SW006", Review, s.path+" is false, so data is stored unencrypted.")
					case kmsKey.MatchString(s.key) && a.Update() && str(s.was) != "" && str(s.now) == "" && !s.unknown:
						add("SW006", Review, s.path+" is removed, so the data is no longer encrypted with your own key.")
					}
				case class == "range" && mine(class) && !outbound.MatchString(s.path) && !notInbound(s):
					if reflect.DeepEqual(old, s.now) {
						return
					}
					had := strList(old)
					wide := wideRanges(strList(s.now))
					anySource := func(list []string) bool {
						for _, c := range list {
							if c == "*" || strings.EqualFold(c, "Internet") {
								return true
							}
						}
						return false
					}
					if azure && anySource(strList(s.now)) && !anySource(had) {
						wide = append(wide, azureAny)
					}
					for _, c := range wide {
						if !contains(had, c) {
							add("SW003", Review, fmt.Sprintf("%s lets in %s, which is %s.", s.path, c, rangeSize(c)))
						}
					}
				case class == "transit" && mine(class) && !(azure && azureTransit[s.key] && (s.top || s.path == "site_config."+s.key)):
					switch {
					case s.key == "insecure_skip_tls_verify" && isTrue(s.now) && !isTrue(old):
						add("SW013", Review, s.path+" becomes true, so the certificate of the other side is no longer checked.")
					case transitKeys[s.key] && dropped:
						add("SW013", Review, s.path+" goes from true to false, so connections are no longer forced to be encrypted.")
					case transitKeys[s.key] && maybe:
						late("SW013", stays)
					case tlsVersionKey.MatchString(s.key) && weakTLSValue[str(s.now)] && s.now != old:
						add("SW013", Review, fmt.Sprintf("%s is %v, which accepts TLS versions older than 1.2.", s.path, s.now))
					}
				case class == "logging" && mine(class):
					switch {
					case loggingKeys[s.key] && dropped:
						add("SW010", Review, s.path+" goes from true to false, so this stops being recorded.")
					case loggingKeys[s.key] && maybe:
						late("SW010", stays)
					case logListKeys[s.key] && contains(strList(s.was), "audit") && s.unknown:
						late("SW010", "Whether audit stays in "+s.path)
					case logListKeys[s.key] && contains(strList(s.was), "audit") && !contains(strList(s.now), "audit"):
						add("SW010", Review, "audit is removed from "+s.path+", so the audit log is no longer kept.")
					case logListKeys[s.key] && len(strList(s.was)) > 0 && len(strList(s.now)) == 0 && !s.unknown && a.Update():
						add("SW010", Review, fmt.Sprintf("%s goes from %s to nothing, so none of these logs are kept any more.", s.path, strings.Join(strList(s.was), ", ")))
					}
				case class == "auth" && mine(class):
					switch {
					case authOnKeys[s.key] && dropped:
						add("SW017", Review, s.path+" goes from true to false, which by its name loosens how callers sign in.")
					case authOnKeys[s.key] && maybe:
						late("SW017", stays)
					case authOffKeys[s.key] && isTrue(s.now) && isFalse(old):
						add("SW017", Review, s.path+" goes from false to true, which by its name allows a weaker way to sign in.")
					case authTypeKeys[s.key] && strings.EqualFold(str(s.now), "NONE") && str(old) != "" && !strings.EqualFold(str(old), "NONE"):
						add("SW017", Review, fmt.Sprintf("%s goes from %v to NONE, so callers no longer have to sign in.", s.path, old))
					}
				case class == "version":
					if s.key == "version" && !(s.top && (strings.Contains(rc.Type, "cluster") || strings.Contains(rc.Type, "node_pool") || strings.Contains(rc.Type, "node_group"))) {
						return
					}
					if a.Update() && olderVersion(str(s.was), str(s.now)) {
						add("SW015", Review, fmt.Sprintf("%s goes from %v down to %v. A downgrade usually fails at apply, or replaces what is running.", s.path, s.was, s.now))
					}
				case class == "protection" && a.Update() && (mine(class) || s.key == "deletion_policy"):
					was, hadNum := s.was.(float64)
					now, isNum := s.now.(float64)
					// A type with its own protection rule is only read here for deletion_policy.
					guard := mine(class) && ((!s.top && guards[s.key] != "") || moreGuards[s.key])
					switch {
					case s.key == "deletion_policy" && s.was == "PREVENT" && s.now != "PREVENT" && !s.unknown:
						add("SW002", Review, fmt.Sprintf("%s goes from PREVENT to %v, so the resource can be destroyed.", s.path, s.now))
					case guard && dropped:
						add("SW002", Review, s.path+" goes from true to false.")
					case guard && maybe:
						late("SW002", stays)
					case !mine(class) || !retentionKey.MatchString(s.key) || notRetention.MatchString(s.key) || !hadNum || !isNum || was <= 0 || now >= was:
					case now == 0 && foreverAtZero.MatchString(s.key):
					case now == 0:
						add("SW002", Review, fmt.Sprintf("%s goes from %g to 0. On some types 0 keeps nothing, on others it keeps everything, so check which this is.", s.path, was))
					default:
						add("SW002", Review, fmt.Sprintf("%s drops from %g to %g, so what is kept is kept for less time.", s.path, was, now))
					}
				}
			})
		})
		return out
	}
}

var (
	// The last word of a type name that says the resource is itself a store of data.
	dataNouns = map[string]bool{"database": true, "table": true, "bucket": true, "volume": true, "disk": true, "snapshot": true, "backup": true,
		"secret": true, "vault": true, "queue": true, "stream": true, "repository": true, "registry": true, "dataset": true, "datastore": true,
		"ledger": true, "keyspace": true, "collection": true, "cluster": true, "cache": true, "share": true, "filesystem": true, "workspace": true}
	dataOwners = map[string]bool{"db": true, "rds": true, "docdb": true, "cluster": true, "database": true, "sql": true, "redis": true, "cache": true,
		"neptune": true, "memorydb": true, "server": true, "elasticache": true}
	dataKeys = []string{"skip_final_snapshot", "final_snapshot_identifier", "final_snapshot_name", "backup_retention_period", "recovery_window_in_days",
		"deletion_window_in_days", "snapshot_retention_limit"}
	// Names that end like a store of data and are not one.
	notData = regexp.MustCompile(`_(route|resource|job|policy|ip|address|limit|usage|capacity|placement|scheduling|task|work)_(table|share|queue|cluster|cache|collection|workspace|stream|registry|repository|dataset)$` +
		`|_(rule|cidr)_collection$|_linked_service_|^azurerm_data_factory_|_location_|_output_|_data_share_dataset_|_backup_(policy|instance|protected)_|_endpoint_` +
		`|reserved_instance$|_(framework|portfolio)_share$|_(metric|event|activity|delivery)_stream$|_usage_export_|_backend_bucket$|_attached_disk$`)
)

// holdsData reports why a type with no rule of its own looks like it stores something.
func holdsData(typ string, before map[string]interface{}) string {
	for _, k := range dataKeys {
		if _, ok := before[k]; ok {
			return "it has a " + k + " setting"
		}
	}
	words := strings.Split(typ, "_")
	last := words[len(words)-1]
	prev := ""
	if len(words) > 1 {
		prev = words[len(words)-2]
	}
	if notData.MatchString(typ) {
		return ""
	}
	if dataNouns[last] || (last == "system" && prev == "file") {
		return "its name says it is a " + strings.Join(words[1:], " ")
	}
	if last == "instance" {
		for _, w := range words[1 : len(words)-1] {
			if dataOwners[w] {
				return "its name says it is a " + strings.Join(words[1:], " ")
			}
		}
	}
	return ""
}

func anyStateful(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, _ map[string]interface{}) {
		a := rc.Change.Actions
		_, own := stateful[rc.Type]
		_, up := serving[rc.Type]
		if !(a.Delete() || a.Replace()) || own || up || isManifest(rc.Type) || workloadType.MatchString(rc.Type) {
			return
		}
		why := holdsData(rc.Type, before)
		if why == "" {
			return
		}
		verb := "destroys"
		if a.Replace() {
			verb = "replaces (destroys and recreates)"
		}
		out = append(out, Finding{Rule: "SW001", Severity: Review, Address: rc.Address, Action: actionName(a),
			Message: fmt.Sprintf("This %s a resource of type %s. The type is not on the list of data stores, but %s, so anything stored in it can be lost.", verb, rc.Type, why)})
	})
	return out
}

func forgotten(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, _, _ map[string]interface{}) {
		if a := rc.Change.Actions; len(a) == 1 && a[0] == "forget" {
			out = append(out, Finding{Rule: "SW016", Severity: Info, Address: rc.Address, Action: "forget",
				Message: "Terraform stops managing this without destroying it. It stays where it is, and nothing in this configuration tracks it from now on."})
		}
	})
	return out
}
