package gate

import (
	"fmt"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"
)

// turnedOff reports a yes-or-no setting that was true and no longer is. unk is set instead
// when the new value is not known until apply.
func turnedOff(rc *tfjson.ResourceChange, before, after map[string]interface{}, key string, path ...string) (off, unk bool) {
	if was, _ := boolAttr(first(before, path...), key); !was {
		return false, false
	}
	if now, ok := boolAttr(first(after, path...), key); ok {
		return !now, false
	}
	if unknownAt(obj(rc.Change.AfterUnknown), key, path...) {
		return false, true
	}
	return true, false
}

// ELB policies that still accept TLS 1.0 or 1.1.
func weakELBPolicy(v string) bool {
	for _, s := range []string{"TLS-1-0", "TLS-1-1", "TLS13-1-0", "TLS13-1-1", "FS-1-1"} {
		if strings.Contains(v, s) {
			return true
		}
	}
	return v == "ELBSecurityPolicy-2016-08" || v == "ELBSecurityPolicy-2015-05" || v == "ELBSecurityPolicy-FS-2018-06"
}

var (
	weakAzureTLS = map[string]bool{"TLS1_0": true, "TLS1_1": true, "1.0": true, "1.1": true, "Disabled": true, "TLSEnforcementDisabled": true}
	// Database parameters that make clients use TLS.
	tlsParams = []string{"rds.force_ssl", "require_secure_transport", "require_ssl"}
	paramOff  = map[string]bool{"0": true, "off": true, "false": true}
)

func dbParams(m map[string]interface{}) map[string]string {
	out := map[string]string{}
	for _, p := range objList(m["parameter"]) {
		out[strings.ToLower(str(p["name"]))] = strings.ToLower(str(p["value"]))
	}
	return out
}

func transitWeakened(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, orig, after map[string]interface{}) {
		a := rc.Change.Actions
		if !(a.Create() || a.Update() || a.Replace()) {
			return
		}
		// A replacement is a new object, so a weak setting on it is new. A setting that was on
		// is still read from the old object.
		before := orig
		if a.Replace() {
			before = nil
		}
		au := obj(rc.Change.AfterUnknown)
		add := func(msg string) {
			out = append(out, Finding{Rule: "SW013", Severity: Review, Address: rc.Address, Action: actionName(a), Message: msg})
		}
		off := func(why, key string, path ...string) {
			name := strings.Join(append(path, key), ".")
			switch gone, unk := turnedOff(rc, orig, after, key, path...); {
			case gone:
				add(fmt.Sprintf("%s goes from true to false, so %s.", name, why))
			case unk:
				out = append(out, unknownFinding("SW013", rc, "Whether "+name+" stays on"))
			}
		}
		switch rc.Type {
		case "aws_lb_listener", "aws_alb_listener":
			was, now := strings.ToUpper(str(before["protocol"])), strings.ToUpper(str(after["protocol"]))
			if (was == "HTTPS" || was == "TLS") && now != "" && now != "HTTPS" && now != "TLS" {
				add(fmt.Sprintf("The listener's protocol goes from %s to %s, so traffic to it is no longer encrypted.", was, now))
			}
			if v := str(after["ssl_policy"]); weakELBPolicy(v) && v != str(before["ssl_policy"]) {
				add(fmt.Sprintf("ssl_policy is %s, which accepts TLS versions older than 1.2.", v))
			}
		case "aws_elasticache_replication_group":
			off("clients talk to the cache without encryption", "transit_encryption_enabled")
		case "aws_msk_cluster":
			now, was := first(after, "encryption_info", "encryption_in_transit"), first(before, "encryption_info", "encryption_in_transit")
			if cb := str(now["client_broker"]); (cb == "PLAINTEXT" || cb == "TLS_PLAINTEXT") && cb != str(was["client_broker"]) {
				add(fmt.Sprintf("client_broker is %s, so clients can talk to the brokers without encryption.", cb))
			}
			if in, ok := boolAttr(now, "in_cluster"); ok && !in {
				if b, ok := boolAttr(was, "in_cluster"); !ok || b {
					add("in_cluster is false, so the brokers talk to each other without encryption.")
				}
			}
		case "aws_opensearch_domain", "aws_elasticsearch_domain":
			off("the domain accepts plain HTTP", "enforce_https", "domain_endpoint_options")
			off("its nodes talk to each other without encryption", "enabled", "node_to_node_encryption")
			v := str(first(after, "domain_endpoint_options")["tls_security_policy"])
			if strings.Contains(v, "TLS-1-0") && v != str(first(before, "domain_endpoint_options")["tls_security_policy"]) {
				add(fmt.Sprintf("tls_security_policy is %s, which accepts TLS versions older than 1.2.", v))
			}
		case "aws_db_parameter_group", "aws_rds_cluster_parameter_group", "aws_redshift_parameter_group":
			was, now := dbParams(before), dbParams(after)
			for _, name := range tlsParams {
				v, set := now[name]
				if set && paramOff[v] && !paramOff[was[name]] {
					add(fmt.Sprintf("The %s parameter is %s, so the database accepts unencrypted connections.", name, v))
				} else if old, had := was[name]; had && !paramOff[old] && !set && !unknown(rc, "parameter") {
					add(fmt.Sprintf("The %s parameter is removed, so the database goes back to its default, which may accept unencrypted connections.", name))
				}
			}
		case "aws_api_gateway_domain_name":
			if v := str(after["security_policy"]); v == "TLS_1_0" && v != str(before["security_policy"]) {
				add("security_policy is TLS_1_0, which accepts TLS versions older than 1.2.")
			}
		case "google_sql_database_instance":
			was := str(first(orig, "settings", "ip_configuration")["ssl_mode"])
			now := str(first(after, "settings", "ip_configuration")["ssl_mode"])
			if (was == "ENCRYPTED_ONLY" || was == "TRUSTED_CLIENT_CERTIFICATE_REQUIRED") && now == "ALLOW_UNENCRYPTED_AND_ENCRYPTED" {
				add(fmt.Sprintf("ssl_mode goes from %s to %s, so the database accepts unencrypted connections.", was, now))
			}
			off("the database accepts unencrypted connections", "require_ssl", "settings", "ip_configuration")
		case "google_compute_ssl_policy":
			if v := str(after["min_tls_version"]); (v == "TLS_1_0" || v == "TLS_1_1") && v != str(before["min_tls_version"]) {
				add(fmt.Sprintf("min_tls_version is %s, so load balancers using this policy accept TLS versions older than 1.2.", v))
			}
		case "google_redis_instance":
			if now := str(after["transit_encryption_mode"]); str(orig["transit_encryption_mode"]) == "SERVER_AUTHENTICATION" && now != "SERVER_AUTHENTICATION" && !unknown(rc, "transit_encryption_mode") {
				add("transit_encryption_mode is no longer SERVER_AUTHENTICATION, so clients talk to the instance without encryption.")
			}
		case "kubernetes_ingress", "kubernetes_ingress_v1":
			if len(objList(first(orig, "spec")["tls"])) > 0 && len(objList(first(after, "spec")["tls"])) == 0 && !unknownAt(au, "tls", "spec") {
				add("The Ingress no longer has a tls block, so its hosts are served without a certificate from this Ingress.")
			}
		}
		if !strings.HasPrefix(rc.Type, "azurerm_") {
			return
		}
		for _, k := range []string{"https_traffic_only_enabled", "enable_https_traffic_only", "https_only", "ssl_enforcement_enabled"} {
			off("it accepts unencrypted connections", k)
		}
		for _, k := range []string{"non_ssl_port_enabled", "enable_non_ssl_port"} {
			if now, _ := boolAttr(after, k); now {
				if was, _ := boolAttr(before, k); !was {
					add(k + " is true, so the cache also listens on its unencrypted port.")
				}
			}
		}
		for _, t := range []count{{"min_tls_version", nil}, {"minimum_tls_version", nil}, {"minimum_tls_version", []string{"site_config"}}} {
			if v := str(first(after, t.path...)[t.key]); weakAzureTLS[v] && v != str(first(before, t.path...)[t.key]) {
				add(fmt.Sprintf("%s is %s, which accepts TLS versions older than 1.2.", strings.Join(append(t.path, t.key), "."), v))
			}
		}
	})
	return out
}
