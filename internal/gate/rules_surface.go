package gate

import (
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"
)

// naclOpen lists what a network ACL lets in from ranges too wide to be one network.
func naclOpen(typ string, m map[string]interface{}) []ingress {
	if m == nil {
		return nil
	}
	entries, action := objList(m["ingress"]), "action"
	if typ == "aws_network_acl_rule" {
		if out, _ := boolAttr(m, "egress"); out {
			return nil
		}
		entries, action = []map[string]interface{}{m}, "rule_action"
	}
	var res []ingress
	for _, e := range entries {
		proto := strings.ToLower(str(e["protocol"]))
		if !strings.EqualFold(str(e[action]), "allow") || proto == "icmp" || proto == "1" || proto == "58" {
			continue
		}
		from, _ := numAttr(e, "from_port")
		to, _ := numAttr(e, "to_port")
		for _, k := range []string{"cidr_block", "ipv6_cidr_block"} {
			if c := str(e[k]); c != "" {
				if _, wide := wideRange(c); wide {
					res = append(res, ingress{cidr: c, from: int(from), to: int(to), allProto: proto == "-1" || proto == "all", proto: proto})
				}
			}
		}
	}
	return res
}

func prefixListCidrs(typ string, m map[string]interface{}) []string {
	if typ == "aws_ec2_managed_prefix_list_entry" {
		return strList(m["cidr"])
	}
	var out []string
	for _, e := range objList(m["entry"]) {
		out = append(out, strList(e["cidr"])...)
	}
	return out
}

// surfaceIngress covers the inbound paths that are not a security group or firewall rule.
func surfaceIngress(p *tfjson.Plan, _ Policy) []Finding {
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
			out = append(out, Finding{Rule: "SW003", Severity: sev, Address: rc.Address, Action: actionName(a), Message: msg})
		}
		switch rc.Type {
		case "aws_network_acl", "aws_default_network_acl", "aws_network_acl_rule":
			was := naclOpen(rc.Type, before)
			for _, r := range naclOpen(rc.Type, after) {
				if alreadyOpen(r, was) {
					continue
				}
				what := ""
				switch {
				case r.allProto || (r.from <= 0 && r.to >= 65535):
					what = "every port"
				// A wide range of high ports is how return traffic is let back in.
				case r.from >= 1024 && r.to-r.from >= 1000:
				default:
					for _, port := range sortedPorts {
						if port >= r.from && port <= r.to {
							what = fmt.Sprintf("port %d (%s)", port, sensitivePorts[port])
							if r.from != r.to {
								what = fmt.Sprintf("ports %d-%d, which includes %s on %d", r.from, r.to, sensitivePorts[port], port)
							}
							break
						}
					}
				}
				if what != "" {
					add(Info, fmt.Sprintf("This network ACL lets in %s from %s. A network ACL is the outer of two filters, so security groups still decide what is reached, but nothing is stopped here.", what, r.cidr))
				}
			}
		case "aws_ec2_managed_prefix_list", "aws_ec2_managed_prefix_list_entry":
			late := unknown(rc, "cidr")
			// A list with no inline entries plans `entry` as wholly unknown; that isn't a range.
			for _, e := range objList(obj(rc.Change.AfterUnknown)["entry"]) {
				late = late || anyTrue(e["cidr"])
			}
			if late {
				out = append(out, unknownFinding("SW003", rc, "A range in this prefix list"))
			}
			was := prefixListCidrs(rc.Type, before)
			for _, c := range prefixListCidrs(rc.Type, after) {
				if size, wide := wideRange(c); wide && !contains(was, c) {
					add(Review, fmt.Sprintf("Adds %s to a prefix list. Every security group rule that names this list then lets in %s, on whatever ports that rule opens.", c, size))
				}
			}
		}
	})
	return append(out, splitRanges(p)...)
}

type rangePart struct {
	addr     string
	actions  tfjson.Actions
	cidrs    []string
	from, to int
	all      bool
	changed  bool
}

// splitRanges adds up ranges that are spread over separate rules, ingress blocks or prefix
// list entries, so a wide range cut into one piece per block is still caught.
func splitRanges(p *tfjson.Plan) []Finding {
	groups := map[string][]rangePart{}
	ports := func(r map[string]interface{}) (from, to int, all, skip bool) {
		proto := strings.ToLower(str(r["protocol"]) + str(r["ip_protocol"]))
		f, _ := numAttr(r, "from_port")
		t, _ := numAttr(r, "to_port")
		return int(f), int(t), proto == "-1" || proto == "all", proto == "icmp" || proto == "icmpv6" || proto == "1" || proto == "58"
	}
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		a := rc.Change.Actions
		if !(a.Create() || a.Update() || a.Replace()) {
			return
		}
		fresh := before == nil || a.Replace()
		same := func(keys ...string) bool {
			for _, k := range keys {
				if !reflect.DeepEqual(before[k], after[k]) {
					return false
				}
			}
			return !fresh
		}
		rule := func(key string, cidrs []string, same bool) {
			from, to, all, skip := ports(after)
			if !skip {
				groups[key] = append(groups[key], rangePart{rc.Address, a, cidrs, from, to, all, !same})
			}
		}
		group := func(idKey string) string {
			if id := str(after[idKey]); id != "" {
				return id
			}
			// Not known yet: tell targets apart by what the configuration points at.
			ref := ""
			if cfg := configOf(p, rc); cfg != nil {
				if e := cfg.Expressions[idKey]; e != nil && e.ExpressionData != nil {
					ref = strings.Join(e.References, ",")
				}
			}
			return "not known in " + rc.ModuleAddress + " " + ref
		}
		switch rc.Type {
		case "aws_security_group_rule":
			if t, known := strAttr(after, "type"); known && t != "ingress" {
				return
			}
			rule("group "+group("security_group_id"), append(strList(after["cidr_blocks"]), strList(after["ipv6_cidr_blocks"])...),
				same("cidr_blocks", "ipv6_cidr_blocks", "from_port", "to_port", "protocol", "security_group_id"))
		case "aws_vpc_security_group_ingress_rule":
			rule("group "+group("security_group_id"), append(strList(after["cidr_ipv4"]), strList(after["cidr_ipv6"])...),
				same("cidr_ipv4", "cidr_ipv6", "from_port", "to_port", "ip_protocol", "security_group_id"))
		case "aws_security_group", "aws_default_security_group":
			for _, r := range objList(after["ingress"]) {
				if from, to, all, skip := ports(r); !skip {
					groups["blocks "+rc.Address] = append(groups["blocks "+rc.Address], rangePart{rc.Address, a,
						append(strList(r["cidr_blocks"]), strList(r["ipv6_cidr_blocks"])...), from, to, all, !same("ingress")})
				}
			}
		case "aws_ec2_managed_prefix_list_entry":
			key := "list " + group("prefix_list_id")
			groups[key] = append(groups[key], rangePart{rc.Address, a, strList(after["cidr"]), -1, -1, false, !same("cidr", "prefix_list_id")})
		case "aws_ec2_managed_prefix_list":
			for _, c := range prefixListCidrs(rc.Type, after) {
				groups["list "+rc.Address] = append(groups["list "+rc.Address], rangePart{rc.Address, a, []string{c}, -1, -1, false, !same("entry")})
			}
		}
	})
	var out []Finding
	for key, parts := range groups {
		sort.Slice(parts, func(i, j int) bool { return parts[i].addr < parts[j].addr })
		seen := map[string]bool{}
		var all []string
		var first *rangePart
		sev, web, alone := Review, true, len(parts) < 2
		for i, part := range parts {
			var own []string
			for _, c := range part.cidrs {
				c = strings.TrimSpace(c)
				if _, wide := wideRange(c); wide {
					continue
				}
				own = append(own, c)
				if !seen[c] {
					seen[c] = true
					all = append(all, c)
				}
			}
			// A rule whose own ranges already add up is reported by itself.
			alone = alone || len(wideRanges(own)) > 0
			if part.changed && first == nil {
				first = &parts[i]
			}
			if len(own) == 0 {
				continue
			}
			web = web && part.from == part.to && (part.from == 80 || part.from == 443)
			if part.all || (part.from <= 0 && part.to >= 65535) {
				sev = Deny
			}
			for _, port := range sortedPorts {
				if port >= part.from && port <= part.to {
					sev = Deny
				}
			}
		}
		if alone || first == nil || len(wideRanges(all)) == 0 {
			continue
		}
		var msg string
		switch {
		case strings.HasPrefix(key, "list "):
			sev = Review
			msg = fmt.Sprintf("The %d ranges in this prefix list add up to a large part of the internet, though no single entry looks wide. Every security group rule that names the list lets all of them in.", len(all))
		case web:
			continue
		case strings.HasPrefix(key, "blocks "):
			msg = fmt.Sprintf("The ingress blocks of this security group let in %d ranges that add up to a large part of the internet. Cut up like this, no single block looks wide.", len(all))
		default:
			msg = fmt.Sprintf("This and %d other rule(s) in this plan open one security group to %d ranges that add up to a large part of the internet. Cut up like this, no single rule looks wide.", len(parts)-1, len(all))
		}
		out = append(out, Finding{Rule: "SW003", Severity: sev, Address: first.addr, Action: actionName(first.actions), Message: msg})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out
}

// reopened reports a setting that named one of the internal values and now names an open one.
// An empty new value counts as open when that is the platform's default.
func reopened(was, now string, emptyIsOpen bool, internal ...string) bool {
	if !contains(internal, was) || contains(internal, now) {
		return false
	}
	return now != "" || emptyIsOpen
}

// surfacePublic covers the settings that put a load balancer, API or service on the internet.
func surfacePublic(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, orig, after map[string]interface{}) {
		a := rc.Change.Actions
		if !(a.Create() || a.Update() || a.Replace()) {
			return
		}
		before := orig
		if a.Replace() {
			before = nil
		}
		au := obj(rc.Change.AfterUnknown)
		add := func(sev Severity, msg string) {
			out = append(out, Finding{Rule: "SW005", Severity: sev, Address: rc.Address, Action: actionName(a), Message: msg})
		}
		switch {
		case rc.Type == "aws_lb" || rc.Type == "aws_alb" || rc.Type == "aws_elb":
			switch gone, unk := turnedOff(rc, orig, after, "internal"); {
			case gone:
				add(Review, "internal goes from true to false, so the load balancer gets a public address.")
			case unk:
				out = append(out, unknownFinding("SW005", rc, "Whether the load balancer stays internal"))
			}
		case rc.Type == "aws_subnet":
			if now, _ := boolAttr(after, "map_public_ip_on_launch"); now && a.Update() {
				if was, _ := boolAttr(before, "map_public_ip_on_launch"); !was {
					add(Review, "map_public_ip_on_launch goes from false to true, so instances launched in this subnet get a public address.")
				}
			}
		case rc.Type == "aws_api_gateway_method":
			if strings.EqualFold(str(after["http_method"]), "OPTIONS") {
				return
			}
			was, now := str(before["authorization"]), str(after["authorization"])
			if now == "NONE" && was != "" && was != "NONE" {
				add(Review, fmt.Sprintf("authorization goes from %s to NONE, so anyone who can reach the API can call this method.", was))
			} else if gone, _ := turnedOff(rc, before, after, "api_key_required"); gone && now == "NONE" {
				add(Review, "api_key_required goes from true to false and the method has no authorization, so anyone who can reach the API can call it.")
			}
		case rc.Type == "aws_apigatewayv2_route":
			was, now := str(before["authorization_type"]), str(after["authorization_type"])
			if now == "NONE" && was != "" && was != "NONE" && !strings.HasPrefix(str(after["route_key"]), "OPTIONS ") {
				add(Review, fmt.Sprintf("authorization_type goes from %s to NONE, so anyone who can reach the API can call this route.", was))
			}
		case rc.Type == "aws_api_gateway_rest_api":
			was, now := strList(first(orig, "endpoint_configuration")["types"]), strList(first(after, "endpoint_configuration")["types"])
			if contains(was, "PRIVATE") && len(now) > 0 && !contains(now, "PRIVATE") {
				add(Review, fmt.Sprintf("The API's endpoint goes from PRIVATE to %s, so it can be reached from the internet.", strings.Join(now, ", ")))
			}
		case rc.Type == "google_cloud_run_v2_service":
			if was, now := str(orig["ingress"]), str(after["ingress"]); reopened(was, now, false, "INGRESS_TRAFFIC_INTERNAL_ONLY", "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER") {
				add(Review, fmt.Sprintf("ingress goes from %s to %s, so the service accepts requests from the internet.", was, now))
			}
		case rc.Type == "google_cloud_run_service":
			const key = "run.googleapis.com/ingress"
			was, now := str(obj(first(orig, "metadata")["annotations"])[key]), str(obj(first(after, "metadata")["annotations"])[key])
			if reopened(was, now, true, "internal", "internal-and-cloud-load-balancing") && !unknownAt(au, "annotations", "metadata") {
				add(Review, fmt.Sprintf("The %s annotation is no longer %s, so the service accepts requests from the internet.", key, was))
			}
		case rc.Type == "google_cloudfunctions_function" || rc.Type == "google_cloudfunctions2_function":
			was, now := str(orig["ingress_settings"]), str(after["ingress_settings"])
			unk := unknown(rc, "ingress_settings")
			if rc.Type == "google_cloudfunctions2_function" {
				was, now = str(first(orig, "service_config")["ingress_settings"]), str(first(after, "service_config")["ingress_settings"])
				unk = unknownAt(au, "ingress_settings", "service_config")
			}
			if reopened(was, now, true, "ALLOW_INTERNAL_ONLY", "ALLOW_INTERNAL_AND_GCLB") && !unk {
				add(Review, fmt.Sprintf("ingress_settings is no longer %s, so the function accepts requests from the internet.", was))
			}
		case k8sType(rc.Type, "ingress"):
			if before != nil {
				return
			}
			var hosts []string
			for _, r := range objList(first(after, "spec")["rule"]) {
				if h := str(r["host"]); h != "" {
					hosts = append(hosts, h)
				}
			}
			what := "every host"
			if len(hosts) > 0 {
				what = strings.Join(hosts, ", ")
			}
			add(Info, fmt.Sprintf("Publishes %s through the cluster's ingress controller. If that controller faces the internet, so does this.", what))
		case k8sType(rc.Type, "service"):
			if str(first(after, "spec")["type"]) == "NodePort" && str(first(before, "spec")["type"]) != "NodePort" {
				add(Info, "This NodePort Service opens a port on every node. It can be reached from wherever the nodes' own firewall allows.")
			}
		case rc.Type == "helm_release":
			if _, lb := helmAsks(after); lb {
				if _, was := helmAsks(before); !was {
					add(Info, "The chart's values ask for a Service of type LoadBalancer. The chart's templates are not read here, so check whether it is internal.")
				}
			}
		}
	})
	return out
}

func named(block string, b map[string]interface{}) string {
	if d := str(b["device_name"]); d != "" {
		return block + " (" + d + ")"
	}
	return block
}

func unencryptedVolumes(typ string, m map[string]interface{}) []string {
	var out []string
	if typ == "aws_launch_template" {
		for _, b := range objList(m["block_device_mappings"]) {
			if on, ok := boolAttr(first(b, "ebs"), "encrypted"); ok && !on {
				out = append(out, named("block_device_mappings", b))
			}
		}
		return out
	}
	for _, k := range []string{"root_block_device", "ebs_block_device"} {
		for _, b := range objList(m[k]) {
			if on, ok := boolAttr(b, "encrypted"); ok && !on {
				out = append(out, named(k, b))
			}
		}
	}
	return out
}

var volumeTypes = map[string]bool{"aws_instance": true, "aws_launch_configuration": true, "aws_launch_template": true}

// moreEncryption covers encryption at rest where it is not one flag on the resource.
func moreEncryption(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, orig, after map[string]interface{}) {
		a := rc.Change.Actions
		if !(a.Create() || a.Update() || a.Replace()) {
			return
		}
		before := orig
		if a.Replace() {
			before = nil
		}
		add := func(msg string) {
			out = append(out, Finding{Rule: "SW006", Severity: Review, Address: rc.Address, Action: actionName(a), Message: msg})
		}
		switch {
		case volumeTypes[rc.Type]:
			was := unencryptedVolumes(rc.Type, before)
			for _, v := range unencryptedVolumes(rc.Type, after) {
				if !contains(was, v) {
					add(v + " has encrypted set to false, so the volume is stored unencrypted unless the account encrypts new volumes by default.")
				}
			}
		case rc.Type == "aws_sqs_queue":
			plain := func(m map[string]interface{}) bool {
				sse, ok := boolAttr(m, "sqs_managed_sse_enabled")
				return ok && !sse && str(m["kms_master_key_id"]) == ""
			}
			if plain(after) && !plain(before) && !unknown(rc, "kms_master_key_id") {
				add("sqs_managed_sse_enabled is false and no KMS key is set, so messages are stored unencrypted.")
			}
		case rc.Type == "aws_sns_topic":
			if str(orig["kms_master_key_id"]) != "" && str(after["kms_master_key_id"]) == "" && !unknown(rc, "kms_master_key_id") {
				add("kms_master_key_id is removed, so messages are stored unencrypted.")
			}
		case rc.Type == "aws_kinesis_stream":
			if now := str(after["encryption_type"]); str(orig["encryption_type"]) == "KMS" && now != "KMS" && !unknown(rc, "encryption_type") {
				add("encryption_type is no longer KMS, so records are stored unencrypted.")
			}
		}
	})
	return out
}

var moduleKey = regexp.MustCompile(`\[[^\]]*\]`)

// configOf finds the resource's own block in the plan's copy of the configuration, or nil.
func configOf(p *tfjson.Plan, rc *tfjson.ResourceChange) *tfjson.ConfigResource {
	if p.Config == nil || p.Config.RootModule == nil {
		return nil
	}
	mod := p.Config.RootModule
	if rc.ModuleAddress != "" {
		segs := strings.Split(moduleKey.ReplaceAllString(rc.ModuleAddress, ""), ".")
		for i := 1; i < len(segs); i += 2 {
			call := mod.ModuleCalls[segs[i]]
			if call == nil || call.Module == nil {
				return nil
			}
			mod = call.Module
		}
	}
	for _, r := range mod.Resources {
		if r != nil && r.Mode == tfjson.ManagedResourceMode && r.Type == rc.Type && r.Name == rc.Name {
			return r
		}
	}
	return nil
}

func configSets(r *tfjson.ConfigResource, block, key string) bool {
	e := r.Expressions[block]
	if e == nil || e.ExpressionData == nil {
		return false
	}
	for _, b := range e.NestedBlocks {
		if _, ok := b[key]; ok {
			return true
		}
	}
	return false
}

type identity struct{ block, account, scopes string }

var identities = map[string]identity{
	"google_compute_instance":          {"service_account", "email", "scopes"},
	"google_compute_instance_template": {"service_account", "email", "scopes"},
	"google_container_node_pool":       {"node_config", "service_account", "oauth_scopes"},
	"google_container_cluster":         {"node_config", "service_account", "oauth_scopes"},
}

func cloudPlatform(scopes []string) bool {
	for _, s := range scopes {
		if s == "cloud-platform" || strings.HasSuffix(s, "/auth/cloud-platform") {
			return true
		}
	}
	return false
}

// defaultIdentity flags machines that run as the default Compute Engine service account with
// the scope that lets it use everything that account can.
func defaultIdentity(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		a := rc.Change.Actions
		id, ok := identities[rc.Type]
		if !ok || !(a.Create() || a.Update() || a.Replace()) {
			return
		}
		if a.Replace() {
			before = nil
		}
		isDefault := func(m map[string]interface{}, planned bool) bool {
			b := first(m, id.block)
			if b == nil || !cloudPlatform(strList(b[id.scopes])) {
				return false
			}
			if acct, known := strAttr(b, id.account); known {
				return acct == "" || acct == "default" || strings.HasSuffix(acct, "-compute@developer.gserviceaccount.com")
			}
			if !planned || !unknownAt(obj(rc.Change.AfterUnknown), id.account, id.block) {
				return true
			}
			// Unknown means left unset, unless the configuration points it at another account.
			cfg := configOf(p, rc)
			return cfg != nil && !configSets(cfg, id.block, id.account)
		}
		if isDefault(after, true) && !isDefault(before, false) {
			out = append(out, Finding{Rule: "SW004", Severity: Review, Address: rc.Address, Action: actionName(a),
				Message: "Runs as the default Compute Engine service account with the cloud-platform scope. That account has the Editor role on the project unless someone removed it, so anything running here can change almost every resource."})
		}
	})
	return out
}
