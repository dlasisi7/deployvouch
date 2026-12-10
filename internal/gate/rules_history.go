package gate

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"
)

const lateValue = "(known after apply)"

// refNames returns the names of the resources of one type that an expression refers to.
func refNames(e *tfjson.Expression, prefix string) (names []string, others bool) {
	if e == nil || e.ExpressionData == nil {
		return nil, false
	}
	seen := map[string]bool{}
	for _, ref := range e.References {
		if !strings.HasPrefix(ref, prefix) {
			others = true
			continue
		}
		name := strings.TrimPrefix(ref, prefix)
		if i := strings.IndexAny(name, ".["); i >= 0 {
			name = name[:i]
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names, others
}

// sourceDocs rebuilds a policy that is not known until apply from the
// aws_iam_policy_document data sources it is written with. Values those leave unknown become
// a placeholder, which no check reads as a wildcard.
func sourceDocs(p *tfjson.Plan, rc *tfjson.ResourceChange, attr string) ([]string, bool) {
	cfg := configOf(p, rc)
	if cfg == nil {
		return nil, false
	}
	// Two data sources in one expression means a function joins them, which can't be read here.
	names, others := refNames(cfg.Expressions[attr], "data.aws_iam_policy_document.")
	if len(names) != 1 || others {
		return nil, false
	}
	var docs []string
	for _, name := range names {
		found := false
		for _, d := range p.ResourceChanges {
			if d == nil || d.Change == nil || d.Mode != tfjson.DataResourceMode || d.Type != "aws_iam_policy_document" ||
				d.Name != name || d.ModuleAddress != rc.ModuleAddress {
				continue
			}
			doc, ok := documentOf(obj(d.Change.After), obj(d.Change.AfterUnknown))
			if !ok {
				return nil, false
			}
			found = true
			docs = append(docs, doc)
		}
		if !found {
			return nil, false
		}
	}
	return docs, true
}

func known(list interface{}) ([]string, bool) {
	items, _ := list.([]interface{})
	out := make([]string, 0, len(items))
	for _, v := range items {
		s, ok := v.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func orLate(list interface{}) []string {
	items, _ := list.([]interface{})
	out := make([]string, 0, len(items))
	for _, v := range items {
		if s, ok := v.(string); ok {
			out = append(out, s)
		} else {
			out = append(out, lateValue)
		}
	}
	return out
}

func documentOf(after, au map[string]interface{}) (string, bool) {
	for _, k := range []string{"source_json", "override_json", "source_policy_documents", "override_policy_documents"} {
		if after[k] != nil || anyTrue(au[k]) {
			return "", false
		}
	}
	if b, _ := au["statement"].(bool); b {
		return "", false
	}
	var stmts []map[string]interface{}
	late, _ := au["statement"].([]interface{})
	for i, s := range objList(after["statement"]) {
		// A whole field that is unknown could hold anything, so the document can't be rebuilt.
		if i < len(late) {
			for _, k := range []string{"effect", "actions", "not_actions", "resources", "not_resources", "principals", "not_principals", "condition"} {
				if b, _ := obj(late[i])[k].(bool); b {
					return "", false
				}
			}
		}
		st := map[string]interface{}{"Effect": "Allow"}
		if e := str(s["effect"]); e != "" {
			st["Effect"] = e
		}
		for key, from := range map[string]string{"Action": "actions", "NotAction": "not_actions"} {
			list, ok := known(s[from])
			if !ok {
				return "", false
			}
			if len(list) > 0 {
				st[key] = list
			}
		}
		for key, from := range map[string]string{"Resource": "resources", "NotResource": "not_resources"} {
			if list := orLate(s[from]); len(list) > 0 {
				st[key] = list
			}
		}
		for key, from := range map[string]string{"Principal": "principals", "NotPrincipal": "not_principals"} {
			who := map[string]interface{}{}
			for _, pr := range objList(s[from]) {
				typ, ok := pr["type"].(string)
				if !ok {
					return "", false
				}
				// A list that is unknown as a whole could hold a wildcard.
				if _, isList := pr["identifiers"].([]interface{}); !isList {
					return "", false
				}
				ids, _ := who[typ].([]string)
				for _, id := range orLate(pr["identifiers"]) {
					if id == lateValue && typ == "Federated" {
						id = "arn:aws:iam::000000000000:oidc-provider/a provider created in this plan"
					}
					ids = append(ids, id)
				}
				who[typ] = ids
			}
			if ids, _ := who["*"].([]string); len(who) == 1 && contains(ids, "*") {
				st[key] = "*"
			} else if len(who) > 0 {
				st[key] = who
			}
		}
		cond := map[string]interface{}{}
		for _, c := range objList(s["condition"]) {
			test, _ := c["test"].(string)
			if test == "" {
				test = lateValue
			}
			m, _ := cond[test].(map[string]interface{})
			if m == nil {
				m = map[string]interface{}{}
				cond[test] = m
			}
			// In a web identity trust an unknown variable is the claim name, built from the
			// provider's URL. Anywhere else it could be a variable that narrows nothing.
			variable, named := c["variable"].(string)
			if !named {
				who, _ := st["Principal"].(map[string]interface{})
				if _, fed := who["Federated"]; !fed || len(who) != 1 {
					return "", false
				}
				variable = fmt.Sprintf("%s %d", lateValue, len(m))
			}
			if _, isList := c["values"].([]interface{}); !isList {
				return "", false
			}
			m[variable] = orLate(c["values"])
		}
		if len(cond) > 0 {
			st["Condition"] = cond
		}
		stmts = append(stmts, st)
	}
	b, err := json.Marshal(map[string]interface{}{"Version": "2012-10-17", "Statement": stmts})
	return string(b), err == nil
}

// attachesOwnPolicy reports whether a policy ARN that is not known until apply is the ARN of
// a policy written in the same module, which the policy rule reads where it is defined.
func attachesOwnPolicy(p *tfjson.Plan, rc *tfjson.ResourceChange, key string) bool {
	cfg := configOf(p, rc)
	if cfg == nil {
		return false
	}
	names, others := refNames(cfg.Expressions[key], "aws_iam_policy.")
	return len(names) == 1 && !others
}

var ownAccount = regexp.MustCompile(`^(data\.)?google_([a-z0-9_]*service_account|project_service_identity)\.[^.\[]+(\[[^\]]*\])?(\.(email|member))?$`)

// grantsOwnAccount reports whether a member that is not known until apply is built from
// nothing but the email or member of service accounts, which can't be allUsers.
func grantsOwnAccount(p *tfjson.Plan, rc *tfjson.ResourceChange) bool {
	cfg := configOf(p, rc)
	if cfg == nil {
		return false
	}
	e := cfg.Expressions["member"]
	if e == nil || e.ExpressionData == nil || len(e.References) == 0 {
		return false
	}
	for _, ref := range e.References {
		if !ownAccount.MatchString(ref) {
			return false
		}
	}
	return true
}

// Replacing one of these makes a new revision. Nothing that is running goes away.
var revisions = map[string]bool{"aws_ecs_task_definition": true, "aws_lambda_layer_version": true, "aws_api_gateway_deployment": true,
	"aws_launch_configuration": true}

// Placeholders that hold nothing.
var placeholders = map[string]bool{"null_resource": true, "terraform_data": true}

func countsAsDelete(rc *tfjson.ResourceChange) bool {
	a := rc.Change.Actions
	switch {
	case placeholders[rc.Type] || strings.HasPrefix(rc.Type, "time_"):
		return false
	case a.Replace():
		return !revisions[rc.Type]
	}
	return a.Delete()
}

// Database parameters that record who connected and what they ran.
var logParams = []string{"log_connections", "log_disconnections", "log_statement", "pgaudit.log", "server_audit_logging", "audit_logs", "general_log"}

var logOff = map[string]bool{"0": true, "off": true, "false": true, "none": true, "disabled": true, "": true}

// softened counts, for each managed rule group in a web ACL, the rules inside it that are
// overridden to only count or allow.
func softened(m map[string]interface{}) map[string]bool {
	out := map[string]bool{}
	for _, r := range objList(m["rule"]) {
		group := first(first(r, "statement"), "managed_rule_group_statement")
		for _, o := range objList(group["rule_action_override"]) {
			act := first(o, "action_to_use")
			if len(objList(act["count"]))+len(objList(act["allow"])) > 0 {
				out[str(r["name"])+" / "+str(o["name"])] = true
			}
		}
	}
	return out
}

// narrowed lists the rules that gain a scope-down statement, so they apply to fewer requests.
func narrowed(before, after map[string]interface{}) []string {
	scoped := func(m map[string]interface{}) map[string]bool {
		out := map[string]bool{}
		for _, r := range objList(m["rule"]) {
			st := first(r, "statement")
			for _, k := range []string{"rate_based_statement", "managed_rule_group_statement"} {
				out[str(r["name"])] = out[str(r["name"])] || len(objList(first(st, k)["scope_down_statement"])) > 0
			}
		}
		return out
	}
	was, now := scoped(before), scoped(after)
	var out []string
	for name, on := range now {
		if had, existed := was[name]; on && existed && !had {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

var branchRule = regexp.MustCompile(`^github_(branch_protection(_v3)?|repository_ruleset|organization_ruleset)$`)

// lateAt reports whether the value at a path of single blocks is not known until apply.
func lateAt(v interface{}, path ...string) bool {
	for _, k := range path {
		if b, _ := v.(bool); b {
			return true
		}
		if l, ok := v.([]interface{}); ok && len(l) > 0 {
			v = l[0]
		}
		v = obj(v)[k]
	}
	b, _ := v.(bool)
	return b
}

// bypassers maps each actor that can skip a ruleset to how it may skip it.
func bypassers(m map[string]interface{}) map[string]string {
	out := map[string]string{}
	for _, b := range objList(m["bypass_actors"]) {
		out[fmt.Sprintf("%v %v", b["actor_type"], b["actor_id"])] = str(b["bypass_mode"])
	}
	return out
}

// branchWeakened reports changes that let code reach a protected branch with less review.
func branchWeakened(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		a := rc.Change.Actions
		if !branchRule.MatchString(rc.Type) {
			return
		}
		add := func(msg string) {
			out = append(out, Finding{Rule: "SW018", Severity: Review, Address: rc.Address, Action: actionName(a), Message: msg})
		}
		late := func(what string) { out = append(out, unknownFinding("SW018", rc, what)) }
		ruleset := strings.HasSuffix(rc.Type, "_ruleset")
		// A ruleset that was not active was not blocking anything.
		idle := ruleset && str(before["enforcement"]) != "" && str(before["enforcement"]) != "active"
		switch {
		case a.Delete() && idle:
			return
		case a.Delete():
			add("This removes a branch protection rule or ruleset, so what it covered can be pushed to without its checks.")
			return
		case a.Replace() && !idle:
			add("This replaces (removes and recreates) a branch protection rule or ruleset. Check the new one covers the same branches.")
		case !a.Update() && !a.Replace():
			return
		}
		if idle {
			return
		}
		au := obj(rc.Change.AfterUnknown)
		reviewPath := []string{"required_pull_request_reviews"}
		checkPath, checkKeys := []string{"required_status_checks"}, []string{"contexts", "checks"}
		if ruleset {
			reviewPath = []string{"rules", "pull_request"}
			checkPath, checkKeys = []string{"rules", "required_status_checks"}, []string{"required_check"}
		}
		block := func(m map[string]interface{}, path []string) map[string]interface{} {
			for _, k := range path {
				m = first(m, k)
			}
			return m
		}
		if was := block(before, reviewPath); was != nil {
			old, _ := numAttr(was, "required_approving_review_count")
			now := block(after, reviewPath)
			n, ok := numAttr(now, "required_approving_review_count")
			switch {
			case lateAt(au, append(reviewPath, "required_approving_review_count")...):
				late("How many approvals a pull request needs")
			case now == nil && (ruleset || old > 0):
				add(strings.Join(reviewPath, ".") + " is removed, so a change no longer needs an approved pull request.")
			case ok && n < old:
				add(fmt.Sprintf("required_approving_review_count drops from %g to %g.", old, n))
			}
		}
		count := func(m map[string]interface{}, key string) int {
			v := block(m, checkPath)[key]
			return len(strList(v)) + len(objList(v))
		}
		for _, key := range checkKeys {
			switch had := count(before, key); {
			case had == 0:
				continue
			case lateAt(au, checkPath...) || anyTrue(block(au, checkPath)[key]):
				late("Which status checks are required")
			case count(after, key) == 0 && count(after, "contexts")+count(after, "checks")+count(after, "required_check") == 0:
				add("Every required status check is removed, so a pull request can merge with failing checks.")
			case count(after, key) == 0 && key == "checks":
				add("required_status_checks.checks is emptied.")
			default:
				continue
			}
			break
		}
		if ruleset {
			for _, k := range []string{"non_fast_forward", "deletion"} {
				if was, ok := boolAttr(first(before, "rules"), k); ok && was {
					if now, _ := boolAttr(first(after, "rules"), k); !now {
						if lateAt(au, "rules", k) {
							late("Whether rules." + k + " stays on")
						} else {
							add("rules." + k + " is turned off, so the branch can be " + map[string]string{"non_fast_forward": "force-pushed", "deletion": "deleted"}[k] + ".")
						}
					}
				}
			}
		}
		if on, ok := boolAttr(before, "enforce_admins"); ok && on {
			if now, ok := boolAttr(after, "enforce_admins"); ok && !now {
				add("enforce_admins goes from true to false, so administrators can skip the rule.")
			} else if !ok && lateAt(au, "enforce_admins") {
				late("Whether enforce_admins stays on")
			}
		}
		for _, k := range []string{"allows_force_pushes", "allows_deletions"} {
			was, _ := boolAttr(before, k)
			if now, ok := boolAttr(after, k); ok && now && !was {
				add(k + " becomes true on a protected branch.")
			} else if !ok && !was && lateAt(au, k) {
				late("Whether " + k + " stays off")
			}
		}
		if str(before["enforcement"]) == "active" && str(after["enforcement"]) != "active" {
			if lateAt(au, "enforcement") {
				late("Whether the ruleset stays active")
			} else {
				add(fmt.Sprintf("enforcement goes from active to %s, so the ruleset no longer blocks anything.", str(after["enforcement"])))
			}
		}
		if anyTrue(au["bypass_actors"]) {
			late("Who can bypass this ruleset")
		} else {
			had, n := bypassers(before), 0
			for who, mode := range bypassers(after) {
				if old, was := had[who]; !was || (mode == "always" && old != "always") {
					n++
				}
			}
			if n > 0 {
				add(fmt.Sprintf("Adds or changes %d bypass actor(s), who can skip this ruleset.", n))
			}
		}
	})
	return out
}

// historyGaps holds checks that came out of running the gate over a year of real plans.
func historyGaps(rule string) func(*tfjson.Plan, Policy) []Finding {
	return func(p *tfjson.Plan, _ Policy) []Finding {
		var out []Finding
		managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
			a := rc.Change.Actions
			add := func(id string, sev Severity, msg string) {
				if id == rule {
					out = append(out, Finding{Rule: id, Severity: sev, Address: rc.Address, Action: actionName(a), Message: msg})
				}
			}
			if a.Delete() || a.Replace() {
				switch rc.Type {
				case "google_project_service":
					if on, ok := boolAttr(before, "disable_on_destroy"); ok && on {
						add("SW012", Review, fmt.Sprintf("This turns the %s API off for the project (disable_on_destroy is true). Everything in the project that uses it stops working.", str(before["service"])))
					}
				case "aws_route":
					if dest := str(before["destination_cidr_block"]) + str(before["destination_ipv6_cidr_block"]); dest == "0.0.0.0/0" || dest == "::/0" {
						add("SW012", Review, "This removes the default route, or moves it to another table or destination. Whatever uses this route table loses its way out, to the internet or to the rest of the network.")
					}
				case "azurerm_private_endpoint":
					add("SW012", Info, "This removes a private endpoint. Whatever reached the service through it loses that path, at least until a new one is in place.")
				case "google_sql_user":
					if str(before["deletion_policy"]) != "ABANDON" {
						add("SW012", Info, "This deletes a user. Whatever signs in as it stops working.")
					}
				}
				if a.Delete() {
					return
				}
			}
			if !a.Update() && !(a.Replace() && strings.HasSuffix(rc.Type, "_parameter_group")) {
				return
			}
			au := obj(rc.Change.AfterUnknown)
			late := func(id, what string) {
				if id == rule {
					out = append(out, unknownFinding(id, rc, what))
				}
			}
			// flips reports a top-level switch leaving its safe value, or becoming unknown.
			flips := func(key string, safe bool) (changed bool) {
				was, ok := boolAttr(before, key)
				if !ok || was != safe {
					return false
				}
				if lateAt(au, key) {
					late(map[string]string{"proxied": "SW009", "vulnerability_alerts": "SW010", "express_vulnerability_assessment_enabled": "SW010",
						"is_virtual_network_filter_enabled": "SW005"}[key], "Whether "+key+" stays "+fmt.Sprint(safe))
					return false
				}
				now, ok := boolAttr(after, key)
				return ok && now != safe
			}
			closed := func() bool {
				on, ok := boolAttr(after, "public_network_access_enabled")
				return ok && !on
			}
			if strings.HasPrefix(rc.Type, "azurerm_") && !closed() {
				was, now := first(before, "site_config"), first(after, "site_config")
				guarded := str(was["ip_restriction_default_action"]) == "Deny" || len(objList(was["ip_restriction"])) > 0
				switch {
				case guarded && (lateAt(au, "site_config", "ip_restriction_default_action") || lateAt(au, "site_config", "ip_restriction")):
					late("SW005", "Which addresses the app accepts requests from")
				case str(was["ip_restriction_default_action"]) == "Deny" && str(now["ip_restriction_default_action"]) != "Deny":
					add("SW005", Review, "site_config.ip_restriction_default_action is no longer Deny, so the app accepts requests from addresses that no rule lists.")
				case len(objList(was["ip_restriction"])) > 0 && len(objList(now["ip_restriction"])) == 0 && str(now["ip_restriction_default_action"]) != "Deny":
					add("SW005", Review, "Every site_config.ip_restriction is removed, so the app accepts requests from any address.")
				}
			}
			if strings.HasPrefix(rc.Type, "kubernetes_") && workloadType.MatchString(rc.Type) {
				eachSetting(before, after, au, "", nil, false, func(s setting) {
					if s.key == "automount_service_account_token" && isTrue(s.now) && isFalse(s.was) {
						add("SW004", Info, s.path+" goes from false to true, so every container in the pod gets a token for the Kubernetes API.")
					}
				})
			}
			switch rc.Type {
			case "azurerm_storage_account":
				geo := map[string]bool{"GRS": true, "RAGRS": true, "GZRS": true, "RAGZRS": true}
				if was, now := str(before["account_replication_type"]), str(after["account_replication_type"]); geo[was] && now != "" && !geo[now] {
					add("SW002", Info, fmt.Sprintf("account_replication_type goes from %s to %s, so the data is no longer copied to a second region.", was, now))
				}
			case "azurerm_mssql_server":
				if flips("express_vulnerability_assessment_enabled", true) {
					add("SW010", Review, "express_vulnerability_assessment_enabled goes from true to false, so the server is no longer scanned for weaknesses.")
				}
			case "azurerm_cosmosdb_account":
				// With public access off, or an address filter still set, the account stays limited.
				if !closed() && len(strList(after["ip_range_filter"])) == 0 && str(after["ip_range_filter"]) == "" && flips("is_virtual_network_filter_enabled", true) {
					add("SW005", Review, "is_virtual_network_filter_enabled goes from true to false, so the account is no longer limited to the listed networks.")
				}
			case "github_repository":
				public := func(m map[string]interface{}) (bool, bool) {
					if v := str(m["visibility"]); v != "" {
						return v == "public", true
					}
					private, ok := boolAttr(m, "private")
					return !private, ok
				}
				if was, ok := public(before); ok && !was {
					if lateAt(au, "visibility") || lateAt(au, "private") {
						late("SW005", "Whether the repository stays private")
					} else if now, ok := public(after); ok && now {
						add("SW005", Deny, "This repository becomes public. Its code and its whole history, including anything committed by mistake, can be read by anyone.")
					}
				}
				if flips("vulnerability_alerts", true) {
					add("SW010", Review, "vulnerability_alerts goes from true to false, so nobody is told about vulnerable dependencies.")
				}
				sa := func(m map[string]interface{}, k string) string {
					return str(first(first(m, "security_and_analysis"), k)["status"])
				}
				for _, k := range []string{"secret_scanning", "secret_scanning_push_protection"} {
					if sa(before, k) != "enabled" {
						continue
					}
					if lateAt(au, "security_and_analysis", k, "status") {
						late("SW010", "Whether "+k+" stays enabled")
					} else if sa(after, k) == "disabled" {
						add("SW010", Review, "security_and_analysis."+k+" goes from enabled to disabled.")
					}
				}
				if now, ok := boolAttr(after, "archived"); ok && now {
					if was, ok := boolAttr(before, "archived"); ok && !was {
						add("SW012", Info, "This repository is archived, which makes it read-only.")
					}
				}
			case "cloudflare_record", "cloudflare_dns_record":
				if flips("proxied", true) {
					add("SW009", Review, "proxied goes from true to false, so the name points straight at the origin and Cloudflare's WAF and DDoS protection no longer sit in front of it.")
				}
			case "aws_wafv2_web_acl":
				if b, _ := obj(rc.Change.AfterUnknown)["rule"].(bool); b {
					return
				}
				was, existed := softened(before), wafRules(before)
				var soft []string
				for name := range softened(after) {
					if _, old := existed[strings.SplitN(name, " / ", 2)[0]]; old && !was[name] {
						soft = append(soft, name)
					}
				}
				sort.Strings(soft)
				if len(soft) > 0 {
					add("SW009", Review, fmt.Sprintf("Overrides %d rule(s) inside a managed rule group so they only count or allow: %s.", len(soft), strings.Join(soft, ", ")))
				}
				if n := narrowed(before, after); len(n) > 0 {
					add("SW009", Info, fmt.Sprintf("Adds a scope-down statement to %s, so the rule applies to fewer requests than before.", strings.Join(n, ", ")))
				}
			case "aws_db_parameter_group", "aws_rds_cluster_parameter_group", "aws_docdb_cluster_parameter_group", "aws_neptune_cluster_parameter_group":
				was, now := dbParams(before), dbParams(after)
				for _, name := range logParams {
					old, had := was[name]
					if !had || logOff[old] {
						continue
					}
					if v, set := now[name]; !set && unknown(rc, "parameter") {
						if rule == "SW010" {
							out = append(out, unknownFinding("SW010", rc, "Whether the "+name+" parameter stays on"))
						}
					} else if !set {
						add("SW010", Review, fmt.Sprintf("The %s parameter is removed, so the database goes back to its default and may stop recording this.", name))
					} else if logOff[v] {
						add("SW010", Review, fmt.Sprintf("The %s parameter goes from %s to %s, so the database stops recording this.", name, old, v))
					}
				}
			case "google_storage_bucket":
				was, had := numAttr(first(before, "soft_delete_policy"), "retention_duration_seconds")
				if now, ok := numAttr(first(after, "soft_delete_policy"), "retention_duration_seconds"); ok && had && was > 0 && now == 0 {
					add("SW002", Review, "soft_delete_policy.retention_duration_seconds goes to 0, so a deleted object can no longer be restored.")
				}
			case "google_container_cluster":
				dns := func(m map[string]interface{}) (bool, bool) {
					return boolAttr(first(first(m, "control_plane_endpoints_config"), "dns_endpoint_config"), "allow_external_traffic")
				}
				if was, _ := dns(before); !was {
					if now, ok := dns(after); ok && now {
						add("SW005", Review, "allow_external_traffic becomes true, so the cluster's DNS endpoint can be reached from outside Google Cloud by anyone with valid credentials.")
					}
				}
				for _, k := range []string{"monitoring_config", "logging_config"} {
					if len(strList(first(before, k)["enable_components"])) > 0 && len(strList(first(after, k)["enable_components"])) == 0 &&
						len(objList(after[k])) > 0 && !anyTrue(au[k]) {
						add("SW010", Review, k+".enable_components is emptied, so the cluster stops sending this to Cloud Operations.")
					}
				}
			case "google_sql_database_instance":
				if str(first(before, "settings")["activation_policy"]) == "ALWAYS" && str(first(after, "settings")["activation_policy"]) == "NEVER" {
					add("SW012", Review, "settings.activation_policy goes from ALWAYS to NEVER, which stops the database.")
				}
			case "google_iam_workload_identity_pool_provider":
				was, now := str(before["attribute_condition"]), str(after["attribute_condition"])
				switch {
				case was == "" || was == now || anyTrue(au["attribute_condition"]):
				case now == "":
					add("SW004", Review, "attribute_condition is removed, so every identity from this provider is accepted, not only the ones it named.")
				default:
					add("SW004", Info, "attribute_condition changes, which changes which outside identities this provider accepts. Check the new condition is no wider than you mean.")
				}
			case "aws_db_instance", "aws_rds_cluster":
				if was, ok := boolAttr(before, "multi_az"); ok && was {
					if now, ok := boolAttr(after, "multi_az"); ok && !now {
						add("SW012", Info, "multi_az goes from true to false, so the database no longer has a standby in a second zone.")
					}
				}
				if was, ok := numAttr(before, "monitoring_interval"); ok && was > 0 {
					if now, ok := numAttr(after, "monitoring_interval"); ok && now == 0 {
						add("SW010", Info, "monitoring_interval goes to 0, which turns enhanced monitoring off.")
					}
				}
			case "aws_ecs_service":
				was, had := numAttr(before, "deployment_minimum_healthy_percent")
				if now, ok := numAttr(after, "deployment_minimum_healthy_percent"); ok && had && was > 0 && now == 0 {
					add("SW012", Info, fmt.Sprintf("deployment_minimum_healthy_percent goes from %g to 0, so a deploy may stop every task before the new ones are up.", was))
				}
			case "aws_cloudwatch_metric_alarm":
				if on, ok := boolAttr(before, "actions_enabled"); ok && on {
					if now, ok := boolAttr(after, "actions_enabled"); ok && !now {
						add("SW010", Info, "actions_enabled goes from true to false, so this alarm no longer notifies anyone.")
					}
				}
				if len(strList(before["alarm_actions"])) > 0 && len(strList(after["alarm_actions"])) == 0 && !unknown(rc, "alarm_actions") {
					add("SW010", Info, "alarm_actions is emptied, so this alarm no longer notifies anyone.")
				}
				if str(before["treat_missing_data"]) == "breaching" && str(after["treat_missing_data"]) != "breaching" && !unknown(rc, "treat_missing_data") {
					now := str(after["treat_missing_data"])
					if now == "" {
						now = "missing (the default)"
					}
					add("SW010", Info, fmt.Sprintf("treat_missing_data goes from breaching to %s, so the alarm stays quiet when the metric stops arriving.", now))
				}
			}
		})
		return out
	}
}
