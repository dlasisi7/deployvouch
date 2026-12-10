package gate

import (
	"fmt"
	"sort"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"
)

func weakTLS(v string) bool {
	return v == "SSLv3" || v == "TLSv1" || strings.HasPrefix(v, "TLSv1_") || strings.HasPrefix(v, "TLSv1.1")
}

// plainHTTP lists the cache behaviors that serve viewers over plain HTTP, keyed by path.
func plainHTTP(m map[string]interface{}) map[string]bool {
	out := map[string]bool{}
	for _, b := range objList(m["default_cache_behavior"]) {
		if str(b["viewer_protocol_policy"]) == "allow-all" {
			out["the default behavior"] = true
		}
	}
	for _, b := range objList(m["ordered_cache_behavior"]) {
		if str(b["viewer_protocol_policy"]) == "allow-all" {
			out[str(b["path_pattern"])] = true
		}
	}
	return out
}

// wafRules maps each rule name to whether it acts on what it matches, as opposed to counting or allowing.
func wafRules(m map[string]interface{}) map[string]bool {
	out := map[string]bool{}
	for _, r := range objList(m["rule"]) {
		act, over := first(r, "action"), first(r, "override_action")
		out[str(r["name"])] = len(objList(act["block"]))+len(objList(act["captcha"]))+len(objList(act["challenge"]))+len(objList(over["none"])) > 0
	}
	return out
}

func edgeWeakened(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		a := rc.Change.Actions
		add := func(msg string) {
			out = append(out, Finding{Rule: "SW009", Severity: Review, Address: rc.Address, Action: actionName(a), Message: msg})
		}
		switch rc.Type {
		case "aws_cloudfront_distribution":
			if a.Delete() || a.Replace() {
				verb := "destroys"
				if a.Replace() {
					verb = "replaces (destroys and recreates)"
				}
				add(fmt.Sprintf("This %s a CloudFront distribution. Everything served through it goes offline, and its cloudfront.net name does not come back.", verb))
			}
			if a.Delete() {
				return
			}
			if a.Replace() {
				before = nil
			}
			if on, ok := boolAttr(after, "enabled"); ok && !on {
				if was, _ := boolAttr(before, "enabled"); was {
					add("The distribution is disabled, so everything served through it goes offline.")
				}
			}
			was := plainHTTP(before)
			var paths []string
			for path := range plainHTTP(after) {
				if !was[path] {
					paths = append(paths, path)
				}
			}
			sort.Strings(paths)
			if len(paths) > 0 {
				add(fmt.Sprintf("viewer_protocol_policy is allow-all on %s, so visitors can be served over plain HTTP.", strings.Join(paths, ", ")))
			}
			au := obj(rc.Change.AfterUnknown)
			policyUnknown := unknownAt(au, "viewer_protocol_policy", "default_cache_behavior")
			for _, b := range objList(au["ordered_cache_behavior"]) {
				policyUnknown = policyUnknown || anyTrue(b["viewer_protocol_policy"])
			}
			if policyUnknown {
				out = append(out, unknownFinding("SW009", rc, "Whether visitors can be served over plain HTTP"))
			}
			if unknownAt(au, "minimum_protocol_version", "viewer_certificate") {
				out = append(out, unknownFinding("SW009", rc, "The minimum TLS version"))
			}
			cert, old := first(after, "viewer_certificate"), first(before, "viewer_certificate")
			// The default cloudfront.net certificate only supports TLSv1 as the setting, so it says nothing.
			if def, _ := boolAttr(cert, "cloudfront_default_certificate"); !def {
				wasDefault, _ := boolAttr(old, "cloudfront_default_certificate")
				if v := str(cert["minimum_protocol_version"]); weakTLS(v) && (wasDefault || v != str(old["minimum_protocol_version"])) {
					add(fmt.Sprintf("minimum_protocol_version is %s, which accepts TLS versions older than 1.2.", v))
				}
			}
			if str(before["web_acl_id"]) != "" && str(after["web_acl_id"]) == "" && !unknown(rc, "web_acl_id") {
				add("web_acl_id is removed, so the distribution is no longer behind its WAF.")
			}
		case "google_compute_security_policy":
			if a.Delete() {
				add("This destroys a Cloud Armor security policy. Whatever it protects loses those rules.")
			}
		case "aws_wafv2_web_acl_association", "aws_wafregional_web_acl_association":
			switch {
			case a.Delete():
				add("Detaches the WAF web ACL from the resource it protects.")
			case a.Replace() && str(before["resource_arn"]) != str(after["resource_arn"]):
				add("Moves the WAF web ACL to a different resource, so the one it protects now loses it.")
			}
		case "aws_wafv2_web_acl":
			if a.Delete() {
				add("This destroys a WAF web ACL. Whatever it protects loses those rules.")
				return
			}
			if a.Replace() {
				add("This replaces (destroys and recreates) a WAF web ACL. Whatever is attached to the old one loses it until it is attached again.")
			}
			if !a.Update() && !a.Replace() {
				return
			}
			if len(objList(first(before, "default_action")["block"])) > 0 && len(objList(first(after, "default_action")["allow"])) > 0 {
				add("The default action goes from block to allow, so requests that match no rule are let through.")
			}
			if b, ok := obj(rc.Change.AfterUnknown)["rule"].(bool); ok && b {
				out = append(out, unknownFinding("SW009", rc, "The web ACL's rules"))
				return
			}
			now := wafRules(after)
			var gone, soft []string
			for name, enforced := range wafRules(before) {
				if on, kept := now[name]; !kept {
					gone = append(gone, name)
				} else if enforced && !on {
					soft = append(soft, name)
				}
			}
			sort.Strings(gone)
			sort.Strings(soft)
			if len(gone) > 0 {
				add(fmt.Sprintf("Removes or renames %d rule(s) in the web ACL: %s.", len(gone), strings.Join(gone, ", ")))
			}
			if len(soft) > 0 {
				add(fmt.Sprintf("Stops enforcing %d rule(s), which now only count or allow: %s.", len(soft), strings.Join(soft, ", ")))
			}
		}
	})
	return out
}
