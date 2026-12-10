package gate

import (
	"fmt"
	"testing"
)

func TestWideRanges(t *testing.T) {
	rule := func(cidr string) m {
		return m{"from_port": 22.0, "to_port": 22.0, "ip_protocol": "tcp", "cidr_ipv4": cidr}
	}
	var slices l
	for i := 0; i < 256; i++ {
		slices = append(slices, fmt.Sprintf("%d.0.0.0/8", i))
	}
	r := Evaluate(plan(
		change("aws_vpc_security_group_ingress_rule", "low", create, nil, rule("0.0.0.0/1")),
		change("aws_vpc_security_group_ingress_rule", "high", create, nil, rule("128.0.0.0/1")),
		change("aws_security_group", "split", create, nil, m{"ingress": l{m{
			"from_port": 22.0, "to_port": 22.0, "protocol": "tcp", "cidr_blocks": l{"0.0.0.0/1", "128.0.0.0/1"}}}}),
		change("aws_vpc_security_group_ingress_rule", "v6", create, nil,
			m{"from_port": 22.0, "to_port": 22.0, "ip_protocol": "tcp", "cidr_ipv6": "2000::/3"}),
		change("google_compute_firewall", "gcp", create, nil,
			m{"source_ranges": l{"0.0.0.0/1", "128.0.0.0/1"}, "allow": l{m{"protocol": "tcp", "ports": l{"22"}}}}),
		change("google_compute_firewall", "slices", create, nil,
			m{"source_ranges": slices, "allow": l{m{"protocol": "tcp", "ports": l{"22"}}}}),
		change("aws_eks_cluster", "eks_same", update,
			m{"vpc_config": l{m{"endpoint_public_access": true, "public_access_cidrs": l{"0.0.0.0/1"}}}},
			m{"vpc_config": l{m{"endpoint_public_access": true, "public_access_cidrs": l{"0.0.0.0/1"}}}}),
		change("aws_eks_cluster", "eks_new", update,
			m{"vpc_config": l{m{"endpoint_public_access": true, "public_access_cidrs": l{"203.0.113.0/24"}}}},
			m{"vpc_config": l{m{"endpoint_public_access": true, "public_access_cidrs": l{"0.0.0.0/1"}}}}),
		change("aws_vpc_security_group_ingress_rule", "private", create, nil, rule("10.0.0.0/8")),
		change("aws_vpc_security_group_ingress_rule", "office", create, nil, rule("203.0.113.0/24")),
		change("aws_vpc_security_group_ingress_rule", "ula", create, nil,
			m{"from_port": 22.0, "to_port": 22.0, "ip_protocol": "tcp", "cidr_ipv6": "fc00::/7"}),
		change("aws_vpc_security_group_ingress_rule", "junk", create, nil, rule("not-a-range")),
	), "", DefaultPolicy(), Approval{})
	got := rulesHit(r)
	for _, addr := range []string{"low", "high", "split", "v6", "gcp", "slices"} {
		if got["SW003 "+addr] != Deny {
			t.Errorf("%s: SSH open to a huge range should be denied, got %q", addr, got["SW003 "+addr])
		}
	}
	if got["SW005 eks_new"] != Review {
		t.Errorf("a newly wide EKS endpoint range needs a review, got %q", got["SW005 eks_new"])
	}
	if _, ok := got["SW005 eks_same"]; ok {
		t.Error("an EKS endpoint that was already open should not be flagged again")
	}
	for _, addr := range []string{"private", "office", "ula", "junk"} {
		if _, ok := got["SW003 "+addr]; ok {
			t.Errorf("%s should not be flagged", addr)
		}
	}
}

func TestEdgeRules(t *testing.T) {
	dist := func(policy, tls, acl string) m {
		return m{"enabled": true, "web_acl_id": acl,
			"default_cache_behavior": l{m{"viewer_protocol_policy": policy}},
			"viewer_certificate":     l{m{"cloudfront_default_certificate": false, "minimum_protocol_version": tls}}}
	}
	safe := dist("redirect-to-https", "TLSv1.2_2021", "arn:acl")
	off := dist("redirect-to-https", "TLSv1.2_2021", "arn:acl")
	off["enabled"] = false
	acl := func(action string, names ...string) m {
		var rules l
		for _, n := range names {
			rules = append(rules, m{"name": n, "action": l{m{"block": l{m{}}}}})
		}
		da := m{"allow": l{}, "block": l{}}
		da[action] = l{m{}}
		return m{"default_action": l{da}, "rule": rules}
	}
	r := Evaluate(plan(
		change("aws_cloudfront_distribution", "gone", del, safe, nil),
		change("aws_cloudfront_distribution", "http", update, safe, dist("allow-all", "TLSv1.2_2021", "arn:acl")),
		change("aws_cloudfront_distribution", "tls", update, safe, dist("redirect-to-https", "TLSv1", "arn:acl")),
		change("aws_cloudfront_distribution", "nowaf", update, safe, dist("redirect-to-https", "TLSv1.2_2021", "")),
		change("aws_cloudfront_distribution", "off", update, safe, off),
		change("aws_cloudfront_distribution", "same", update, dist("allow-all", "TLSv1", ""), dist("allow-all", "TLSv1", "")),
		change("aws_cloudfront_distribution", "fine", create, nil, safe),
		change("aws_cloudfront_distribution", "defaultcert", create, nil, m{"enabled": true,
			"default_cache_behavior": l{m{"viewer_protocol_policy": "https-only"}},
			"viewer_certificate":     l{m{"cloudfront_default_certificate": true, "minimum_protocol_version": "TLSv1"}}}),
		change("aws_wafv2_web_acl_association", "assoc", del, m{}, nil),
		change("aws_wafv2_web_acl", "acl_gone", del, acl("block", "a"), nil),
		change("aws_wafv2_web_acl", "acl_open", update, acl("block", "a", "b"), acl("allow", "a")),
		change("aws_wafv2_web_acl", "acl_count", update, acl("allow", "a"),
			m{"default_action": l{m{"allow": l{m{}}}}, "rule": l{m{"name": "a", "action": l{m{"count": l{m{}}}}}}}),
		change("aws_wafv2_web_acl", "acl_swap", replace, acl("block", "a"), acl("allow")),
		change("aws_wafv2_web_acl_association", "assoc_move", replace, m{"resource_arn": "alb-a"}, m{"resource_arn": "alb-b"}),
		change("aws_cloudfront_distribution", "custom", update, m{"enabled": true,
			"viewer_certificate": l{m{"cloudfront_default_certificate": true, "minimum_protocol_version": "TLSv1"}}},
			m{"enabled": true, "viewer_certificate": l{m{"cloudfront_default_certificate": false, "minimum_protocol_version": "TLSv1"}}}),
		change("aws_wafv2_web_acl", "acl_same", update, acl("allow", "a"), acl("allow", "a", "b")),
	), "", DefaultPolicy(), Approval{})
	n := map[string]int{}
	for _, f := range r.Findings {
		if f.Rule != "SW009" || f.Severity != Review {
			t.Errorf("unexpected finding %+v", f)
		}
		n[f.Address]++
	}
	want := map[string]int{"gone": 1, "http": 1, "tls": 1, "nowaf": 1, "off": 1, "assoc": 1, "acl_gone": 1, "acl_open": 2,
		"acl_count": 1, "acl_swap": 3, "assoc_move": 1, "custom": 1}
	for addr, c := range want {
		if n[addr] != c {
			t.Errorf("%s: got %d findings, want %d", addr, n[addr], c)
		}
	}
	if len(n) != len(want) {
		t.Errorf("same, fine, defaultcert and acl_same must stay quiet: %v", n)
	}
	if r.Decision != NeedsReview {
		t.Errorf("decision = %s, want review", r.Decision)
	}
}
