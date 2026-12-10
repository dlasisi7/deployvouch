package gate

import (
	"strings"
	"testing"

	tfjson "github.com/hashicorp/terraform-json"
)

var destroy = tfjson.Actions{tfjson.ActionDelete}

// Types with no rule of their own, judged by the names of their settings.
func TestSettingsReadByName(t *testing.T) {
	open := doc(m{"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"})
	check(t, map[string]Severity{
		"SW005 aws_made_up_workgroup.public":     Review,
		"SW005 azurerm_made_up_service.opened":   Review,
		"SW005 aws_made_up_share.everyone":       Review,
		"SW004 aws_made_up_store.policy":         Deny,
		"SW006 aws_made_up_image.plain":          Review,
		"SW006 aws_made_up_image.off":            Review,
		"SW006 aws_made_up_log.key":              Review,
		"SW006 aws_made_up_build.disabled":       Review,
		"SW003 azurerm_made_up_firewall.wide":    Review,
		"SW003 google_made_up_armor.added":       Review,
		"SW013 aws_made_up_endpoint.tls":         Review,
		"SW013 google_made_up_site.https":        Review,
		"SW010 aws_made_up_stage.logging":        Review,
		"SW010 aws_made_up_database.audit":       Review,
		"SW017 aws_made_up_database.iam":         Review,
		"SW017 azurerm_made_up_bus.local":        Review,
		"SW017 aws_made_up_route.none":           Review,
		"SW015 aws_made_up_database.older":       Review,
		"SW015 aws_made_up_cluster.older":        Review,
		"SW002 google_made_up_table.policy":      Review,
		"SW002 aws_made_up_instance.termination": Review,
		"SW002 aws_made_up_secret.window":        Review,
		"SW002 google_made_up_instance.nested":   Review,
		"SW001 aws_made_up_database.gone":        Review,
		"SW001 aws_docdb_cluster_instance.gone":  Review,
		"SW001 aws_made_up_thing.snapshots":      Review,
		"SW016 aws_made_up_database.forgotten":   Info,
	},
		change("aws_made_up_workgroup", "aws_made_up_workgroup.public", create, nil, m{"publicly_accessible": true}),
		change("azurerm_made_up_service", "azurerm_made_up_service.opened", update, m{"public_network_access_enabled": false}, m{"public_network_access_enabled": true}),
		change("aws_made_up_share", "aws_made_up_share.everyone", update, m{"principals": l{"111122223333"}}, m{"principals": l{"111122223333", "*"}}),
		change("aws_made_up_store", "aws_made_up_store.policy", create, nil, m{"resource_policy": open}),
		change("aws_made_up_image", "aws_made_up_image.plain", create, nil, m{"encrypted": false}),
		change("aws_made_up_image", "aws_made_up_image.off", update, m{"disk": l{m{"encrypted": true}}}, m{"disk": l{m{"encrypted": false}}}),
		change("aws_made_up_log", "aws_made_up_log.key", update, m{"kms_key_id": "arn:aws:kms:us-east-1:111122223333:key/abc"}, m{"kms_key_id": nil}),
		change("aws_made_up_build", "aws_made_up_build.disabled", update, m{"artifacts": l{m{"encryption_disabled": false}}}, m{"artifacts": l{m{"encryption_disabled": true}}}),
		change("azurerm_made_up_firewall", "azurerm_made_up_firewall.wide", update,
			m{"rule": l{m{"name": "a", "source_addresses": l{"10.0.0.0/8"}}}},
			m{"rule": l{m{"name": "a", "source_addresses": l{"10.0.0.0/8"}}, m{"name": "b", "source_addresses": l{"*"}, "destination_addresses": l{"*"}}}}),
		change("google_made_up_armor", "google_made_up_armor.added", update, m{"match": l{m{"src_ip_ranges": l{"198.51.100.0/24"}}}}, m{"match": l{m{"src_ip_ranges": l{"198.51.100.0/24", "0.0.0.0/0"}}}}),
		change("aws_made_up_endpoint", "aws_made_up_endpoint.tls", update, m{"minimum_tls_version": "TLS1_2"}, m{"minimum_tls_version": "TLS1_0"}),
		change("google_made_up_site", "google_made_up_site.https", update, m{"enforce_https": true}, m{"enforce_https": false}),
		change("aws_made_up_stage", "aws_made_up_stage.logging", update, m{"logging_enabled": true}, m{"logging_enabled": false}),
		change("aws_made_up_database", "aws_made_up_database.audit", update, m{"enabled_cloudwatch_logs_exports": l{"audit", "error"}}, m{"enabled_cloudwatch_logs_exports": l{"error"}}),
		change("aws_made_up_database", "aws_made_up_database.iam", update, m{"iam_database_authentication_enabled": true}, m{"iam_database_authentication_enabled": false}),
		change("azurerm_made_up_bus", "azurerm_made_up_bus.local", update, m{"local_auth_enabled": false}, m{"local_auth_enabled": true}),
		change("aws_made_up_route", "aws_made_up_route.none", update, m{"authorization_type": "AWS_IAM"}, m{"authorization_type": "NONE"}),
		change("aws_made_up_database", "aws_made_up_database.older", update, m{"engine_version": "17.9"}, m{"engine_version": "17.7"}),
		change("aws_made_up_cluster", "aws_made_up_cluster.older", update, m{"version": "1.31"}, m{"version": "1.30"}),
		change("google_made_up_table", "google_made_up_table.policy", update, m{"deletion_policy": "PREVENT"}, m{"deletion_policy": "DELETE"}),
		change("aws_made_up_instance", "aws_made_up_instance.termination", update, m{"disable_api_termination": true}, m{"disable_api_termination": false}),
		change("aws_made_up_secret", "aws_made_up_secret.window", update, m{"recovery_window_in_days": 30.0}, m{"recovery_window_in_days": 7.0}),
		change("google_made_up_instance", "google_made_up_instance.nested", update, m{"settings": l{m{"deletion_protection_enabled": true}}}, m{"settings": l{m{"deletion_protection_enabled": false}}}),
		change("aws_made_up_database", "aws_made_up_database.gone", destroy, m{"name": "orders"}, nil),
		change("aws_docdb_cluster_instance", "aws_docdb_cluster_instance.gone", destroy, m{"identifier": "orders-1"}, nil),
		change("aws_made_up_thing", "aws_made_up_thing.snapshots", replace, m{"skip_final_snapshot": false}, m{"skip_final_snapshot": false}),
		change("aws_made_up_database", "aws_made_up_database.forgotten", tfjson.Actions{"forget"}, m{"name": "kept"}, nil),

		// Quiet: the same settings moving the safe way, staying put, or meaning something else.
		change("aws_made_up_workgroup", "aws_made_up_workgroup.private", create, nil, m{"publicly_accessible": false}),
		change("azurerm_made_up_service", "azurerm_made_up_service.default", create, nil, m{"public_network_access_enabled": true}),
		change("aws_made_up_share", "aws_made_up_share.same", update, m{"principals": l{"*"}, "name": "a"}, m{"principals": l{"*"}, "name": "b"}),
		change("aws_made_up_store", "aws_made_up_store.kept", update, m{"resource_policy": open, "name": "a"}, m{"resource_policy": open, "name": "b"}),
		change("aws_made_up_store", "aws_made_up_store.retry", create, nil, m{"restart_policy": "Always", "retention_policy": "Retain"}),
		change("aws_made_up_image", "aws_made_up_image.on", update, m{"encrypted": false}, m{"encrypted": true}),
		change("aws_made_up_firewall", "aws_made_up_firewall.out", create, nil, m{"egress": l{m{"cidr_blocks": l{"0.0.0.0/0"}}}, "destination_cidr_block": "0.0.0.0/0"}),
		change("azurerm_made_up_firewall", "azurerm_made_up_firewall.same", update,
			m{"rule": l{m{"name": "a", "source_addresses": l{"*"}}}, "name": "x"}, m{"rule": l{m{"name": "a", "source_addresses": l{"*"}}}, "name": "y"}),
		change("aws_made_up_endpoint", "aws_made_up_endpoint.newer", update, m{"minimum_tls_version": "TLS1_0"}, m{"minimum_tls_version": "TLS1_2"}),
		change("aws_made_up_database", "aws_made_up_database.newer", update, m{"engine_version": "17.7"}, m{"engine_version": "17.9"}),
		change("aws_made_up_database", "aws_made_up_database.ten", update, m{"engine_version": "9.6"}, m{"engine_version": "10.1"}),
		change("aws_made_up_template", "aws_made_up_template.version", update, m{"version": "3"}, m{"version": "2"}),
		change("aws_made_up_secret", "aws_made_up_secret.longer", update, m{"recovery_window_in_days": 7.0}, m{"recovery_window_in_days": 30.0}),
		change("aws_made_up_rule", "aws_made_up_rule.gone", destroy, m{"name": "r"}, nil),
		change("aws_made_up_app", "aws_made_up_app.tags", update, m{"tags": m{"encrypted": "true"}}, m{"tags": m{"encrypted": "false"}}),
	)
}

// A setting a written rule already reads is reported once, by that rule.
func TestByNameLeavesOwnedTypesAlone(t *testing.T) {
	r := Evaluate(plan(
		change("aws_db_instance", "aws_db_instance.a", update,
			m{"publicly_accessible": false, "storage_encrypted": true, "deletion_protection": true, "performance_insights_retention_period": 731.0},
			m{"publicly_accessible": true, "storage_encrypted": false, "deletion_protection": false, "performance_insights_retention_period": 7.0}),
		change("aws_security_group", "aws_security_group.a", create, nil,
			m{"ingress": l{m{"cidr_blocks": l{"0.0.0.0/0"}, "from_port": 22.0, "to_port": 22.0, "protocol": "tcp"}}}),
		change("google_sql_database_instance", "google_sql_database_instance.a", update,
			m{"settings": l{m{"deletion_protection_enabled": true}}}, m{"settings": l{m{"deletion_protection_enabled": false}}}),
		change("google_storage_bucket", "google_storage_bucket.a", update,
			m{"retention_policy": l{m{"retention_period": 1000.0}}}, m{"retention_policy": l{m{"retention_period": 10.0}}}),
		change("azurerm_made_up_service", "azurerm_made_up_service.a", update, m{"public_network_access_enabled": false}, m{"public_network_access_enabled": true}),
		change("azurerm_made_up_app", "azurerm_made_up_app.a", update, m{"https_only": true}, m{"https_only": false}),
	), "", DefaultPolicy(), Approval{})
	seen := map[string]int{}
	for _, f := range r.Findings {
		seen[f.Rule+" "+f.Address]++
		if strings.Contains(f.Message, "read by its name") {
			t.Errorf("the by-name pass spoke for a setting with its own rule: %s %s", f.Rule, f.Address)
		}
	}
	for _, k := range []string{"SW005 aws_db_instance.a", "SW002 google_sql_database_instance.a", "SW002 google_storage_bucket.a",
		"SW005 azurerm_made_up_service.a", "SW013 azurerm_made_up_app.a", "SW003 aws_security_group.a"} {
		if seen[k] != 1 {
			t.Errorf("%s reported %d times, want once", k, seen[k])
		}
	}
}

func TestByNameBlocksAndUnknowns(t *testing.T) {
	disks := func(b bool) l { return l{m{"name": "a", "encrypted": true}, m{"name": "b", "encrypted": b}} }
	pools := func(n float64) l {
		return l{m{"name": "a", "count": 1.0, "enable_node_public_ip": true}, m{"name": "b", "count": n, "enable_node_public_ip": true}}
	}
	rules := func(note string) l {
		return l{m{"description": "x", "source_addresses": l{"10.0.0.0/8"}}, m{"description": note, "source_addresses": l{"*"}}}
	}
	check(t, map[string]Severity{
		"SW006 aws_made_up_image.second":      Review,
		"SW006 aws_made_up_image.replaced":    Review,
		"SW006 aws_made_up_image.late":        Review,
		"SW002 google_made_up_store.removed":  Review,
		"SW010 aws_made_up_stage.late":        Review,
		"SW010 aws_made_up_database.late":     Review,
		"SW005 aws_made_up_workgroup.late":    Review,
		"SW004 aws_made_up_store.late":        Review,
		"SW013 azurerm_made_up_server.tls":    Review,
		"SW013 azurerm_made_up_app.scm":       Review,
		"SW013 azurerm_made_up_cache.off":     Review,
		"SW002 aws_made_up_warehouse.to_zero": Review,
	},
		change("aws_made_up_image", "aws_made_up_image.second", update, m{"disk": disks(true)}, m{"disk": disks(false)}),
		change("aws_made_up_image", "aws_made_up_image.replaced", replace, m{"disk": l{m{"encrypted": true}}}, m{"disk": l{m{"encrypted": false}}}),
		withUnknown(change("aws_made_up_image", "aws_made_up_image.late", update, m{"disk": l{m{"encrypted": true}}}, m{}), m{"disk": true}),
		change("google_made_up_store", "google_made_up_store.removed", update, m{"settings": l{m{"delete_protection": true}}}, m{"settings": l{}}),
		withUnknown(change("aws_made_up_stage", "aws_made_up_stage.late", update, m{"logging_enabled": true}, m{}), m{"logging_enabled": true}),
		withUnknown(change("aws_made_up_database", "aws_made_up_database.late", update,
			m{"enabled_cloudwatch_logs_exports": l{"audit", "error"}}, m{"enabled_cloudwatch_logs_exports": l{nil, "error"}}), m{"enabled_cloudwatch_logs_exports": l{true, false}}),
		withUnknown(change("aws_made_up_workgroup", "aws_made_up_workgroup.late", update, m{"publicly_accessible": false}, m{}), m{"publicly_accessible": true}),
		withUnknown(change("aws_made_up_store", "aws_made_up_store.late", update,
			m{"resource_policy": doc(m{"Effect": "Allow", "Principal": m{"AWS": "arn:aws:iam::111122223333:root"}, "Action": "s3:GetObject", "Resource": "*"})}, m{}), m{"resource_policy": true}),
		change("azurerm_made_up_server", "azurerm_made_up_server.tls", update, m{"ssl_minimal_tls_version_enforced": "TLS1_2"}, m{"ssl_minimal_tls_version_enforced": "TLS1_0"}),
		change("azurerm_made_up_app", "azurerm_made_up_app.scm", update,
			m{"site_config": l{m{"scm_minimum_tls_version": "1.2"}}}, m{"site_config": l{m{"scm_minimum_tls_version": "1.0"}}}),
		change("azurerm_made_up_cache", "azurerm_made_up_cache.off", update, m{"tls_enabled": true}, m{"tls_enabled": false}),
		change("aws_made_up_warehouse", "aws_made_up_warehouse.to_zero", update, m{"automated_snapshot_retention_period": 7.0}, m{"automated_snapshot_retention_period": 0.0}),

		// Quiet: an edit to one block must not re-read its neighbours as new.
		change("azurerm_made_up_firewall", "azurerm_made_up_firewall.grew", update,
			m{"rule": l{m{"description": "old", "source_addresses": l{"*", "Internet"}, "logging_enabled": true}}},
			m{"rule": l{m{"description": "new", "source_addresses": l{"*", "internet"}, "logging_enabled": true}, m{"description": "more", "source_addresses": l{"10.0.0.0/8"}}}}),
		change("google_made_up_cluster", "google_made_up_cluster.pools", update, m{"node_pool": pools(1)}, m{"node_pool": pools(3)}),
		change("azurerm_made_up_firewall", "azurerm_made_up_firewall.note", update, m{"rule": rules("old")}, m{"rule": rules("new")}),
		// Quiet: outbound and deny rules, retention where 0 keeps forever, things that store nothing.
		change("made_up_security_group_rule", "made_up_security_group_rule.out", create, nil, m{"type": "egress", "cidr_ip": "0.0.0.0/0"}),
		change("google_made_up_armor", "google_made_up_armor.deny", create, nil,
			m{"rule": l{m{"action": "deny(403)", "match": l{m{"config": l{m{"src_ip_ranges": l{"0.0.0.0/0"}}}}}}}}),
		change("azurerm_made_up_setting", "azurerm_made_up_setting.forever", update, m{"retention_in_days": 90.0}, m{"retention_in_days": 0.0}),
		change("aws_route_table", "aws_route_table.gone", destroy, m{"vpc_id": "vpc-1"}, nil),
		change("aws_ram_resource_share", "aws_ram_resource_share.gone", destroy, m{"name": "s"}, nil),
		change("aws_networkfirewall_firewall", "aws_networkfirewall_firewall.swap", replace, m{"delete_protection": false}, m{"delete_protection": false}),
		withUnknown(change("aws_made_up_workgroup", "aws_made_up_workgroup.new", create, nil, m{}), m{"publicly_accessible": true, "resource_policy": true}),
	)
}

func TestOlderVersion(t *testing.T) {
	for _, c := range []struct {
		was, now string
		want     bool
	}{
		{"17.9", "17.7", true}, {"1.31", "1.30", true}, {"8.0.mysql_aurora.3.05.2", "8.0.mysql_aurora.3.04.0", true}, {"POSTGRES_15", "POSTGRES_14", true},
		{"17.7", "17.9", false}, {"Elasticsearch_7.10", "OpenSearch_1.3", false}, {"9.6", "10.1", false}, {"17", "17.2", false}, {"latest", "1.2", false}, {"", "1.2", false}, {"1.30", "1.30", false},
	} {
		if got := olderVersion(c.was, c.now); got != c.want {
			t.Errorf("olderVersion(%q, %q) = %v, want %v", c.was, c.now, got, c.want)
		}
	}
}

func TestCoverageReport(t *testing.T) {
	schema := `{"provider_schemas":{"registry.terraform.io/hashicorp/aws":{"resource_schemas":{
		"aws_db_instance":{"block":{"attributes":{"publicly_accessible":{"optional":true}}}},
		"aws_made_up_workgroup":{"block":{"attributes":{"publicly_accessible":{"optional":true},"arn":{"computed":true}}}},
		"aws_made_up_label":{"block":{"attributes":{"name":{"required":true}},"block_types":{"tags":{"block":{"attributes":{"encrypted":{"optional":true}}}}}}}}}}}`
	out, err := CoverageReport([]byte(schema), "aws 1.0")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Of 3 resource types, 1 have a rule written for them, 1 more have at least one setting the gate reads by its name, and 1 have nothing the gate reads.",
		"| aws | 3 | 1 | 1 | 1 |", "| Public switches | SW005 | 1 |", "Measured against aws 1.0."} {
		if !strings.Contains(out, want) {
			t.Errorf("report is missing %q:\n%s", want, out)
		}
	}
	if _, err := CoverageReport([]byte(`{}`), ""); err == nil {
		t.Error("a file with no provider schemas should be refused")
	}
}
