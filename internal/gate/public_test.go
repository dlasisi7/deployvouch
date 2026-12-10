package gate

import (
	"testing"

	tfjson "github.com/hashicorp/terraform-json"
)

// Gaps found by running the gate over public plans, mostly Google Cloud.
func TestPublicPlanGaps(t *testing.T) {
	dns := func(on bool) m {
		return m{"control_plane_endpoints_config": l{m{"dns_endpoint_config": l{m{"allow_external_traffic": on}}}}}
	}
	check(t, map[string]Severity{
		"SW002 google_storage_bucket.no_undelete":                 Review,
		"SW002 google_storage_bucket.unlocked":                    Review,
		"SW005 google_container_cluster.dns_open":                 Review,
		"SW010 google_container_cluster.no_metrics":               Review,
		"SW012 google_sql_database_instance.stopped":              Review,
		"SW004 google_iam_workload_identity_pool_provider.open":   Review,
		"SW004 google_iam_workload_identity_pool_provider.edited": Info,
		"SW015 google_container_node_pool.older":                  Review,
		"SW012 google_project_service.off":                        Review,
		"SW012 google_sql_user.gone":                              Info,
		"SW010 aws_cloudtrail.swapped_off":                        Review,
		"SW005 google_container_cluster.dns_first":                Review,
	},
		change("google_storage_bucket", "google_storage_bucket.no_undelete", update,
			m{"soft_delete_policy": l{m{"retention_duration_seconds": 604800.0}}}, m{"soft_delete_policy": l{m{"retention_duration_seconds": 0.0}}}),
		change("google_storage_bucket", "google_storage_bucket.unlocked", update, m{"deletion_policy": "PREVENT"}, m{"deletion_policy": "DELETE"}),
		change("google_container_cluster", "google_container_cluster.dns_open", update, dns(false), dns(true)),
		change("google_container_cluster", "google_container_cluster.no_metrics", update,
			m{"monitoring_config": l{m{"enable_components": l{"SYSTEM_COMPONENTS"}}}}, m{"monitoring_config": l{m{"enable_components": l{}}}}),
		change("google_sql_database_instance", "google_sql_database_instance.stopped", update,
			m{"settings": l{m{"activation_policy": "ALWAYS"}}}, m{"settings": l{m{"activation_policy": "NEVER"}}}),
		change("google_iam_workload_identity_pool_provider", "google_iam_workload_identity_pool_provider.open", update,
			m{"attribute_condition": "assertion.repository == 'acme/app'"}, m{"attribute_condition": ""}),
		change("google_iam_workload_identity_pool_provider", "google_iam_workload_identity_pool_provider.edited", update,
			m{"attribute_condition": "assertion.repository == 'acme/app'"}, m{"attribute_condition": "assertion.repository_owner == 'acme'"}),
		change("google_container_node_pool", "google_container_node_pool.older", update, m{"version": "1.35.0-gke.2745005"}, m{"version": "1.35.0-gke.2398002"}),
		change("google_project_service", "google_project_service.off", destroy, m{"service": "run.googleapis.com", "disable_on_destroy": true}, nil),
		change("google_sql_user", "google_sql_user.gone", destroy, m{"name": "app"}, nil),

		change("aws_cloudtrail", "aws_cloudtrail.swapped_off", replace, m{"name": "a", "enable_logging": true}, m{"name": "b", "enable_logging": false}),
		change("google_container_cluster", "google_container_cluster.dns_first", update, m{"name": "c"}, dns(true)),

		// Quiet: the same settings moving the safe way.
		change("google_storage_bucket", "google_storage_bucket.longer", update,
			m{"soft_delete_policy": l{m{"retention_duration_seconds": 0.0}}}, m{"soft_delete_policy": l{m{"retention_duration_seconds": 604800.0}}}),
		change("google_container_cluster", "google_container_cluster.dns_closed", update, dns(true), dns(false)),
		change("google_sql_database_instance", "google_sql_database_instance.started", update,
			m{"settings": l{m{"activation_policy": "NEVER"}}}, m{"settings": l{m{"activation_policy": "ALWAYS"}}}),
		change("google_iam_workload_identity_pool_provider", "google_iam_workload_identity_pool_provider.added", update,
			m{"attribute_condition": ""}, m{"attribute_condition": "assertion.repository == 'acme/app'"}),
		change("google_sql_user", "google_sql_user.handed_over", destroy, m{"name": "app", "deletion_policy": "ABANDON"}, nil),
		change("aws_flow_log", "aws_flow_log.swapped", tfjson.Actions{tfjson.ActionCreate, tfjson.ActionDelete}, m{"log_format": "a"}, m{"log_format": "b"}),
		change("google_project_service", "google_project_service.kept", destroy, m{"service": "run.googleapis.com", "disable_on_destroy": false}, nil),
		change("google_container_node_pool", "google_container_node_pool.newer", update, m{"version": "1.35.0-gke.2398002"}, m{"version": "1.35.0-gke.2745005"}),
	)
}

// A member built from a service account made in the same plan can't be allUsers.
func TestUnknownMemberFromOwnServiceAccount(t *testing.T) {
	grant := func(name string) *tfjson.ResourceChange {
		rc := withUnknown(change("google_project_iam_member", "google_project_iam_member."+name, create, nil, m{"role": "roles/run.invoker"}), m{"member": true})
		rc.Name = name
		return rc
	}
	p := plan(grant("own"), grant("passed_in"), grant("no_config"), grant("maybe_public"), grant("label"))
	cfg := func(name string, refs ...string) *tfjson.ConfigResource {
		return &tfjson.ConfigResource{Mode: tfjson.ManagedResourceMode, Type: "google_project_iam_member", Name: name,
			Expressions: map[string]*tfjson.Expression{"member": refTo(refs...)}}
	}
	p.Config = &tfjson.Config{RootModule: &tfjson.ConfigModule{Resources: []*tfjson.ConfigResource{
		cfg("own", "google_service_account.app.email", "google_service_account.app"),
		cfg("passed_in", "module.identity.member"),
		cfg("maybe_public", "var.public", "google_service_account.app.email", "google_service_account.app"),
		cfg("label", "data.google_project.p.labels", "data.google_project.p"),
	}}}
	got := rulesHit(Evaluate(p, "", DefaultPolicy(), Approval{}))
	if _, ok := got["SW005 google_project_iam_member.own"]; ok {
		t.Errorf("a grant to a service account made in this plan was sent for review: %v", got)
	}
	for _, k := range []string{"SW005 google_project_iam_member.passed_in", "SW005 google_project_iam_member.no_config",
		"SW005 google_project_iam_member.maybe_public", "SW005 google_project_iam_member.label"} {
		if got[k] != Review {
			t.Errorf("%s = %q, want review", k, got[k])
		}
	}
}

// Gaps found on public Azure, Kubernetes, GitHub and Cloudflare plans.
func TestOtherProviderGaps(t *testing.T) {
	site := func(action string, rules l) m {
		return m{"site_config": l{m{"ip_restriction_default_action": action, "ip_restriction": rules}}}
	}
	one := l{m{"ip_address": "203.0.113.7/32", "action": "Allow"}}
	pod := func(on bool) m {
		return m{"spec": l{m{"template": l{m{"spec": l{m{"automount_service_account_token": on}}}}}}}
	}
	reviews := func(n float64) m {
		return m{"required_pull_request_reviews": l{m{"required_approving_review_count": n}}}
	}
	check(t, map[string]Severity{
		"SW005 azurerm_linux_function_app.open":        Review,
		"SW005 azurerm_linux_web_app.no_rules":         Review,
		"SW002 azurerm_storage_account.one_region":     Info,
		"SW017 azurerm_storage_account.keys_on":        Review,
		"SW014 azurerm_kubernetes_cluster.no_identity": Review,
		"SW010 azurerm_mssql_server.no_scan":           Review,
		"SW005 azurerm_cosmosdb_account.no_filter":     Review,
		"SW012 azurerm_private_endpoint.gone":          Info,
		"SW004 kubernetes_deployment_v1.token":         Info,
		"SW005 github_repository.published":            Deny,
		"SW010 github_repository.quiet":                Review,
		"SW012 github_repository.archived":             Info,
		"SW018 github_branch_protection.fewer":         Review,
		"SW018 github_branch_protection.no_checks":     Review,
		"SW018 github_branch_protection.gone":          Review,
		"SW018 github_repository_ruleset.bypass":       Review,
		"SW018 github_repository_ruleset.switched_off": Review,
		"SW009 cloudflare_record.direct":               Review,
		"SW018 github_branch_protection.late_check":    Review,
		"SW018 github_branch_protection.late_force":    Review,
		"SW018 github_branch_protection.checks_only":   Review,
		"SW018 github_repository_ruleset.fewer":        Review,
		"SW018 github_repository_ruleset.swapped":      Review,
		"SW018 github_repository_ruleset.new_team":     Review,
		"SW018 github_branch_protection.moved":         Review,
		"SW005 github_repository.maybe_public":         Review,
		"SW004 kubernetes_manifest.token":              Info,
	},
		change("azurerm_linux_function_app", "azurerm_linux_function_app.open", update, site("Deny", one), site("Allow", one)),
		change("azurerm_linux_web_app", "azurerm_linux_web_app.no_rules", update, site("", one), site("", l{})),
		change("azurerm_storage_account", "azurerm_storage_account.one_region", update, m{"account_replication_type": "GRS"}, m{"account_replication_type": "LRS"}),
		change("azurerm_storage_account", "azurerm_storage_account.keys_on", update, m{"shared_access_key_enabled": false}, m{"shared_access_key_enabled": true}),
		change("azurerm_kubernetes_cluster", "azurerm_kubernetes_cluster.no_identity", update, m{"workload_identity_enabled": true}, m{"workload_identity_enabled": false}),
		change("azurerm_mssql_server", "azurerm_mssql_server.no_scan", update, m{"express_vulnerability_assessment_enabled": true}, m{"express_vulnerability_assessment_enabled": false}),
		change("azurerm_cosmosdb_account", "azurerm_cosmosdb_account.no_filter", update, m{"is_virtual_network_filter_enabled": true}, m{"is_virtual_network_filter_enabled": false}),
		change("azurerm_private_endpoint", "azurerm_private_endpoint.gone", destroy, m{"name": "pe"}, nil),
		change("kubernetes_deployment_v1", "kubernetes_deployment_v1.token", update, pod(false), pod(true)),
		change("github_repository", "github_repository.published", update, m{"visibility": "private"}, m{"visibility": "public"}),
		change("github_repository", "github_repository.quiet", update, m{"vulnerability_alerts": true}, m{"vulnerability_alerts": false}),
		change("github_repository", "github_repository.archived", update, m{"archived": false}, m{"archived": true}),
		change("github_branch_protection", "github_branch_protection.fewer", update, reviews(2), reviews(1)),
		change("github_branch_protection", "github_branch_protection.no_checks", update,
			m{"required_status_checks": l{m{"contexts": l{"ci"}}}}, m{"required_status_checks": l{m{"contexts": l{}}}}),
		change("github_branch_protection", "github_branch_protection.gone", destroy, m{"pattern": "main"}, nil),
		change("github_repository_ruleset", "github_repository_ruleset.bypass", update, m{"bypass_actors": l{}}, m{"bypass_actors": l{m{"actor_type": "OrganizationAdmin"}}}),
		change("github_repository_ruleset", "github_repository_ruleset.switched_off", update, m{"enforcement": "active"}, m{"enforcement": "evaluate"}),
		change("cloudflare_record", "cloudflare_record.direct", update, m{"proxied": true}, m{"proxied": false}),

		change("github_repository_ruleset", "github_repository_ruleset.fewer", update,
			m{"enforcement": "active", "rules": l{m{"pull_request": l{m{"required_approving_review_count": 2.0}}, "non_fast_forward": true}}},
			m{"enforcement": "active", "rules": l{m{"pull_request": l{m{"required_approving_review_count": 0.0}}, "non_fast_forward": false}}}),
		change("github_repository_ruleset", "github_repository_ruleset.swapped", update,
			m{"bypass_actors": l{m{"actor_type": "Team", "actor_id": 42.0, "bypass_mode": "pull_request"}}},
			m{"bypass_actors": l{m{"actor_type": "OrganizationAdmin", "bypass_mode": "always"}}}),
		withUnknown(change("github_repository_ruleset", "github_repository_ruleset.new_team", update,
			m{"bypass_actors": l{}}, m{"bypass_actors": l{m{"actor_type": "Team", "bypass_mode": "always"}}}), m{"bypass_actors": l{m{"actor_id": true}}}),
		change("github_branch_protection", "github_branch_protection.moved", replace, m{"pattern": "main"}, m{"pattern": "release/*"}),
		withUnknown(change("github_repository", "github_repository.maybe_public", update, m{"visibility": "private"}, m{}), m{"visibility": true}),
		change("kubernetes_manifest", "kubernetes_manifest.token", update,
			m{"manifest": m{"apiVersion": "apps/v1", "kind": "Deployment", "spec": m{"template": m{"spec": m{"automountServiceAccountToken": false}}}}},
			m{"manifest": m{"apiVersion": "apps/v1", "kind": "Deployment", "spec": m{"template": m{"spec": m{"automountServiceAccountToken": true}}}}}),

		change("github_branch_protection", "github_branch_protection.checks_only", update,
			m{"required_status_checks": l{m{"contexts": l{}, "checks": l{"ci:1"}}}}, m{"required_status_checks": l{m{"contexts": l{}, "checks": l{}}}}),

		withUnknown(change("github_branch_protection", "github_branch_protection.late_check", update,
			m{"required_status_checks": l{m{"contexts": l{"ci"}}}}, m{"required_status_checks": l{m{"contexts": l{}}}}), m{"required_status_checks": l{m{"contexts": l{true}}}}),
		withUnknown(change("github_branch_protection", "github_branch_protection.late_force", update, m{"allows_force_pushes": false}, m{}), m{"allows_force_pushes": true}),

		// Quiet: moving to private access, and a ruleset that was not active.
		change("azurerm_cosmosdb_account", "azurerm_cosmosdb_account.private", update,
			m{"is_virtual_network_filter_enabled": true, "public_network_access_enabled": true}, m{"is_virtual_network_filter_enabled": false, "public_network_access_enabled": false}),
		change("azurerm_linux_web_app", "azurerm_linux_web_app.private", update,
			m{"public_network_access_enabled": true, "site_config": l{m{"ip_restriction": one}}}, m{"public_network_access_enabled": false, "site_config": l{m{"ip_restriction": l{}}}}),
		change("github_repository_ruleset", "github_repository_ruleset.idle_gone", destroy, m{"enforcement": "disabled"}, nil),
		change("github_repository_ruleset", "github_repository_ruleset.switched_on", update,
			m{"enforcement": "disabled", "rules": l{m{"pull_request": l{m{"required_approving_review_count": 2.0}}}}},
			m{"enforcement": "active", "rules": l{m{"pull_request": l{m{"required_approving_review_count": 1.0}}}}}),
		change("github_repository_ruleset", "github_repository_ruleset.tighter_bypass", update,
			m{"bypass_actors": l{m{"actor_type": "Team", "actor_id": 42.0, "bypass_mode": "always"}}},
			m{"bypass_actors": l{m{"actor_type": "Team", "actor_id": 42.0, "bypass_mode": "pull_request"}}}),
		change("github_branch_protection_v3", "github_branch_protection_v3.both_lists", update,
			m{"required_status_checks": l{m{"contexts": l{"ci"}, "checks": l{"ci:1"}}}}, m{"required_status_checks": l{m{"contexts": l{"ci"}, "checks": l{"ci:1"}}}}),

		// Quiet: the same settings moving the safe way.
		change("azurerm_linux_function_app", "azurerm_linux_function_app.closed", update, site("Allow", one), site("Deny", one)),
		change("azurerm_linux_web_app", "azurerm_linux_web_app.deny_all", update, site("Deny", one), site("Deny", l{})),
		change("azurerm_storage_account", "azurerm_storage_account.two_regions", update, m{"account_replication_type": "LRS"}, m{"account_replication_type": "GRS"}),
		change("kubernetes_deployment_v1", "kubernetes_deployment_v1.no_token", update, pod(true), pod(false)),
		change("github_repository", "github_repository.hidden", update, m{"visibility": "public"}, m{"visibility": "private"}),
		change("github_branch_protection", "github_branch_protection.more", update, reviews(1), reviews(2)),
		change("github_repository_ruleset", "github_repository_ruleset.same", update,
			m{"bypass_actors": l{m{"actor_type": "OrganizationAdmin"}}, "name": "a"}, m{"bypass_actors": l{m{"actor_type": "OrganizationAdmin"}}, "name": "b"}),
		change("cloudflare_record", "cloudflare_record.proxied", update, m{"proxied": false}, m{"proxied": true}),
	)
}

// Gaps found by comparing with other plan checkers on public plans.
func TestIdentityAndDNSRemoved(t *testing.T) {
	check(t, map[string]Severity{
		"SW001 aws_iam_role.gone":                   Review,
		"SW001 aws_iam_role.swapped":                Review,
		"SW001 azurerm_user_assigned_identity.gone": Review,
		"SW012 cloudflare_record.gone":              Review,
		"SW012 cloudflare_dns_record.swapped":       Review,
		"SW012 aws_route.default_gone":              Review,
		"SW012 aws_route.default_moved":             Review,
	},
		change("aws_iam_role", "aws_iam_role.gone", destroy, m{"name": "app"}, nil),
		change("aws_iam_role", "aws_iam_role.swapped", replace, m{"name": "app"}, m{"name": "app2"}),
		change("azurerm_user_assigned_identity", "azurerm_user_assigned_identity.gone", destroy, m{"name": "app"}, nil),
		change("cloudflare_record", "cloudflare_record.gone", destroy, m{"name": "www"}, nil),
		change("cloudflare_dns_record", "cloudflare_dns_record.swapped", replace, m{"name": "www"}, m{"name": "web"}),
		change("aws_route", "aws_route.default_gone", destroy, m{"destination_cidr_block": "0.0.0.0/0"}, nil),
		change("aws_route", "aws_route.default_moved", replace, m{"destination_cidr_block": "0.0.0.0/0", "route_table_id": "rtb-1"}, m{"destination_cidr_block": "0.0.0.0/0", "route_table_id": "rtb-2"}),

		// Quiet: a new role, a new record, a route to one network.
		change("aws_iam_role", "aws_iam_role.new", create, nil, m{"name": "app"}),
		change("cloudflare_record", "cloudflare_record.new", create, nil, m{"name": "www"}),
		change("aws_route", "aws_route.peer_gone", destroy, m{"destination_cidr_block": "10.20.0.0/16"}, nil),
	)
}
