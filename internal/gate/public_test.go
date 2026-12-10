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
