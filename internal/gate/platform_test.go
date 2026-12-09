package gate

import (
	"path/filepath"
	"testing"
)

type m = map[string]interface{}
type l = []interface{}

func TestGCPRules(t *testing.T) {
	r := Evaluate(plan(
		change("google_sql_database_instance", "google_sql_database_instance.db", del, m{}, nil),
		change("google_storage_bucket", "google_storage_bucket.logs", del, m{"force_destroy": true}, nil),
		change("google_compute_instance", "google_compute_instance.web", del, m{}, nil),
		change("google_sql_database_instance", "google_sql_database_instance.cfg", update,
			m{"settings": l{m{"backup_configuration": l{m{"enabled": true}}, "ip_configuration": l{m{"authorized_networks": l{}}}}}},
			m{"settings": l{m{"backup_configuration": l{m{"enabled": false}}, "ip_configuration": l{m{"authorized_networks": l{m{"value": "0.0.0.0/0"}}}}}}}),
		change("google_compute_firewall", "google_compute_firewall.ssh", create, nil,
			m{"direction": "INGRESS", "source_ranges": l{"0.0.0.0/0"}, "allow": l{m{"protocol": "tcp", "ports": l{"22"}}}}),
		change("google_compute_firewall", "google_compute_firewall.web", create, nil,
			m{"source_ranges": l{"0.0.0.0/0"}, "allow": l{m{"protocol": "tcp", "ports": l{"443"}}}}),
		change("google_compute_firewall", "google_compute_firewall.range", create, nil,
			m{"source_ranges": l{"0.0.0.0/0"}, "allow": l{m{"protocol": "tcp", "ports": l{"8000-8100"}}}}),
		change("google_compute_firewall", "google_compute_firewall.all", create, nil,
			m{"source_ranges": l{"0.0.0.0/0"}, "allow": l{m{"protocol": "all"}}}),
		change("google_compute_firewall", "google_compute_firewall.office", create, nil,
			m{"source_ranges": l{"203.0.113.0/24"}, "allow": l{m{"protocol": "tcp", "ports": l{"22"}}}}),
		change("google_compute_firewall", "google_compute_firewall.out", create, nil,
			m{"direction": "EGRESS", "source_ranges": l{"0.0.0.0/0"}, "allow": l{m{"protocol": "all"}}}),
		change("google_project_iam_member", "google_project_iam_member.owner", create, nil, m{"role": "roles/owner", "member": "user:a@example.com"}),
		change("google_project_iam_binding", "google_project_iam_binding.editor", create, nil, m{"role": "roles/editor", "members": l{"group:devs@example.com"}}),
		change("google_project_iam_member", "google_project_iam_member.viewer", create, nil, m{"role": "roles/viewer", "member": "user:a@example.com"}),
		change("google_storage_bucket_iam_member", "google_storage_bucket_iam_member.public", create, nil, m{"role": "roles/storage.objectViewer", "member": "allUsers"}),
		change("google_cloud_run_service_iam_member", "google_cloud_run_service_iam_member.site", create, nil, m{"role": "roles/run.invoker", "member": "allUsers"}),
		change("google_storage_bucket_iam_policy", "google_storage_bucket_iam_policy.doc", create, nil,
			m{"policy_data": `{"bindings":[{"role":"roles/storage.admin","members":["allAuthenticatedUsers"]}]}`}),
		change("google_storage_bucket_acl", "google_storage_bucket_acl.pub", create, nil, m{"predefined_acl": "publicRead"}),
		change("google_storage_bucket", "google_storage_bucket.pap", update, m{"public_access_prevention": "enforced"}, m{"public_access_prevention": "inherited"}),
	), "", DefaultPolicy(), Approval{})
	got := rulesHit(r)
	want := map[string]Severity{
		"SW001 google_sql_database_instance.db":          Review,
		"SW001 google_storage_bucket.logs":               Deny,
		"SW002 google_sql_database_instance.cfg":         Review,
		"SW005 google_sql_database_instance.cfg":         Deny,
		"SW003 google_compute_firewall.ssh":              Deny,
		"SW003 google_compute_firewall.range":            Review,
		"SW003 google_compute_firewall.all":              Deny,
		"SW004 google_project_iam_member.owner":          Deny,
		"SW004 google_project_iam_binding.editor":        Review,
		"SW005 google_storage_bucket_iam_member.public":  Deny,
		"SW005 google_cloud_run_service_iam_member.site": Review,
		"SW005 google_storage_bucket_iam_policy.doc":     Deny,
		"SW005 google_storage_bucket_acl.pub":            Deny,
		"SW005 google_storage_bucket.pap":                Review,
	}
	for k, sev := range want {
		if got[k] != sev {
			t.Errorf("%s = %q, want %q", k, got[k], sev)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok && k != "SW007 (whole plan)" {
			t.Errorf("unexpected finding %s = %s", k, got[k])
		}
	}
}

func TestGCPExistingGrantIsNotNew(t *testing.T) {
	pub := m{"role": "roles/storage.objectViewer", "members": l{"allUsers"}}
	r := Evaluate(plan(
		change("google_storage_bucket_iam_binding", "google_storage_bucket_iam_binding.b", update, pub, m{"role": "roles/storage.objectViewer", "members": l{"allUsers", "user:a@example.com"}}),
		change("google_project_iam_member", "google_project_iam_member.o", update, m{"role": "roles/owner", "member": "user:a@example.com"}, m{"role": "roles/owner", "member": "user:a@example.com"}),
	), "", DefaultPolicy(), Approval{})
	if got := rulesHit(r); len(got) != 0 {
		t.Errorf("grants that were already there are not new: %v", got)
	}
}

func TestKubernetesRules(t *testing.T) {
	admin := l{m{"name": "cluster-admin", "kind": "ClusterRole"}}
	r := Evaluate(plan(
		change("kubernetes_namespace_v1", "kubernetes_namespace_v1.shop", del, m{}, nil),
		change("kubernetes_persistent_volume_claim", "kubernetes_persistent_volume_claim.data", replace, m{}, m{}),
		change("helm_release", "helm_release.db", del, m{}, nil),
		change("kubernetes_deployment_v1", "kubernetes_deployment_v1.web", del, m{}, nil),
		change("kubernetes_cluster_role_binding_v1", "kubernetes_cluster_role_binding_v1.ci", create, nil,
			m{"role_ref": admin, "subject": l{m{"kind": "ServiceAccount", "name": "ci"}}}),
		change("kubernetes_cluster_role_binding", "kubernetes_cluster_role_binding.anon", create, nil,
			m{"role_ref": l{m{"name": "view"}}, "subject": l{m{"kind": "Group", "name": "system:unauthenticated"}}}),
		change("kubernetes_role_binding_v1", "kubernetes_role_binding_v1.dev", create, nil,
			m{"role_ref": l{m{"name": "edit"}}, "subject": l{m{"kind": "User", "name": "dev"}}}),
		change("kubernetes_cluster_role_v1", "kubernetes_cluster_role_v1.god", create, nil,
			m{"rule": l{m{"api_groups": l{"*"}, "resources": l{"*"}, "verbs": l{"*"}}}}),
		change("kubernetes_cluster_role_v1", "kubernetes_cluster_role_v1.reader", create, nil,
			m{"rule": l{m{"api_groups": l{""}, "resources": l{"pods"}, "verbs": l{"get", "list"}}}}),
		change("kubernetes_service_v1", "kubernetes_service_v1.public", create, nil,
			m{"metadata": l{m{"annotations": m{}}}, "spec": l{m{"type": "LoadBalancer"}}}),
		change("kubernetes_service_v1", "kubernetes_service_v1.internal", create, nil,
			m{"metadata": l{m{"annotations": m{"networking.gke.io/load-balancer-type": "Internal"}}}, "spec": l{m{"type": "LoadBalancer"}}}),
		change("kubernetes_service_v1", "kubernetes_service_v1.limited", create, nil,
			m{"metadata": l{m{}}, "spec": l{m{"type": "LoadBalancer", "load_balancer_source_ranges": l{"203.0.113.0/24"}}}}),
		change("kubernetes_service", "kubernetes_service.cluster", create, nil,
			m{"metadata": l{m{}}, "spec": l{m{"type": "ClusterIP"}}}),
	), "", DefaultPolicy(), Approval{})
	got := rulesHit(r)
	want := map[string]Severity{
		"SW001 kubernetes_namespace_v1.shop":            Review,
		"SW001 kubernetes_persistent_volume_claim.data": Review,
		"SW001 helm_release.db":                         Review,
		"SW004 kubernetes_cluster_role_binding_v1.ci":   Review,
		"SW004 kubernetes_cluster_role_binding.anon":    Deny,
		"SW004 kubernetes_cluster_role_v1.god":          Review,
		"SW005 kubernetes_service_v1.public":            Review,
	}
	for k, sev := range want {
		if got[k] != sev {
			t.Errorf("%s = %q, want %q", k, got[k], sev)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok && k != "SW007 (whole plan)" {
			t.Errorf("unexpected finding %s = %s", k, got[k])
		}
	}
}

// A plan made by the real google and kubernetes providers, so the attribute shapes are theirs.
func TestRealGCPKubernetesPlan(t *testing.T) {
	p, sha, err := LoadPlan(filepath.Join("..", "..", "testdata", "gcp-k8s-plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	got := rulesHit(Evaluate(p, sha, DefaultPolicy(), Approval{}))
	want := map[string]Severity{
		"SW003 google_compute_firewall.ssh":                 Deny,
		"SW004 google_project_iam_member.owner":             Deny,
		"SW005 google_sql_database_instance.db":             Deny,
		"SW005 google_storage_bucket_iam_member.public":     Deny,
		"SW005 google_cloud_run_v2_service_iam_member.site": Review,
		"SW004 kubernetes_cluster_role_binding_v1.ci":       Review,
		"SW004 kubernetes_cluster_role_v1.god":              Review,
		"SW005 kubernetes_service_v1.public":                Review,
	}
	if len(got) != len(want) {
		t.Errorf("findings %v", got)
	}
	for k, sev := range want {
		if got[k] != sev {
			t.Errorf("%s = %q, want %q", k, got[k], sev)
		}
	}
}
