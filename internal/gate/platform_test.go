package gate

import (
	"path/filepath"
	"strings"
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
		"SW012 google_compute_instance.web":              Review,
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
		"SW012 kubernetes_deployment_v1.web":            Review,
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

func TestNewGrantOnAnExistingRole(t *testing.T) {
	admin := l{m{"name": "cluster-admin"}}
	r := Evaluate(plan(
		change("google_project_iam_binding", "google_project_iam_binding.owners", update,
			m{"role": "roles/owner", "members": l{"user:alice@example.com"}},
			m{"role": "roles/owner", "members": l{"user:alice@example.com", "user:contractor@example.com"}}),
		change("google_project_iam_member", "google_project_iam_member.swap", replace,
			m{"role": "roles/owner", "member": "user:alice@example.com"}, m{"role": "roles/owner", "member": "user:outside@example.com"}),
		change("kubernetes_cluster_role_binding_v1", "kubernetes_cluster_role_binding_v1.admins", update,
			m{"role_ref": admin, "subject": l{m{"kind": "User", "name": "alice"}}},
			m{"role_ref": admin, "subject": l{m{"kind": "User", "name": "alice"}, m{"kind": "User", "name": "contractor"}}}),
		change("kubernetes_cluster_role_binding_v1", "kubernetes_cluster_role_binding_v1.discovery", update,
			m{"metadata": l{m{"labels": m{}}}, "role_ref": l{m{"name": "system:discovery"}}, "subject": l{m{"kind": "Group", "name": "system:authenticated"}}},
			m{"metadata": l{m{"labels": m{"team": "platform"}}}, "role_ref": l{m{"name": "system:discovery"}}, "subject": l{m{"kind": "Group", "name": "system:authenticated"}}}),
		change("kubernetes_cluster_role_binding_v1", "kubernetes_cluster_role_binding_v1.sa", create, nil,
			m{"role_ref": l{m{"name": "view"}}, "subject": l{m{"kind": "ServiceAccount", "name": "system:authenticated", "namespace": "odd"}}}),
	), "", DefaultPolicy(), Approval{})
	got := rulesHit(r)
	want := map[string]Severity{
		"SW004 google_project_iam_binding.owners":         Deny,
		"SW004 google_project_iam_member.swap":            Deny,
		"SW004 kubernetes_cluster_role_binding_v1.admins": Review,
	}
	for k, sev := range want {
		if got[k] != sev {
			t.Errorf("%s = %q, want %q", k, got[k], sev)
		}
	}
	if len(got) != len(want) {
		t.Errorf("an unchanged binding and a service account are not findings: %v", got)
	}
}

func TestServiceGoesPublic(t *testing.T) {
	svc := func(ann m) m { return m{"metadata": l{m{"annotations": ann}}, "spec": l{m{"type": "LoadBalancer"}}} }
	internal := svc(m{"networking.gke.io/load-balancer-type": "Internal"})
	r := Evaluate(plan(
		change("kubernetes_service_v1", "kubernetes_service_v1.opened", update, internal, svc(m{})),
		change("kubernetes_service_v1", "kubernetes_service_v1.same", update, svc(m{}), svc(m{})),
		change("kubernetes_service_v1", "kubernetes_service_v1.closed", update, svc(m{}), internal),
	), "", DefaultPolicy(), Approval{})
	got := rulesHit(r)
	if got["SW005 kubernetes_service_v1.opened"] != Review || len(got) != 1 {
		t.Errorf("only the service that lost its internal annotation is new: %v", got)
	}
}

func TestGCPEdges(t *testing.T) {
	sql := func(backup interface{}) m { return m{"settings": l{m{"backup_configuration": backup}}} }
	unknownBackups := change("google_sql_database_instance", "google_sql_database_instance.later", update, sql(l{m{"enabled": true}}), m{})
	unknownBackups.Change.AfterUnknown = m{"settings": true}
	r := Evaluate(plan(
		change("google_storage_bucket_acl", "google_storage_bucket_acl.auth", create, nil, m{"predefined_acl": "authenticatedRead"}),
		change("google_storage_bucket_acl", "google_storage_bucket_acl.hyphen", create, nil, m{"predefined_acl": "public-read"}),
		change("google_storage_bucket_acl", "google_storage_bucket_acl.private", create, nil, m{"predefined_acl": "projectPrivate"}),
		unknownBackups,
		change("google_sql_database_instance", "google_sql_database_instance.off", update, sql(l{m{"enabled": true}}), sql(l{m{"enabled": false}})),
		change("google_compute_firewall", "google_compute_firewall.proto", update,
			m{"source_ranges": l{"0.0.0.0/0"}, "allow": l{m{"protocol": "udp", "ports": l{"5432"}}}},
			m{"source_ranges": l{"0.0.0.0/0"}, "allow": l{m{"protocol": "tcp", "ports": l{"5432"}}}}),
	), "", DefaultPolicy(), Approval{})
	got := rulesHit(r)
	want := map[string]Severity{
		"SW005 google_storage_bucket_acl.auth":     Deny,
		"SW005 google_storage_bucket_acl.hyphen":   Deny,
		"SW002 google_sql_database_instance.later": Review,
		"SW002 google_sql_database_instance.off":   Review,
		"SW003 google_compute_firewall.proto":      Deny,
	}
	for k, sev := range want {
		if got[k] != sev {
			t.Errorf("%s = %q, want %q", k, got[k], sev)
		}
	}
	if len(got) != len(want) {
		t.Errorf("findings %v", got)
	}
	for _, f := range r.Findings {
		if f.Address == "google_sql_database_instance.later" && !strings.Contains(f.Message, "not known until apply") {
			t.Errorf("an unknown value must not be reported as turned off: %s", f.Message)
		}
	}
}

func TestReplaceIsANewGrant(t *testing.T) {
	r := Evaluate(plan(
		change("google_project_iam_member", "google_project_iam_member.moved", replace,
			m{"project": "sandbox", "role": "roles/owner", "member": "user:x@example.com"}, m{"project": "prod", "role": "roles/owner", "member": "user:x@example.com"}),
		change("google_storage_bucket_iam_member", "google_storage_bucket_iam_member.moved", replace,
			m{"bucket": "scratch", "role": "roles/storage.objectViewer", "member": "allUsers"}, m{"bucket": "customer-data", "role": "roles/storage.objectViewer", "member": "allUsers"}),
		change("google_storage_bucket_acl", "google_storage_bucket_acl.moved", replace, m{"predefined_acl": "publicRead"}, m{"predefined_acl": "publicRead"}),
		change("kubernetes_role_binding_v1", "kubernetes_role_binding_v1.moved", replace,
			m{"role_ref": l{m{"name": "cluster-admin"}}, "subject": l{m{"kind": "User", "name": "dev"}}},
			m{"role_ref": l{m{"name": "cluster-admin"}}, "subject": l{m{"kind": "User", "name": "dev"}}}),
	), "", DefaultPolicy(), Approval{})
	got := rulesHit(r)
	want := map[string]Severity{
		"SW004 google_project_iam_member.moved":        Deny,
		"SW005 google_storage_bucket_iam_member.moved": Deny,
		"SW005 google_storage_bucket_acl.moved":        Deny,
		"SW004 kubernetes_role_binding_v1.moved":       Review,
	}
	for k, sev := range want {
		if got[k] != sev {
			t.Errorf("%s = %q, want %q", k, got[k], sev)
		}
	}
}

func TestPlatformUnknowns(t *testing.T) {
	binding := change("kubernetes_cluster_role_binding_v1", "kubernetes_cluster_role_binding_v1.plain", create, nil,
		m{"role_ref": l{m{"name": "view"}}, "subject": l{m{"kind": "ServiceAccount", "name": "ci"}}})
	binding.Change.AfterUnknown = m{"id": true, "subject": l{m{"api_group": true}}}
	lateName := change("kubernetes_cluster_role_binding_v1", "kubernetes_cluster_role_binding_v1.late", create, nil,
		m{"role_ref": l{m{"name": "view"}}, "subject": l{m{"kind": "ServiceAccount"}}})
	lateName.Change.AfterUnknown = m{"subject": l{m{"name": true}}}
	lateType := change("kubernetes_service_v1", "kubernetes_service_v1.late", create, nil, m{"metadata": l{m{}}, "spec": l{m{}}})
	lateType.Change.AfterUnknown = m{"spec": l{m{"type": true}}}
	lateRanges := change("kubernetes_service_v1", "kubernetes_service_v1.ranges", create, nil, m{"metadata": l{m{}}, "spec": l{m{"type": "LoadBalancer"}}})
	lateRanges.Change.AfterUnknown = m{"spec": l{m{"load_balancer_source_ranges": true}}}
	sqlOn := m{"settings": l{m{"backup_configuration": l{m{"enabled": true}}}}}
	blockGone := change("google_sql_database_instance", "google_sql_database_instance.gone", update, sqlOn, m{"settings": l{m{"backup_configuration": l{}}}})
	blockGone.Change.AfterUnknown = m{"settings": l{m{"version": true}}}

	r := Evaluate(plan(binding, lateName, lateType, lateRanges, blockGone,
		change("google_compute_firewall", "google_compute_firewall.sctp", create, nil, m{"source_ranges": l{"0.0.0.0/0"}, "allow": l{m{"protocol": "132"}}}),
		change("google_compute_firewall", "google_compute_firewall.upper", create, nil, m{"source_ranges": l{"0.0.0.0/0"}, "allow": l{m{"protocol": "TCP", "ports": l{"22"}}}}),
	), "", DefaultPolicy(), Approval{})
	got := rulesHit(r)
	want := map[string]Severity{
		"SW004 kubernetes_cluster_role_binding_v1.late": Review,
		"SW005 kubernetes_service_v1.late":              Review,
		"SW005 kubernetes_service_v1.ranges":            Review,
		"SW002 google_sql_database_instance.gone":       Review,
		"SW003 google_compute_firewall.sctp":            Deny,
		"SW003 google_compute_firewall.upper":           Deny,
	}
	for k, sev := range want {
		if got[k] != sev {
			t.Errorf("%s = %q, want %q", k, got[k], sev)
		}
	}
	if len(got) != len(want) {
		t.Errorf("a binding whose only unknown is api_group is not a finding: %v", got)
	}
	for _, f := range r.Findings {
		if f.Address == "google_sql_database_instance.gone" && strings.Contains(f.Message, "not known until apply") {
			t.Errorf("a removed backup block is turned off, not unknown: %s", f.Message)
		}
	}
}
