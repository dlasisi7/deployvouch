package gate

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	tfjson "github.com/hashicorp/terraform-json"
)

// A plan made by the real aws, google, kubernetes, helm and azurerm providers (testdata/tf-gaps).
func TestRealGapsPlan(t *testing.T) {
	p, sha, err := LoadPlan(filepath.Join("..", "..", "testdata", "gaps-plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	res := Evaluate(p, sha, DefaultPolicy(), Approval{})
	got := rulesHit(res)
	want := map[string]Severity{
		"SW006 aws_instance.plain_disk":                      Review,
		"SW006 aws_launch_template.plain_disk":               Review,
		"SW006 aws_sqs_queue.no_sse":                         Review,
		"SW013 aws_lb_listener.old_tls":                      Review,
		"SW013 aws_db_parameter_group.no_ssl":                Review,
		"SW003 aws_network_acl_rule.all":                     Info,
		"SW003 aws_network_acl.ssh":                          Info,
		"SW003 aws_ec2_managed_prefix_list.wide":             Review,
		"SW003 aws_vpc_security_group_ingress_rule.split[0]": Deny,
		"SW004 google_compute_instance.default_sa":           Review,
		"SW004 google_container_node_pool.default_sa":        Review,
		"SW013 google_compute_ssl_policy.old":                Review,
		"SW004 google_project_iam_member.storage_admin":      Review,
		"SW005 kubernetes_ingress_v1.shop":                   Info,
		"SW005 kubernetes_service_v1.nodeport":               Info,
		"SW011 helm_release.agent":                           Review,
		"SW005 helm_release.agent":                           Info,
		"SW003 azurerm_network_security_rule.ssh":            Deny,
		"SW003 azurerm_network_security_group.inline":        Deny,
		"SW005 azurerm_mssql_firewall_rule.all":              Deny,
		"SW005 azurerm_storage_container.pub":                Deny,
		"SW004 azurerm_role_assignment.owner":                Deny,
		"SW013 azurerm_redis_cache.plain_port":               Review,
		"SW005 azurerm_cosmosdb_account.open":                Deny,
	}
	for k, sev := range want {
		if got[k] != sev {
			t.Errorf("%s = %q, want %q", k, got[k], sev)
		}
	}
	// The default instance, public load balancer and its listeners, public subnet, high-port
	// ACL rule, open API method, office rules, machines with their own service account and
	// the plain Azure resources must stay quiet.
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected finding %s = %s", k, got[k])
		}
	}
	if len(res.Unchecked) != 1 || res.Unchecked[0] != "azurerm_service_plan" {
		t.Errorf("unchecked types = %v, want only azurerm_service_plan", res.Unchecked)
	}
}

func TestServingTakenDown(t *testing.T) {
	check(t, map[string]Severity{
		"SW012 aws_lb.web":                       Review,
		"SW012 aws_instance.web":                 Review,
		"SW012 aws_route53_record.www":           Review,
		"SW012 aws_eip.nat":                      Review,
		"SW012 azurerm_linux_virtual_machine.vm": Review,
		"SW012 azurerm_public_ip.vm":             Review,
		"SW012 google_container_node_pool.pool":  Review,
		"SW012 kubernetes_ingress_v1.shop":       Review,
		"SW012 kubernetes_manifest.deploy":       Review,
		"SW012 kubernetes_deployment_v1.zero":    Review,
		"SW012 aws_autoscaling_group.zero":       Review,
		"SW012 aws_eks_node_group.zero":          Review,
		"SW012 kubernetes_manifest.zero":         Review,
	},
		change("aws_lb", "aws_lb.web", del, m{}, nil),
		change("aws_instance", "aws_instance.web", replace, m{}, m{}),
		change("aws_route53_record", "aws_route53_record.www", del, m{}, nil),
		change("aws_eip", "aws_eip.nat", del, m{}, nil),
		change("azurerm_linux_virtual_machine", "azurerm_linux_virtual_machine.vm", del, m{}, nil),
		change("azurerm_public_ip", "azurerm_public_ip.vm", del, m{}, nil),
		change("google_container_node_pool", "google_container_node_pool.pool", del, m{}, nil),
		change("kubernetes_ingress_v1", "kubernetes_ingress_v1.shop", del, m{}, nil),
		change("kubernetes_manifest", "kubernetes_manifest.deploy", del, m{"manifest": m{"kind": "Deployment"}}, nil),
		change("kubernetes_deployment_v1", "kubernetes_deployment_v1.zero", update, m{"spec": l{m{"replicas": "3"}}}, m{"spec": l{m{"replicas": "0"}}}),
		change("aws_autoscaling_group", "aws_autoscaling_group.zero", update, m{"max_size": 4.0, "desired_capacity": 2.0}, m{"max_size": 0.0, "desired_capacity": 0.0}),
		change("aws_eks_node_group", "aws_eks_node_group.zero", update, m{"scaling_config": l{m{"desired_size": 2.0}}}, m{"scaling_config": l{m{"desired_size": 0.0}}}),
		change("kubernetes_manifest", "kubernetes_manifest.zero", update, m{"manifest": m{"kind": "Deployment", "spec": m{"replicas": 2.0}}},
			m{"manifest": m{"kind": "Deployment", "spec": m{"replicas": 0.0}}}),
		// Quiet: new things, a scale down that leaves something running, and one that was already at zero.
		change("aws_lb", "aws_lb.new", create, nil, m{}),
		change("aws_instance", "aws_instance.changed", update, m{}, m{}),
		change("kubernetes_deployment_v1", "kubernetes_deployment_v1.fewer", update, m{"spec": l{m{"replicas": "3"}}}, m{"spec": l{m{"replicas": "1"}}}),
		change("aws_ecs_service", "aws_ecs_service.idle", update, m{"desired_count": 0.0}, m{"desired_count": 0.0}),
		withUnknown(change("kubernetes_deployment_v1", "kubernetes_deployment_v1.hpa", update, m{"spec": l{m{"replicas": "3"}}}, m{"spec": l{m{}}}), m{"spec": l{m{"replicas": true}}}),
	)
}

func TestEncryptionInTransit(t *testing.T) {
	transit := func(cb string, in bool) m {
		return m{"encryption_info": l{m{"encryption_in_transit": l{m{"client_broker": cb, "in_cluster": in}}}}}
	}
	param := func(name, value string) m { return m{"parameter": l{m{"name": name, "value": value}}} }
	ssl := func(mode string) m { return m{"settings": l{m{"ip_configuration": l{m{"ssl_mode": mode}}}}} }
	check(t, map[string]Severity{
		"SW013 aws_lb_listener.plain":                     Review,
		"SW013 aws_lb_listener.weaker":                    Review,
		"SW013 aws_elasticache_replication_group.off":     Review,
		"SW013 aws_elasticache_replication_group.unknown": Review,
		"SW013 aws_msk_cluster.plain":                     Review,
		"SW013 aws_opensearch_domain.http":                Review,
		"SW013 aws_rds_cluster_parameter_group.mysql":     Review,
		"SW013 aws_api_gateway_domain_name.old":           Review,
		"SW013 google_sql_database_instance.open":         Review,
		"SW013 google_redis_instance.plain":               Review,
		"SW013 kubernetes_ingress_v1.notls":               Review,
		"SW013 azurerm_storage_account.http":              Review,
		"SW013 azurerm_linux_web_app.http":                Review,
		"SW013 azurerm_mssql_server.old":                  Review,
		"SW013 azurerm_windows_web_app.old":               Review,
		"SW001 azurerm_mssql_server.old":                  Review,
		"SW012 azurerm_windows_web_app.old":               Review,
	},
		change("aws_lb_listener", "aws_lb_listener.plain", update, m{"protocol": "HTTPS"}, m{"protocol": "HTTP"}),
		change("aws_lb_listener", "aws_lb_listener.weaker", update, m{"protocol": "HTTPS", "ssl_policy": "ELBSecurityPolicy-TLS13-1-2-2021-06"},
			m{"protocol": "HTTPS", "ssl_policy": "ELBSecurityPolicy-2016-08"}),
		change("aws_elasticache_replication_group", "aws_elasticache_replication_group.off", update,
			m{"transit_encryption_enabled": true, "at_rest_encryption_enabled": "true"}, m{"transit_encryption_enabled": false, "at_rest_encryption_enabled": "true"}),
		withUnknown(change("aws_elasticache_replication_group", "aws_elasticache_replication_group.unknown", update,
			m{"transit_encryption_enabled": true}, m{}), m{"transit_encryption_enabled": true}),
		change("aws_msk_cluster", "aws_msk_cluster.plain", update, transit("TLS", true), transit("TLS_PLAINTEXT", false)),
		change("aws_opensearch_domain", "aws_opensearch_domain.http", update,
			m{"domain_endpoint_options": l{m{"enforce_https": true}}, "node_to_node_encryption": l{m{"enabled": true}}},
			m{"domain_endpoint_options": l{m{"enforce_https": false}}, "node_to_node_encryption": l{m{"enabled": true}}}),
		change("aws_rds_cluster_parameter_group", "aws_rds_cluster_parameter_group.mysql", update, param("require_secure_transport", "ON"), param("require_secure_transport", "OFF")),
		change("aws_api_gateway_domain_name", "aws_api_gateway_domain_name.old", create, nil, m{"security_policy": "TLS_1_0"}),
		change("google_sql_database_instance", "google_sql_database_instance.open", update, ssl("ENCRYPTED_ONLY"), ssl("ALLOW_UNENCRYPTED_AND_ENCRYPTED")),
		change("google_redis_instance", "google_redis_instance.plain", update, m{"transit_encryption_mode": "SERVER_AUTHENTICATION"}, m{"transit_encryption_mode": "DISABLED"}),
		change("kubernetes_ingress_v1", "kubernetes_ingress_v1.notls", update, m{"spec": l{m{"tls": l{m{"hosts": l{"a.example.com"}}}}}}, m{"spec": l{m{}}}),
		change("azurerm_storage_account", "azurerm_storage_account.http", update, m{"https_traffic_only_enabled": true}, m{"https_traffic_only_enabled": false}),
		change("azurerm_linux_web_app", "azurerm_linux_web_app.http", update, m{"https_only": true}, m{"https_only": false}),
		change("azurerm_mssql_server", "azurerm_mssql_server.old", replace, m{"minimum_tls_version": "1.0"}, m{"minimum_tls_version": "1.0"}),
		change("azurerm_windows_web_app", "azurerm_windows_web_app.old", replace, m{"https_only": true, "site_config": l{m{"minimum_tls_version": "1.2"}}},
			m{"https_only": true, "site_config": l{m{"minimum_tls_version": "1.1"}}}),
		// Quiet: a new plain listener, settings that stay as they were, and a stricter change.
		change("aws_lb_listener", "aws_lb_listener.redirect", create, nil, m{"protocol": "HTTP"}),
		change("aws_lb_listener", "aws_lb_listener.same", update, m{"protocol": "HTTPS", "ssl_policy": "ELBSecurityPolicy-2016-08"}, m{"protocol": "HTTPS", "ssl_policy": "ELBSecurityPolicy-2016-08"}),
		change("aws_msk_cluster", "aws_msk_cluster.same", update, transit("PLAINTEXT", false), transit("PLAINTEXT", false)),
		change("aws_db_parameter_group", "aws_db_parameter_group.on", update, param("rds.force_ssl", "0"), param("rds.force_ssl", "1")),
		change("google_sql_database_instance", "google_sql_database_instance.same", update, ssl("ALLOW_UNENCRYPTED_AND_ENCRYPTED"), ssl("ALLOW_UNENCRYPTED_AND_ENCRYPTED")),
		change("azurerm_storage_account", "azurerm_storage_account.ok", update, m{"min_tls_version": "TLS1_0"}, m{"min_tls_version": "TLS1_2", "https_traffic_only_enabled": true}),
		change("azurerm_redis_cache", "azurerm_redis_cache.ok", update, m{"non_ssl_port_enabled": true}, m{"non_ssl_port_enabled": true}),
	)
}

func TestClusterSafeguards(t *testing.T) {
	ns := func(level string) m {
		labels := m{}
		if level != "" {
			labels[podSecurityLabel] = level
		}
		return m{"metadata": l{m{"name": "shop", "labels": labels}}}
	}
	gke := func(binauthz string, netpol bool, pool string) m {
		return m{"binary_authorization": l{m{"evaluation_mode": binauthz}}, "network_policy": l{m{"enabled": netpol}},
			"workload_identity_config": l{m{"workload_pool": pool}}, "enable_shielded_nodes": netpol}
	}
	hard := gke("PROJECT_SINGLETON_POLICY_ENFORCE", true, "p.svc.id.goog")
	dataplane := gke("PROJECT_SINGLETON_POLICY_ENFORCE", false, "p.svc.id.goog")
	dataplane["datapath_provider"], dataplane["enable_shielded_nodes"] = "ADVANCED_DATAPATH", true
	res := Evaluate(plan(change("google_container_cluster", "google_container_cluster.soft", update, hard, gke("DISABLED", false, ""))), "", DefaultPolicy(), Approval{})
	if len(res.Findings) != 4 {
		t.Errorf("a cluster that drops four safeguards should get four findings, got %d: %+v", len(res.Findings), res.Findings)
	}
	check(t, map[string]Severity{
		"SW014 google_container_cluster.soft":                     Review,
		"SW014 azurerm_kubernetes_cluster.soft":                   Review,
		"SW014 kubernetes_network_policy_v1.deny":                 Review,
		"SW014 kubernetes_manifest.netpol":                        Review,
		"SW014 kubernetes_validating_webhook_configuration_v1.gk": Review,
		"SW014 kubernetes_namespace_v1.lower":                     Review,
		"SW014 kubernetes_namespace_v1.unlabelled":                Review,
	},
		change("google_container_cluster", "google_container_cluster.soft", update, hard, gke("DISABLED", false, "")),
		change("azurerm_kubernetes_cluster", "azurerm_kubernetes_cluster.soft", update,
			m{"role_based_access_control_enabled": true, "local_account_disabled": true}, m{"role_based_access_control_enabled": true, "local_account_disabled": false}),
		change("kubernetes_network_policy_v1", "kubernetes_network_policy_v1.deny", del, m{}, nil),
		change("kubernetes_manifest", "kubernetes_manifest.netpol", del, m{"manifest": m{"kind": "NetworkPolicy"}}, nil),
		change("kubernetes_validating_webhook_configuration_v1", "kubernetes_validating_webhook_configuration_v1.gk", del, m{}, nil),
		change("kubernetes_namespace_v1", "kubernetes_namespace_v1.lower", update, ns("restricted"), ns("privileged")),
		change("kubernetes_namespace_v1", "kubernetes_namespace_v1.unlabelled", update, ns("baseline"), ns("")),
		// Quiet: stricter or unchanged, a new policy, and network policy handed to Dataplane V2.
		change("google_container_cluster", "google_container_cluster.same", update, hard, hard),
		change("google_container_cluster", "google_container_cluster.dataplane", update, hard, dataplane),
		change("kubernetes_namespace_v1", "kubernetes_namespace_v1.stricter", update, ns("baseline"), ns("restricted")),
		change("kubernetes_namespace_v1", "kubernetes_namespace_v1.none", update, ns(""), ns("")),
		change("kubernetes_network_policy_v1", "kubernetes_network_policy_v1.new", create, nil, m{}),
		change("azurerm_kubernetes_cluster", "azurerm_kubernetes_cluster.new", create, nil, m{"local_account_disabled": false}),
	)
}

func TestPublicSurface(t *testing.T) {
	aks := func(ranges ...interface{}) m {
		return m{"api_server_access_profile": l{m{"authorized_ip_ranges": ranges}}}
	}
	run := func(v string) m { return m{"metadata": l{m{"annotations": m{"run.googleapis.com/ingress": v}}}} }
	check(t, map[string]Severity{
		"SW005 aws_lb.out":                          Review,
		"SW012 aws_lb.out":                          Review,
		"SW005 aws_subnet.public":                   Review,
		"SW005 aws_api_gateway_method.open":         Review,
		"SW005 aws_api_gateway_method.nokey":        Review,
		"SW005 aws_apigatewayv2_route.open":         Review,
		"SW005 aws_api_gateway_rest_api.regional":   Review,
		"SW005 google_cloud_run_v2_service.all":     Review,
		"SW005 google_cloud_run_service.all":        Review,
		"SW005 google_cloudfunctions_function.all":  Review,
		"SW005 google_cloudfunctions2_function.all": Review,
		"SW005 azurerm_kubernetes_cluster.emptied":  Review,
		"SW005 azurerm_kubernetes_cluster.wide":     Review,
		"SW005 azurerm_cosmosdb_account.azure":      Review,
		"SW005 kubernetes_manifest.ingress":         Info,
		"SW005 helm_release.lb":                     Info,
	},
		change("aws_lb", "aws_lb.out", replace, m{"internal": true}, m{"internal": false}),
		change("aws_subnet", "aws_subnet.public", update, m{"map_public_ip_on_launch": false}, m{"map_public_ip_on_launch": true}),
		change("aws_api_gateway_method", "aws_api_gateway_method.open", update, m{"http_method": "POST", "authorization": "AWS_IAM"}, m{"http_method": "POST", "authorization": "NONE"}),
		change("aws_api_gateway_method", "aws_api_gateway_method.nokey", update, m{"http_method": "GET", "authorization": "NONE", "api_key_required": true},
			m{"http_method": "GET", "authorization": "NONE", "api_key_required": false}),
		change("aws_apigatewayv2_route", "aws_apigatewayv2_route.open", update, m{"route_key": "GET /orders", "authorization_type": "JWT"}, m{"route_key": "GET /orders", "authorization_type": "NONE"}),
		change("aws_api_gateway_rest_api", "aws_api_gateway_rest_api.regional", update, m{"endpoint_configuration": l{m{"types": l{"PRIVATE"}}}}, m{"endpoint_configuration": l{m{"types": l{"REGIONAL"}}}}),
		change("google_cloud_run_v2_service", "google_cloud_run_v2_service.all", update, m{"ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY"}, m{"ingress": "INGRESS_TRAFFIC_ALL"}),
		change("google_cloud_run_service", "google_cloud_run_service.all", update, run("internal"), m{"metadata": l{m{"annotations": m{}}}}),
		change("google_cloudfunctions_function", "google_cloudfunctions_function.all", update, m{"ingress_settings": "ALLOW_INTERNAL_ONLY"}, m{"ingress_settings": "ALLOW_ALL"}),
		change("google_cloudfunctions2_function", "google_cloudfunctions2_function.all", update,
			m{"service_config": l{m{"ingress_settings": "ALLOW_INTERNAL_AND_GCLB"}}}, m{"service_config": l{m{"ingress_settings": "ALLOW_ALL"}}}),
		change("azurerm_kubernetes_cluster", "azurerm_kubernetes_cluster.emptied", update, aks("203.0.113.0/24"), aks()),
		change("azurerm_kubernetes_cluster", "azurerm_kubernetes_cluster.wide", update, aks("203.0.113.0/24"), aks("203.0.113.0/24", "0.0.0.0/0")),
		change("azurerm_cosmosdb_account", "azurerm_cosmosdb_account.azure", update, m{"ip_range_filter": l{"203.0.113.7"}}, m{"ip_range_filter": l{"203.0.113.7", "0.0.0.0"}}),
		change("kubernetes_manifest", "kubernetes_manifest.ingress", create, nil, m{"manifest": m{"kind": "Ingress", "spec": m{"rules": l{m{"host": "a.example.com"}}}}}),
		change("helm_release", "helm_release.lb", create, nil, m{"set": l{m{"name": "controller.service.type", "value": "LoadBalancer"}}}),
		// Quiet: new public things, a preflight method, and changes that close something.
		change("aws_lb", "aws_lb.new", create, nil, m{"internal": false}),
		change("aws_subnet", "aws_subnet.new", create, nil, m{"map_public_ip_on_launch": true}),
		change("aws_api_gateway_method", "aws_api_gateway_method.new", create, nil, m{"http_method": "GET", "authorization": "NONE"}),
		change("aws_api_gateway_method", "aws_api_gateway_method.options", update, m{"http_method": "OPTIONS", "authorization": "AWS_IAM"}, m{"http_method": "OPTIONS", "authorization": "NONE"}),
		change("google_cloud_run_v2_service", "google_cloud_run_v2_service.closed", update, m{"ingress": "INGRESS_TRAFFIC_ALL"}, m{"ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY"}),
		change("google_cloud_run_service", "google_cloud_run_service.same", update, run("internal"), run("internal-and-cloud-load-balancing")),
		change("azurerm_kubernetes_cluster", "azurerm_kubernetes_cluster.same", update, aks("203.0.113.0/24"), aks("203.0.113.0/24")),
		change("kubernetes_ingress_v1", "kubernetes_ingress_v1.edited", update, m{"spec": l{m{"rule": l{m{"host": "a.example.com"}}}}}, m{"spec": l{m{"rule": l{m{"host": "b.example.com"}}}}}),
		change("kubernetes_service_v1", "kubernetes_service_v1.nodeport", update, m{"spec": l{m{"type": "NodePort"}}}, m{"spec": l{m{"type": "NodePort"}}}),
	)
}

func TestMoreEncryptionAndIngress(t *testing.T) {
	rule := func(cidr string) m {
		return m{"security_group_id": "sg-1", "ip_protocol": "tcp", "from_port": 22.0, "to_port": 22.0, "cidr_ipv4": cidr}
	}
	want := map[string]Severity{
		"SW006 aws_instance.data":                           Review,
		"SW006 aws_sqs_queue.off":                           Review,
		"SW006 aws_sns_topic.nokey":                         Review,
		"SW006 aws_kinesis_stream.plain":                    Review,
		"SW012 aws_instance.data":                           Review,
		"SW003 aws_ec2_managed_prefix_list_entry.all":       Review,
		"SW003 aws_ec2_managed_prefix_list.unknown":         Review,
		"SW003 aws_default_network_acl.rdp":                 Info,
		"SW010 google_project_organization_policy.relaxed":  Review,
		"SW004 google_billing_account_iam_member.admin":     Review,
		"SW010 aws_eks_cluster.quiet":                       Review,
		"SW003 aws_vpc_security_group_ingress_rule.half[0]": Deny,
	}
	rcs := []*tfjson.ResourceChange{
		change("aws_instance", "aws_instance.data", replace, m{"ebs_block_device": l{m{"device_name": "/dev/sdf", "encrypted": true}}},
			m{"ebs_block_device": l{m{"device_name": "/dev/sdf", "encrypted": false}}}),
		change("aws_sqs_queue", "aws_sqs_queue.off", update, m{"sqs_managed_sse_enabled": true}, m{"sqs_managed_sse_enabled": false}),
		change("aws_sns_topic", "aws_sns_topic.nokey", update, m{"kms_master_key_id": "alias/aws/sns"}, m{}),
		change("aws_kinesis_stream", "aws_kinesis_stream.plain", update, m{"encryption_type": "KMS"}, m{"encryption_type": "NONE"}),
		change("aws_ec2_managed_prefix_list_entry", "aws_ec2_managed_prefix_list_entry.all", create, nil, m{"cidr": "::/0"}),
		withUnknown(change("aws_ec2_managed_prefix_list", "aws_ec2_managed_prefix_list.unknown", create, nil, m{"entry": l{m{}}}), m{"entry": l{m{"cidr": true}}}),
		change("aws_default_network_acl", "aws_default_network_acl.rdp", update, m{"ingress": l{}},
			m{"ingress": l{m{"action": "allow", "protocol": "6", "cidr_block": "0.0.0.0/0", "from_port": 3389.0, "to_port": 3389.0}}}),
		change("aws_eks_cluster", "aws_eks_cluster.quiet", update, m{"enabled_cluster_log_types": l{"api", "audit"}}, m{"enabled_cluster_log_types": l{"api"}}),
		change("google_project_organization_policy", "google_project_organization_policy.relaxed", update,
			m{"boolean_policy": l{m{"enforced": true}}}, m{"boolean_policy": l{m{"enforced": false}}}),
		change("google_billing_account_iam_member", "google_billing_account_iam_member.admin", create, nil, m{"role": "roles/billing.admin", "member": "user:a@example.com"}),
		// Quiet: volumes left alone, a queue on a KMS key, egress and deny entries, a kept audit log.
		change("aws_instance", "aws_instance.same", update, m{"root_block_device": l{m{"encrypted": false}}}, m{"root_block_device": l{m{"encrypted": false}}}),
		change("aws_sqs_queue", "aws_sqs_queue.kms", create, nil, m{"sqs_managed_sse_enabled": false, "kms_master_key_id": "alias/q"}),
		change("aws_sns_topic", "aws_sns_topic.new", create, nil, m{}),
		change("aws_network_acl_rule", "aws_network_acl_rule.out", create, nil, m{"egress": true, "rule_action": "allow", "protocol": "-1", "cidr_block": "0.0.0.0/0"}),
		change("aws_network_acl_rule", "aws_network_acl_rule.deny", create, nil, m{"egress": false, "rule_action": "deny", "protocol": "-1", "cidr_block": "0.0.0.0/0"}),
		change("aws_network_acl_rule", "aws_network_acl_rule.web", create, nil, m{"egress": false, "rule_action": "allow", "protocol": "tcp", "cidr_block": "0.0.0.0/0", "from_port": 443.0, "to_port": 443.0}),
		change("aws_ec2_managed_prefix_list_entry", "aws_ec2_managed_prefix_list_entry.office", create, nil, m{"cidr": "203.0.113.0/24"}),
		change("aws_eks_cluster", "aws_eks_cluster.logs", update, m{"enabled_cluster_log_types": l{"audit"}}, m{"enabled_cluster_log_types": l{"audit", "api"}}),
	}
	// Half of IPv4 in /8 blocks, one rule each, and the same count of small ranges on another group.
	for i := 0; i < 128; i++ {
		rcs = append(rcs, change("aws_vpc_security_group_ingress_rule", fmt.Sprintf("aws_vpc_security_group_ingress_rule.half[%d]", i), create, nil, rule(fmt.Sprintf("%d.0.0.0/8", i))))
		small := rule(fmt.Sprintf("10.%d.0.0/16", i))
		small["security_group_id"] = "sg-2"
		rcs = append(rcs, change("aws_vpc_security_group_ingress_rule", fmt.Sprintf("aws_vpc_security_group_ingress_rule.small[%d]", i), create, nil, small))
	}
	check(t, want, rcs...)
}

func TestGCPIdentityAndHelm(t *testing.T) {
	vm := func(account interface{}, scopes ...interface{}) m {
		sa := m{"scopes": scopes}
		if account != nil {
			sa["email"] = account
		}
		return m{"service_account": l{sa}}
	}
	res := Evaluate(plan(withUnknown(change("helm_release", "helm_release.late", create, nil, m{}), m{"values": true})), "", DefaultPolicy(), Approval{})
	if res.Decision != Allow || len(res.Findings) != 1 || !res.Findings[0].Notice || !strings.Contains(res.Findings[0].Message, "not known until apply") {
		t.Errorf("values that are not known yet should be a notice: %+v", res)
	}
	check(t, map[string]Severity{
		"SW004 google_compute_instance.default":         Review,
		"SW004 google_compute_instance.named":           Review,
		"SW004 google_container_cluster.nodes":          Review,
		"SW004 google_folder_iam_member.compute":        Review,
		"SW004 google_organization_iam_binding.network": Review,
		"SW011 helm_release.agent":                      Review,
	},
		change("google_compute_instance", "google_compute_instance.default", create, nil, vm(nil, "cloud-platform")),
		change("google_compute_instance", "google_compute_instance.named", update, vm("app@p.iam.gserviceaccount.com", "cloud-platform"),
			vm("123-compute@developer.gserviceaccount.com", "https://www.googleapis.com/auth/cloud-platform")),
		change("google_container_cluster", "google_container_cluster.nodes", create, nil, m{"node_config": l{m{"service_account": "default", "oauth_scopes": l{"cloud-platform"}}}}),
		change("google_folder_iam_member", "google_folder_iam_member.compute", create, nil, m{"role": "roles/compute.admin", "member": "group:a@example.com"}),
		change("google_organization_iam_binding", "google_organization_iam_binding.network", create, nil, m{"role": "roles/compute.networkAdmin", "members": l{"group:a@example.com"}}),
		change("helm_release", "helm_release.agent", update, m{"values": l{"hostNetwork: false\n"}}, m{"values": l{"daemonset:\n  hostNetwork: true\n"}}),
		// Quiet: narrow scopes, an own account, a role on one bucket, values that were already set.
		change("google_compute_instance", "google_compute_instance.narrow", create, nil, vm(nil, "logging-write")),
		change("google_compute_instance", "google_compute_instance.own", create, nil, vm("app@p.iam.gserviceaccount.com", "cloud-platform")),
		change("google_compute_instance", "google_compute_instance.same", update, vm(nil, "cloud-platform"), vm(nil, "cloud-platform")),
		// With no copy of the configuration there is no telling whether the account was left unset.
		withUnknown(change("google_compute_instance", "google_compute_instance.late", create, nil, m{"service_account": l{m{"scopes": l{"cloud-platform"}}}}),
			m{"service_account": l{m{"email": true}}}),
		change("google_storage_bucket_iam_member", "google_storage_bucket_iam_member.admin", create, nil, m{"role": "roles/storage.admin", "member": "group:a@example.com"}),
		change("google_project_iam_member", "google_project_iam_member.viewer", create, nil, m{"role": "roles/compute.viewer", "member": "group:a@example.com"}),
		change("helm_release", "helm_release.same", update, m{"values": l{"hostPID: true\n"}}, m{"values": l{"hostPID: true\nreplicas: 2\n"}}),
		change("helm_release", "helm_release.plain", create, nil, m{"values": l{"privileged: false\nservice:\n  type: ClusterIP\n"}}),
	)
}

func TestConfigLookupFollowsModules(t *testing.T) {
	inner := &tfjson.ConfigModule{Resources: []*tfjson.ConfigResource{{Mode: tfjson.ManagedResourceMode, Type: "google_compute_instance", Name: "vm",
		Expressions: map[string]*tfjson.Expression{"service_account": {ExpressionData: &tfjson.ExpressionData{
			NestedBlocks: []map[string]*tfjson.Expression{{"scopes": {ExpressionData: &tfjson.ExpressionData{}}}}}}}}}}
	p := plan()
	p.Config = &tfjson.Config{RootModule: &tfjson.ConfigModule{ModuleCalls: map[string]*tfjson.ModuleCall{"fleet": {Module: inner}}}}
	rc := change("google_compute_instance", `module.fleet["a.b"].google_compute_instance.vm`, create, nil, nil)
	rc.ModuleAddress, rc.Name = `module.fleet["a.b"]`, "vm"
	cfg := configOf(p, rc)
	if cfg == nil || configSets(cfg, "service_account", "email") || !configSets(cfg, "service_account", "scopes") {
		t.Errorf("the resource's block inside a module should be found, got %+v", cfg)
	}
	rc.ModuleAddress = "module.other"
	if configOf(p, rc) != nil {
		t.Error("a module the configuration does not have should find nothing")
	}
}

func TestRangesCutIntoPieces(t *testing.T) {
	var halfA, halfB, blocksA, blocksB, entries, web l
	var rcs []*tfjson.ResourceChange
	for i := 0; i < 128; i++ {
		c := fmt.Sprintf("%d.0.0.0/8", i)
		if i%2 == 0 {
			halfA, blocksA = append(halfA, c), append(blocksA, c)
		} else {
			halfB, blocksB = append(halfB, c), append(blocksB, c)
		}
		entries = append(entries, m{"cidr": c})
		web = append(web, c)
		rcs = append(rcs, change("aws_ec2_managed_prefix_list_entry", fmt.Sprintf("aws_ec2_managed_prefix_list_entry.piece[%d]", i), create, nil, m{"prefix_list_id": "pl-1", "cidr": c}))
	}
	old := func(cidrs l) m {
		return m{"type": "ingress", "security_group_id": "sg-old", "protocol": "tcp", "from_port": 8080.0, "to_port": 8080.0, "cidr_blocks": cidrs, "description": "a"}
	}
	renamed := func(cidrs l) m {
		r := old(cidrs)
		r["description"] = "b"
		return r
	}
	rcs = append(rcs,
		// Different ports and two rule types on one group still add up.
		change("aws_security_group_rule", "aws_security_group_rule.a", create, nil, m{"type": "ingress", "security_group_id": "sg-1", "protocol": "tcp", "from_port": 22.0, "to_port": 22.0, "cidr_blocks": halfA}),
		change("aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_ingress_rule.b", create, nil, m{"security_group_id": "sg-1", "ip_protocol": "tcp", "from_port": 22.0, "to_port": 23.0, "cidr_ipv4": "1.0.0.0/8"}),
		change("aws_security_group_rule", "aws_security_group_rule.c", create, nil, m{"type": "ingress", "security_group_id": "sg-1", "protocol": "tcp", "from_port": 8080.0, "to_port": 8080.0, "cidr_blocks": halfB}),
		change("aws_security_group", "aws_security_group.blocks", create, nil, m{"ingress": l{
			m{"protocol": "tcp", "from_port": 8443.0, "to_port": 8443.0, "cidr_blocks": blocksA},
			m{"protocol": "tcp", "from_port": 8443.0, "to_port": 8443.0, "cidr_blocks": blocksB}}}),
		change("aws_ec2_managed_prefix_list", "aws_ec2_managed_prefix_list.pieces", create, nil, m{"entry": entries}),
		// Quiet: the same split on a web port, rules that were already there, and a list with no entries yet.
		change("aws_security_group_rule", "aws_security_group_rule.web1", create, nil, m{"type": "ingress", "security_group_id": "sg-web", "protocol": "tcp", "from_port": 443.0, "to_port": 443.0, "cidr_blocks": halfA}),
		change("aws_security_group_rule", "aws_security_group_rule.web2", create, nil, m{"type": "ingress", "security_group_id": "sg-web", "protocol": "tcp", "from_port": 443.0, "to_port": 443.0, "cidr_blocks": halfB}),
		change("aws_security_group_rule", "aws_security_group_rule.old1", update, old(halfA), renamed(halfA)),
		change("aws_security_group_rule", "aws_security_group_rule.old2", update, old(halfB), renamed(halfB)),
		// A rule that adds no range to the sum does not change how the web ports are read.
		change("aws_security_group_rule", "aws_security_group_rule.web_peer", create, nil, m{"type": "ingress", "security_group_id": "sg-web", "protocol": "tcp", "from_port": 22.0, "to_port": 22.0, "source_security_group_id": "sg-2"}),
		withUnknown(change("aws_ec2_managed_prefix_list", "aws_ec2_managed_prefix_list.empty", create, nil, m{}), m{"entry": true}),
	)
	check(t, map[string]Severity{
		"SW003 aws_security_group_rule.a":                  Deny,
		"SW003 aws_security_group.blocks":                  Review,
		"SW003 aws_ec2_managed_prefix_list.pieces":         Review,
		"SW003 aws_ec2_managed_prefix_list_entry.piece[0]": Review,
	}, rcs...)
}

func TestReviewFollowUps(t *testing.T) {
	param := func(name, value string) m { return m{"parameter": l{m{"name": name, "value": value}}} }
	org := func(enforce string) m { return m{"spec": l{m{"rules": l{m{"enforce": enforce}}}}} }
	nacl := func(from, to float64) m {
		return m{"egress": false, "rule_action": "allow", "protocol": "tcp", "cidr_block": "0.0.0.0/0", "from_port": from, "to_port": to}
	}
	check(t, map[string]Severity{
		"SW013 aws_db_parameter_group.dropped":   Review,
		"SW012 kubectl_manifest.zero":            Review,
		"SW005 azurerm_cosmosdb_account.v3":      Deny,
		"SW010 google_org_policy_policy.relaxed": Review,
		"SW003 aws_network_acl_rule.nearly_all":  Info,
		"SW003 aws_network_acl_rule.low":         Info,
	},
		change("aws_db_parameter_group", "aws_db_parameter_group.dropped", update, param("require_secure_transport", "ON"), m{"parameter": l{}}),
		change("kubectl_manifest", "kubectl_manifest.zero", update, m{"yaml_body_parsed": "kind: Deployment\nspec:\n  replicas: 3\n"}, m{"yaml_body_parsed": "kind: Deployment\nspec:\n  replicas: 0\n"}),
		change("azurerm_cosmosdb_account", "azurerm_cosmosdb_account.v3", update, m{"ip_range_filter": "203.0.113.7"}, m{"ip_range_filter": "203.0.113.7, 0.0.0.0/0"}),
		change("google_org_policy_policy", "google_org_policy_policy.relaxed", update, org("TRUE"), org("FALSE")),
		change("aws_network_acl_rule", "aws_network_acl_rule.nearly_all", create, nil, nacl(1, 65535)),
		change("aws_network_acl_rule", "aws_network_acl_rule.low", create, nil, nacl(22, 3389)),
		// Quiet: return traffic, a parameter that was off and is dropped, a policy still enforced.
		change("aws_network_acl_rule", "aws_network_acl_rule.high", create, nil, nacl(32768, 65535)),
		change("aws_db_parameter_group", "aws_db_parameter_group.wasoff", update, param("rds.force_ssl", "0"), m{"parameter": l{}}),
		change("google_org_policy_policy", "google_org_policy_policy.same", update, org("TRUE"), org("TRUE")),
	)
}

func TestSplitRangesKeepNewTargetsApart(t *testing.T) {
	ref := func(to string) *tfjson.ConfigResource {
		return &tfjson.ConfigResource{Mode: tfjson.ManagedResourceMode, Type: "aws_ec2_managed_prefix_list_entry", Name: to,
			Expressions: map[string]*tfjson.Expression{"prefix_list_id": {ExpressionData: &tfjson.ExpressionData{References: []string{"aws_ec2_managed_prefix_list." + to + ".id"}}}}}
	}
	build := func(names ...string) *tfjson.Plan {
		p := plan()
		p.Config = &tfjson.Config{RootModule: &tfjson.ConfigModule{}}
		for i := 0; i < 128; i++ {
			name := names[i%len(names)]
			rc := change("aws_ec2_managed_prefix_list_entry", fmt.Sprintf("aws_ec2_managed_prefix_list_entry.%s[%d]", name, i), create, nil, m{"cidr": fmt.Sprintf("%d.0.0.0/8", i)})
			rc.Name = name
			p.ResourceChanges = append(p.ResourceChanges, rc)
		}
		for _, n := range names {
			p.Config.RootModule.Resources = append(p.Config.RootModule.Resources, ref(n))
		}
		return p
	}
	if r := Evaluate(build("a", "b"), "", DefaultPolicy(), Approval{}); r.Decision != Allow {
		t.Errorf("entries for two new lists should not be added together: %+v", r.Findings)
	}
	if r := Evaluate(build("a"), "", DefaultPolicy(), Approval{}); r.Decision != NeedsReview {
		t.Errorf("entries for one new list should be added up, got %s", r.Decision)
	}
}
