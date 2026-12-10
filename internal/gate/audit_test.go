package gate

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	tfjson "github.com/hashicorp/terraform-json"
)

func withUnknown(rc *tfjson.ResourceChange, au m) *tfjson.ResourceChange {
	rc.Change.AfterUnknown = au
	return rc
}

func doc(statement m) string {
	b, _ := json.Marshal(m{"Version": "2012-10-17", "Statement": l{statement}})
	return string(b)
}

// check runs one plan and compares every finding, so a rule that starts firing on the
// quiet resources fails the test too.
func check(t *testing.T, want map[string]Severity, rcs ...*tfjson.ResourceChange) {
	t.Helper()
	got := rulesHit(Evaluate(plan(rcs...), "", DefaultPolicy(), Approval{}))
	for k, sev := range want {
		if got[k] != sev {
			t.Errorf("%s = %q, want %q", k, got[k], sev)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected finding %s = %s", k, got[k])
		}
	}
}

// A plan made by the real aws, google and kubernetes providers (testdata/tf-audit).
func TestRealAuditPlan(t *testing.T) {
	p, sha, err := LoadPlan(filepath.Join("..", "..", "testdata", "audit-plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	res := Evaluate(p, sha, DefaultPolicy(), Approval{})
	got := rulesHit(res)
	want := map[string]Severity{
		"SW003 aws_default_security_group.open":                  Deny,
		"SW004 aws_iam_role_policy_attachment.admin":             Deny,
		"SW005 aws_redshift_cluster.open":                        Deny,
		"SW006 aws_redshift_cluster.open":                        Review,
		"SW005 aws_s3_bucket_acl.pub":                            Deny,
		"SW005 aws_eks_cluster.default":                          Review,
		"SW006 aws_elasticache_replication_group.plain":          Review,
		"SW004 aws_iam_access_key.bot":                           Review,
		"SW004 aws_iam_role.ci":                                  Review,
		"SW003 google_compute_firewall.nosource":                 Deny,
		"SW003 google_compute_network_firewall_policy_rule.open": Deny,
		"SW005 google_bigquery_dataset.pub":                      Deny,
		"SW004 google_container_cluster.abac":                    Review,
		"SW005 google_container_cluster.abac":                    Review,
		"SW004 google_project_iam_member.token":                  Review,
		"SW004 google_service_account_key.key":                   Review,
		"SW004 kubernetes_cluster_role_binding_v1.edit_all":      Review,
		"SW004 kubernetes_cluster_role_v1.escalate":              Review,
		"SW011 kubernetes_daemon_set_v1.agent":                   Review,
	}
	for k, sev := range want {
		if got[k] != sev {
			t.Errorf("%s = %q, want %q", k, got[k], sev)
		}
	}
	// The plain key, bucket, queue, topic, database, log group and workload must stay quiet.
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected finding %s = %s", k, got[k])
		}
	}
	if len(res.Unchecked) != 1 || res.Unchecked[0] != "aws_iam_user" {
		t.Errorf("unchecked types = %v, want only aws_iam_user", res.Unchecked)
	}
}

func TestAWSIdentity(t *testing.T) {
	admin := doc(m{"Effect": "Allow", "Action": "*", "Resource": "*"})
	trust := func(principal interface{}, extra m) string {
		s := m{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": principal}
		for k, v := range extra {
			s[k] = v
		}
		return doc(s)
	}
	check(t, map[string]Severity{
		"SW004 aws_iam_user_policy_attachment.admin": Deny,
		"SW004 aws_iam_policy_attachment.iam":        Review,
		"SW004 aws_iam_role.managed":                 Deny,
		"SW004 aws_iam_role.inline":                  Deny,
		"SW004 aws_iam_role.anyacct":                 Deny,
		"SW004 aws_iam_role.notprincipal":            Deny,
		"SW004 aws_iam_role.emptycond":               Deny,
		"SW004 aws_s3_bucket_policy.tlsonly":         Deny,
		"SW004 aws_s3_bucket_policy.anyip":           Deny,
		"SW004 aws_iam_policy.notresource":           Review,
		"SW004 aws_iam_policy.everybucket":           Review,
		"SW004 aws_iam_policy.passrole":              Review,
		"SW004 aws_iam_policy.iamstar":               Deny,
		"SW004 aws_iam_policy.broken":                Review,
		"SW004 aws_kms_key.open":                     Deny,
		"SW004 aws_sqs_queue.open":                   Deny,
		"SW004 aws_lambda_permission.anyacct":        Deny,
		"SW004 aws_iam_policy.unknown":               Review,
		"SW004 aws_s3_bucket_policy.everything":      Review,
		"SW004 aws_s3_bucket_policy.emptycond":       Deny,
		"SW004 aws_iam_access_key.rotated":           Review,
	},
		change("aws_s3_bucket_policy", "aws_s3_bucket_policy.emptycond", create, nil, m{"policy": doc(m{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*", "Condition": m{}})}),
		change("aws_s3_bucket_policy", "aws_s3_bucket_policy.nobody", create, nil, m{"policy": doc(m{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*", "Condition": m{"StringNotLike": m{"aws:PrincipalArn": "*"}}})}),
		change("aws_iam_access_key", "aws_iam_access_key.rotated", replace, m{"user": "bot"}, m{"user": "bot"}),
		change("aws_s3_bucket_policy", "aws_s3_bucket_policy.everything", create, nil, m{"policy": doc(m{"Effect": "Allow", "Principal": m{"AWS": "arn:aws:iam::999999999999:root"}, "Action": "*", "Resource": "arn:aws:s3:::b/*"})}),
		change("aws_kms_key", "aws_kms_key.standard", create, nil, m{"policy": doc(m{"Effect": "Allow", "Principal": m{"AWS": "arn:aws:iam::111111111111:root"}, "Action": "kms:*", "Resource": "*"})}),
		change("aws_iam_user_policy_attachment", "aws_iam_user_policy_attachment.admin", create, nil, m{"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
		change("aws_iam_policy_attachment", "aws_iam_policy_attachment.iam", create, nil, m{"policy_arn": "arn:aws:iam::aws:policy/IAMFullAccess"}),
		change("aws_iam_role_policy_attachment", "aws_iam_role_policy_attachment.readonly", create, nil, m{"policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}),
		change("aws_iam_role_policy_attachment", "aws_iam_role_policy_attachment.same", update, m{"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}, m{"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
		change("aws_iam_role", "aws_iam_role.managed", create, nil, m{"assume_role_policy": trust(m{"Service": "ec2.amazonaws.com"}, nil), "managed_policy_arns": l{"arn:aws:iam::aws:policy/AdministratorAccess"}}),
		change("aws_iam_role", "aws_iam_role.inline", create, nil, m{"assume_role_policy": trust(m{"Service": "ec2.amazonaws.com"}, nil), "inline_policy": l{m{"name": "x", "policy": admin}}}),
		change("aws_iam_role", "aws_iam_role.anyacct", create, nil, m{"assume_role_policy": trust(m{"AWS": "arn:aws:iam::*:root"}, nil)}),
		change("aws_iam_role", "aws_iam_role.notprincipal", create, nil, m{"assume_role_policy": doc(m{"Effect": "Allow", "Action": "sts:AssumeRole", "NotPrincipal": m{"AWS": "arn:aws:iam::123456789012:root"}})}),
		change("aws_iam_role", "aws_iam_role.emptycond", create, nil, m{"assume_role_policy": trust(m{"AWS": "*"}, m{"Condition": m{"StringLike": m{"aws:PrincipalArn": "*"}}})}),
		change("aws_iam_role", "aws_iam_role.org", create, nil, m{"assume_role_policy": trust(m{"AWS": "*"}, m{"Condition": m{"StringEquals": m{"aws:PrincipalOrgID": "o-abc"}}})}),
		change("aws_iam_role", "aws_iam_role.github", create, nil, m{"assume_role_policy": trust(m{"Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},
			m{"Condition": m{"StringLike": m{"token.actions.githubusercontent.com:sub": "repo:me/app:*"}}})}),
		change("aws_s3_bucket_policy", "aws_s3_bucket_policy.tlsonly", create, nil, m{"policy": doc(m{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*", "Condition": m{"Bool": m{"aws:SecureTransport": "true"}}})}),
		change("aws_s3_bucket_policy", "aws_s3_bucket_policy.anyip", create, nil, m{"policy": doc(m{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*", "Condition": m{"IpAddress": m{"aws:SourceIp": "0.0.0.0/0"}}})}),
		change("aws_s3_bucket_policy", "aws_s3_bucket_policy.office", create, nil, m{"policy": doc(m{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*", "Condition": m{"IpAddress": m{"aws:SourceIp": "203.0.113.0/24"}}})}),
		change("aws_iam_policy", "aws_iam_policy.notresource", create, nil, m{"policy": doc(m{"Effect": "Allow", "Action": "ec2:*", "NotResource": "arn:aws:s3:::x"})}),
		change("aws_iam_policy", "aws_iam_policy.everybucket", create, nil, m{"policy": doc(m{"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::*"})}),
		change("aws_iam_policy", "aws_iam_policy.passrole", create, nil, m{"policy": doc(m{"Effect": "Allow", "Action": l{"iam:PassRole"}, "Resource": "*"})}),
		change("aws_iam_policy", "aws_iam_policy.iamstar", create, nil, m{"policy": doc(m{"Effect": "Allow", "Action": "iam:*", "Resource": "*"})}),
		change("aws_iam_policy", "aws_iam_policy.readonly", create, nil, m{"policy": doc(m{"Effect": "Allow", "Action": l{"iam:Get*", "iam:List*", "s3:Get*"}, "Resource": "*"})}),
		change("aws_iam_policy", "aws_iam_policy.broken", create, nil, m{"policy": "not json"}),
		change("aws_iam_policy", "aws_iam_policy.reordered", update, m{"policy": admin}, m{"policy": `{"Statement":[{"Resource":"*","Action":"*","Effect":"Allow"}],"Version":"2012-10-17"}`}),
		withUnknown(change("aws_iam_policy", "aws_iam_policy.unknown", create, nil, m{}), m{"policy": true}),
		change("aws_kms_key", "aws_kms_key.open", create, nil, m{"policy": doc(m{"Effect": "Allow", "Principal": "*", "Action": "kms:*", "Resource": "*"})}),
		withUnknown(change("aws_kms_key", "aws_kms_key.default", create, nil, m{}), m{"policy": true}),
		change("aws_sqs_queue", "aws_sqs_queue.open", create, nil, m{"policy": doc(m{"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage", "Resource": "*"})}),
		change("aws_lambda_permission", "aws_lambda_permission.anyacct", create, nil, m{"principal": "arn:aws:iam::*:root"}),
		change("aws_lambda_permission", "aws_lambda_permission.sns", create, nil, m{"principal": "*", "source_arn": "arn:aws:sns:us-east-1:1:t"}),
		change("aws_lambda_permission", "aws_lambda_permission.same", update, m{"principal": "*"}, m{"principal": "*"}),
	)
}

func TestAWSDataAndLogging(t *testing.T) {
	check(t, map[string]Severity{
		"SW001 aws_db_snapshot.backup":                       Review,
		"SW001 aws_cloudwatch_log_group.logs":                Review,
		"SW001 aws_cognito_user_pool.users":                  Review,
		"SW002 aws_dynamodb_table.pitr":                      Review,
		"SW002 aws_dynamodb_table.delprot":                   Review,
		"SW002 aws_s3_bucket_versioning.off":                 Review,
		"SW002 aws_backup_vault_lock_configuration.gone":     Review,
		"SW002 aws_kms_key.disabled":                         Review,
		"SW002 aws_db_instance.dropped":                      Review,
		"SW002 aws_db_instance.shorter":                      Review,
		"SW002 aws_db_instance.unknown":                      Review,
		"SW002 aws_db_instance.autobackups":                  Review,
		"SW002 aws_cloudwatch_log_group.short":               Review,
		"SW002 aws_db_instance.nobackups":                    Info,
		"SW006 aws_redshift_cluster.plain":                   Review,
		"SW006 aws_opensearch_domain.plain":                  Review,
		"SW006 aws_ebs_encryption_by_default.off":            Review,
		"SW010 aws_cloudtrail.off":                           Review,
		"SW010 aws_cloudtrail.gone":                          Review,
		"SW010 aws_guardduty_detector.off":                   Review,
		"SW010 aws_flow_log.gone":                            Review,
		"SW010 aws_config_configuration_recorder_status.off": Review,
	},
		change("aws_db_snapshot", "aws_db_snapshot.backup", del, m{}, nil),
		change("aws_cloudwatch_log_group", "aws_cloudwatch_log_group.logs", del, m{}, nil),
		change("aws_cognito_user_pool", "aws_cognito_user_pool.users", replace, m{}, m{}),
		change("aws_dynamodb_table", "aws_dynamodb_table.pitr", update, m{"point_in_time_recovery": l{m{"enabled": true}}}, m{"point_in_time_recovery": l{}}),
		change("aws_dynamodb_table", "aws_dynamodb_table.delprot", update, m{"deletion_protection_enabled": true}, m{"deletion_protection_enabled": false}),
		change("aws_s3_bucket_versioning", "aws_s3_bucket_versioning.off", update, m{"versioning_configuration": l{m{"status": "Enabled"}}}, m{"versioning_configuration": l{m{"status": "Suspended"}}}),
		change("aws_backup_vault_lock_configuration", "aws_backup_vault_lock_configuration.gone", del, m{"min_retention_days": 7.0}, nil),
		change("aws_kms_key", "aws_kms_key.disabled", update, m{"is_enabled": true}, m{"is_enabled": false}),
		change("aws_db_instance", "aws_db_instance.dropped", update, m{"deletion_protection": true}, m{}),
		change("aws_db_instance", "aws_db_instance.shorter", update, m{"backup_retention_period": 7.0}, m{"backup_retention_period": 1.0}),
		withUnknown(change("aws_db_instance", "aws_db_instance.unknown", update, m{"skip_final_snapshot": false}, m{}), m{"skip_final_snapshot": true}),
		change("aws_db_instance", "aws_db_instance.autobackups", update, m{"delete_automated_backups": false}, m{"delete_automated_backups": true}),
		change("aws_cloudwatch_log_group", "aws_cloudwatch_log_group.short", update, m{"retention_in_days": 365.0}, m{"retention_in_days": 1.0}),
		change("aws_cloudwatch_log_group", "aws_cloudwatch_log_group.forever", update, m{"retention_in_days": 30.0}, m{"retention_in_days": 0.0}),
		change("aws_db_instance", "aws_db_instance.nobackups", create, nil, m{"backup_retention_period": 0.0, "storage_encrypted": true}),
		change("aws_redshift_cluster", "aws_redshift_cluster.plain", create, nil, m{"encrypted": "false"}),
		change("aws_opensearch_domain", "aws_opensearch_domain.plain", create, nil, m{"encrypt_at_rest": l{m{"enabled": false}}}),
		change("aws_ebs_encryption_by_default", "aws_ebs_encryption_by_default.off", update, m{"enabled": true}, m{"enabled": false}),
		change("aws_cloudtrail", "aws_cloudtrail.off", update, m{"enable_logging": true}, m{"enable_logging": false}),
		change("aws_cloudtrail", "aws_cloudtrail.gone", del, m{}, nil),
		change("aws_guardduty_detector", "aws_guardduty_detector.off", update, m{"enable": true}, m{"enable": false}),
		change("aws_flow_log", "aws_flow_log.gone", del, m{}, nil),
		change("aws_config_configuration_recorder_status", "aws_config_configuration_recorder_status.off", update, m{"is_enabled": true}, m{"is_enabled": false}),
	)
}

func TestAWSNetworkAndPublic(t *testing.T) {
	open22 := func(sg, proto string) m {
		return m{"type": "ingress", "from_port": 22.0, "to_port": 22.0, "protocol": proto, "cidr_blocks": l{"0.0.0.0/0"}, "security_group_id": sg}
	}
	acp := func(group string) m {
		return m{"access_control_policy": l{m{"grant": l{m{"permission": "READ", "grantee": l{m{"type": "Group", "uri": "http://acs.amazonaws.com/groups/global/" + group}}}}}}}
	}
	eks := func(cidrs interface{}) m {
		return m{"vpc_config": l{m{"endpoint_public_access": true, "public_access_cidrs": cidrs}}}
	}
	check(t, map[string]Severity{
		"SW003 aws_security_group_rule.moved":              Deny,
		"SW003 aws_security_group_rule.proto":              Deny,
		"SW003 aws_security_group_rule.strings":            Deny,
		"SW003 aws_security_group_rule.telnet":             Deny,
		"SW003 aws_security_group_rule.notype":             Deny,
		"SW005 aws_s3_bucket_acl.grant":                    Deny,
		"SW005 aws_s3_bucket_acl.authenticated":            Deny,
		"SW005 aws_s3_bucket.legacy":                       Deny,
		"SW005 aws_s3_object.pub":                          Deny,
		"SW005 aws_s3_account_public_access_block.off":     Review,
		"SW005 aws_s3_account_public_access_block.gone":    Review,
		"SW005 aws_s3_bucket_public_access_block.unknown":  Review,
		"SW005 aws_s3_bucket_public_access_block.replaced": Review,
		"SW005 aws_eks_cluster.unset":                      Review,
		"SW005 aws_eks_cluster.unknown":                    Review,
		"SW005 aws_mq_broker.pub":                          Deny,
		"SW005 aws_ami_launch_permission.all":              Deny,
		"SW005 aws_db_snapshot.shared":                     Deny,
		"SW005 aws_ssm_document.shared":                    Deny,
		"SW005 aws_lambda_function_url.open":               Review,
		"SW005 aws_sagemaker_notebook_instance.direct":     Review,
	},
		change("aws_security_group_rule", "aws_security_group_rule.moved", replace, open22("sg-dev", "tcp"), open22("sg-prod", "tcp")),
		change("aws_security_group_rule", "aws_security_group_rule.proto", update, open22("sg-1", "udp"), open22("sg-1", "tcp")),
		change("aws_security_group_rule", "aws_security_group_rule.strings", create, nil, m{"type": "ingress", "from_port": "22", "to_port": "22", "protocol": "tcp", "cidr_blocks": l{"0.0.0.0/0"}}),
		change("aws_security_group_rule", "aws_security_group_rule.telnet", create, nil, m{"type": "ingress", "from_port": 23.0, "to_port": 23.0, "protocol": "tcp", "cidr_blocks": l{"0.0.0.0/0"}}),
		withUnknown(change("aws_security_group_rule", "aws_security_group_rule.notype", create, nil, m{"from_port": 22.0, "to_port": 22.0, "protocol": "tcp", "cidr_blocks": l{"0.0.0.0/0"}}), m{"type": true}),
		change("aws_security_group_rule", "aws_security_group_rule.ping", create, nil, m{"type": "ingress", "from_port": 8.0, "to_port": 0.0, "protocol": "icmp", "cidr_blocks": l{"0.0.0.0/0"}}),
		change("aws_security_group_rule", "aws_security_group_rule.narrowed", update,
			m{"type": "ingress", "from_port": 0.0, "to_port": 65535.0, "protocol": "tcp", "cidr_blocks": l{"0.0.0.0/0"}}, open22("", "tcp")),
		change("aws_s3_bucket_acl", "aws_s3_bucket_acl.grant", create, nil, acp("AllUsers")),
		change("aws_s3_bucket_acl", "aws_s3_bucket_acl.authenticated", create, nil, m{"acl": "authenticated-read"}),
		change("aws_s3_bucket_acl", "aws_s3_bucket_acl.unchanged", update, m{"acl": "public-read"}, m{"acl": "public-read"}),
		withUnknown(change("aws_s3_bucket_acl", "aws_s3_bucket_acl.names", create, nil, acp("LogDelivery")),
			m{"access_control_policy": l{m{"grant": l{m{"grantee": l{m{"display_name": true}}}}, "owner": l{m{"display_name": true}}}}}),
		change("aws_s3_bucket", "aws_s3_bucket.legacy", create, nil, m{"acl": "public-read-write"}),
		change("aws_s3_object", "aws_s3_object.pub", create, nil, m{"acl": "public-read"}),
		change("aws_s3_account_public_access_block", "aws_s3_account_public_access_block.off", create, nil, m{"block_public_acls": false, "block_public_policy": true}),
		change("aws_s3_account_public_access_block", "aws_s3_account_public_access_block.gone", del, m{"block_public_acls": true}, nil),
		withUnknown(change("aws_s3_bucket_public_access_block", "aws_s3_bucket_public_access_block.unknown", create, nil, m{"block_public_policy": true}), m{"block_public_acls": true}),
		change("aws_s3_bucket_public_access_block", "aws_s3_bucket_public_access_block.replaced", replace, m{"block_public_acls": false}, m{"block_public_acls": false}),
		change("aws_eks_cluster", "aws_eks_cluster.unset", create, nil, eks(nil)),
		withUnknown(change("aws_eks_cluster", "aws_eks_cluster.unknown", create, nil, m{"vpc_config": l{m{"endpoint_public_access": true}}}), m{"vpc_config": l{m{"public_access_cidrs": true}}}),
		change("aws_eks_cluster", "aws_eks_cluster.office", create, nil, eks(l{"203.0.113.0/24"})),
		withUnknown(change("aws_eks_cluster", "aws_eks_cluster.private", create, nil, m{"vpc_config": l{m{"endpoint_public_access": false}}}), m{"vpc_config": l{m{"public_access_cidrs": true}}}),
		change("aws_mq_broker", "aws_mq_broker.pub", create, nil, m{"publicly_accessible": true}),
		withUnknown(change("aws_rds_cluster_instance", "aws_rds_cluster_instance.unset", create, nil, m{}), m{"publicly_accessible": true}),
		change("aws_ami_launch_permission", "aws_ami_launch_permission.all", create, nil, m{"group": "all"}),
		change("aws_db_snapshot", "aws_db_snapshot.shared", create, nil, m{"shared_accounts": l{"all"}}),
		change("aws_ssm_document", "aws_ssm_document.shared", create, nil, m{"permissions": m{"type": "Share", "account_ids": "all"}}),
		change("aws_lambda_function_url", "aws_lambda_function_url.open", create, nil, m{"authorization_type": "NONE"}),
		change("aws_lambda_function_url", "aws_lambda_function_url.iam", create, nil, m{"authorization_type": "AWS_IAM"}),
		change("aws_sagemaker_notebook_instance", "aws_sagemaker_notebook_instance.direct", create, nil, m{"direct_internet_access": "Enabled"}),
	)
}

func TestGCPAudit(t *testing.T) {
	ssh := func(extra m) m {
		out := m{"direction": "INGRESS", "source_ranges": l{"0.0.0.0/0"}, "allow": l{m{"protocol": "tcp", "ports": l{"22"}}}}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	hardened := m{
		"private_cluster_config":            l{m{"enable_private_nodes": true}},
		"master_authorized_networks_config": l{m{"cidr_blocks": l{m{"cidr_block": "10.0.0.0/8"}}}},
	}
	sql := func(ip m, backup m) m {
		return m{"settings": l{m{"ip_configuration": l{ip}, "backup_configuration": l{backup}}}}
	}
	check(t, map[string]Severity{
		"SW003 google_compute_firewall.nosource":        Deny,
		"SW003 google_compute_firewall.untagged":        Deny,
		"SW003 google_compute_firewall.unknownallow":    Review,
		"SW003 google_compute_firewall_policy_rule.rdp": Deny,
		"SW004 google_folder_iam_member.admin":          Review,
		"SW004 google_service_account_key.k":            Review,
		"SW005 google_bigquery_dataset_access.pub":      Deny,
		"SW002 google_bigquery_dataset.wipe":            Review,
		"SW005 google_container_cluster.opened":         Review,
		"SW004 google_container_cluster.abac":           Review,
		"SW005 google_container_cluster.unknowncidr":    Review,
		"SW005 google_sql_database_instance.public":     Review,
		"SW002 google_sql_database_instance.pitr":       Review,
		"SW005 google_sql_database_instance.unknownnet": Review,
		"SW005 google_storage_bucket.acls":              Review,
		"SW005 google_storage_bucket.papunknown":        Review,
		"SW002 google_storage_bucket.retention":         Review,
		"SW001 google_project.gone":                     Review,
		"SW010 google_org_policy_policy.gone":           Review,
		"SW010 google_logging_project_sink.gone":        Review,
		"SW009 google_compute_security_policy.gone":     Review,
	},
		change("google_compute_firewall", "google_compute_firewall.nosource", create, nil, m{"direction": "INGRESS", "allow": l{m{"protocol": "tcp", "ports": l{"22"}}}}),
		change("google_compute_firewall", "google_compute_firewall.tagged", create, nil, m{"direction": "INGRESS", "source_tags": l{"web"}, "allow": l{m{"protocol": "tcp", "ports": l{"22"}}}}),
		change("google_compute_firewall", "google_compute_firewall.untagged", update, ssh(m{"target_tags": l{"bastion"}}), ssh(nil)),
		change("google_compute_firewall", "google_compute_firewall.retagged", update, ssh(nil), ssh(m{"target_tags": l{"bastion"}})),
		withUnknown(change("google_compute_firewall", "google_compute_firewall.unknownallow", create, nil, m{"direction": "INGRESS", "source_ranges": l{"0.0.0.0/0"}}), m{"allow": true}),
		change("google_compute_firewall_policy_rule", "google_compute_firewall_policy_rule.rdp", create, nil,
			m{"direction": "INGRESS", "action": "allow", "match": l{m{"src_ip_ranges": l{"0.0.0.0/0"}, "layer4_configs": l{m{"ip_protocol": "tcp", "ports": l{"3389"}}}}}}),
		change("google_compute_firewall_policy_rule", "google_compute_firewall_policy_rule.deny", create, nil,
			m{"direction": "INGRESS", "action": "deny", "match": l{m{"src_ip_ranges": l{"0.0.0.0/0"}, "layer4_configs": l{m{"ip_protocol": "all"}}}}}),
		change("google_folder_iam_member", "google_folder_iam_member.admin", create, nil, m{"role": "roles/resourcemanager.folderAdmin", "member": "user:a@example.com"}),
		change("google_service_account_iam_member", "google_service_account_iam_member.wi", create, nil, m{"role": "roles/iam.workloadIdentityUser", "member": "serviceAccount:p.svc.id.goog[ns/sa]"}),
		change("google_service_account_key", "google_service_account_key.k", create, nil, m{"service_account_id": "sa"}),
		change("google_bigquery_dataset_access", "google_bigquery_dataset_access.pub", create, nil, m{"role": "READER", "iam_member": "allUsers"}),
		change("google_bigquery_dataset", "google_bigquery_dataset.wipe", update, m{"delete_contents_on_destroy": false}, m{"delete_contents_on_destroy": true}),
		change("google_container_cluster", "google_container_cluster.opened", update, hardened, m{}),
		change("google_container_cluster", "google_container_cluster.abac", update, m{"enable_legacy_abac": false}, m{"enable_legacy_abac": true}),
		withUnknown(change("google_container_cluster", "google_container_cluster.unknowncidr", create, nil, m{"master_authorized_networks_config": l{m{"cidr_blocks": l{m{"display_name": "x"}}}}}),
			m{"master_authorized_networks_config": l{m{"cidr_blocks": l{m{"cidr_block": true}}}}}),
		change("google_sql_database_instance", "google_sql_database_instance.public", update, sql(m{"ipv4_enabled": false}, m{"enabled": true}), sql(m{"ipv4_enabled": true}, m{"enabled": true})),
		change("google_sql_database_instance", "google_sql_database_instance.pitr", update,
			sql(m{}, m{"enabled": true, "point_in_time_recovery_enabled": true}), sql(m{}, m{"enabled": true, "point_in_time_recovery_enabled": false})),
		withUnknown(change("google_sql_database_instance", "google_sql_database_instance.unknownnet", create, nil, sql(m{"authorized_networks": l{m{"name": "x"}}}, m{})),
			m{"settings": l{m{"ip_configuration": l{m{"authorized_networks": l{m{"value": true}}}}}}}),
		change("google_storage_bucket", "google_storage_bucket.acls", update, m{"uniform_bucket_level_access": true}, m{"uniform_bucket_level_access": false}),
		withUnknown(change("google_storage_bucket", "google_storage_bucket.papunknown", update, m{"public_access_prevention": "enforced"}, m{}), m{"public_access_prevention": true}),
		change("google_storage_bucket", "google_storage_bucket.retention", update, m{"retention_policy": l{m{"retention_period": "86400"}}}, m{"retention_policy": l{}}),
		change("google_project", "google_project.gone", del, m{}, nil),
		change("google_org_policy_policy", "google_org_policy_policy.gone", del, m{}, nil),
		change("google_logging_project_sink", "google_logging_project_sink.gone", del, m{}, nil),
		change("google_compute_security_policy", "google_compute_security_policy.gone", del, m{}, nil),
	)
}

func TestAzureRules(t *testing.T) {
	rule := func(extra m) m {
		out := m{"direction": "Inbound", "access": "Allow", "protocol": "Tcp", "destination_port_range": "22", "source_address_prefix": "*"}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	sub := "/subscriptions/00000000-0000-0000-0000-000000000000"
	check(t, map[string]Severity{
		"SW003 azurerm_network_security_rule.ssh":                   Deny,
		"SW003 azurerm_network_security_rule.any":                   Deny,
		"SW003 azurerm_network_security_rule.app":                   Review,
		"SW003 azurerm_network_security_rule.unknown":               Review,
		"SW003 azurerm_network_security_group.inline":               Deny,
		"SW005 azurerm_mssql_firewall_rule.all":                     Deny,
		"SW005 azurerm_postgresql_flexible_server_firewall_rule.az": Review,
		"SW005 azurerm_redis_firewall_rule.half":                    Deny,
		"SW005 azurerm_storage_container.pub":                       Deny,
		"SW005 azurerm_storage_account.opened":                      Review,
		"SW005 azurerm_key_vault.opened":                            Review,
		"SW005 azurerm_kubernetes_cluster.public":                   Review,
		"SW001 azurerm_kubernetes_cluster.public":                   Review,
		"SW004 azurerm_role_assignment.owner":                       Deny,
		"SW004 azurerm_role_assignment.rgowner":                     Review,
		"SW004 azurerm_role_assignment.byid":                        Review,
		"SW004 azurerm_role_assignment.uaa":                         Review,
		"SW004 azurerm_role_assignment.unknown":                     Review,
		"SW004 azurerm_role_assignment.newsub":                      Review,
		"SW002 azurerm_key_vault.purge":                             Review,
		"SW002 azurerm_management_lock.gone":                        Review,
		"SW002 azurerm_storage_account.softdelete":                  Review,
		"SW001 azurerm_resource_group.gone":                         Review,
		"SW001 azurerm_key_vault.gone":                              Review,
	},
		change("azurerm_network_security_rule", "azurerm_network_security_rule.ssh", create, nil, rule(nil)),
		change("azurerm_network_security_rule", "azurerm_network_security_rule.any", create, nil, rule(m{"protocol": "*", "destination_port_range": "*", "source_address_prefix": "0.0.0.0/0"})),
		change("azurerm_network_security_rule", "azurerm_network_security_rule.app", create, nil, rule(m{"destination_port_range": nil, "destination_port_ranges": l{"8080-8090"}, "source_address_prefix": "Internet"})),
		change("azurerm_network_security_rule", "azurerm_network_security_rule.web", create, nil, rule(m{"destination_port_range": "443"})),
		change("azurerm_network_security_rule", "azurerm_network_security_rule.deny", create, nil, rule(m{"access": "Deny"})),
		change("azurerm_network_security_rule", "azurerm_network_security_rule.out", create, nil, rule(m{"direction": "Outbound"})),
		change("azurerm_network_security_rule", "azurerm_network_security_rule.office", create, nil, rule(m{"source_address_prefix": "203.0.113.0/24"})),
		change("azurerm_network_security_rule", "azurerm_network_security_rule.same", update, rule(nil), rule(m{"priority": 200.0})),
		withUnknown(change("azurerm_network_security_rule", "azurerm_network_security_rule.unknown", create, nil, rule(m{"source_address_prefix": nil})), m{"source_address_prefix": true}),
		change("azurerm_network_security_group", "azurerm_network_security_group.inline", create, nil, m{"security_rule": l{rule(m{"destination_port_range": "3389", "source_address_prefix": "Internet"})}}),
		withUnknown(change("azurerm_network_security_group", "azurerm_network_security_group.norules", create, nil, m{}), m{"security_rule": true}),
		change("azurerm_mssql_firewall_rule", "azurerm_mssql_firewall_rule.all", create, nil, m{"start_ip_address": "0.0.0.0", "end_ip_address": "255.255.255.255"}),
		change("azurerm_postgresql_flexible_server_firewall_rule", "azurerm_postgresql_flexible_server_firewall_rule.az", create, nil, m{"start_ip_address": "0.0.0.0", "end_ip_address": "0.0.0.0"}),
		change("azurerm_redis_firewall_rule", "azurerm_redis_firewall_rule.half", create, nil, m{"start_ip": "0.0.0.0", "end_ip": "127.255.255.255"}),
		change("azurerm_mssql_firewall_rule", "azurerm_mssql_firewall_rule.office", create, nil, m{"start_ip_address": "203.0.113.1", "end_ip_address": "203.0.113.20"}),
		change("azurerm_storage_container", "azurerm_storage_container.pub", create, nil, m{"container_access_type": "blob"}),
		change("azurerm_storage_container", "azurerm_storage_container.private", create, nil, m{"container_access_type": "private"}),
		change("azurerm_storage_account", "azurerm_storage_account.opened", update,
			m{"allow_nested_items_to_be_public": false, "network_rules": l{m{"default_action": "Deny"}}}, m{"allow_nested_items_to_be_public": true, "network_rules": l{m{"default_action": "Allow"}}}),
		change("azurerm_key_vault", "azurerm_key_vault.opened", update, m{"public_network_access_enabled": false}, m{"public_network_access_enabled": true}),
		change("azurerm_kubernetes_cluster", "azurerm_kubernetes_cluster.public", replace, m{"private_cluster_enabled": true}, m{"private_cluster_enabled": false}),
		change("azurerm_role_assignment", "azurerm_role_assignment.owner", create, nil, m{"scope": sub, "role_definition_name": "Owner", "principal_id": "p"}),
		change("azurerm_role_assignment", "azurerm_role_assignment.rgowner", create, nil, m{"scope": sub + "/resourceGroups/rg", "role_definition_name": "Owner", "principal_id": "p"}),
		change("azurerm_role_assignment", "azurerm_role_assignment.byid", create, nil,
			m{"scope": sub, "role_definition_id": sub + "/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c", "principal_id": "p"}),
		change("azurerm_role_assignment", "azurerm_role_assignment.uaa", create, nil, m{"scope": sub + "/resourceGroups/rg", "role_definition_name": "User Access Administrator", "principal_id": "p"}),
		change("azurerm_role_assignment", "azurerm_role_assignment.reader", create, nil, m{"scope": sub, "role_definition_name": "Reader", "principal_id": "p"}),
		change("azurerm_role_assignment", "azurerm_role_assignment.rgcontrib", create, nil, m{"scope": sub + "/resourceGroups/rg", "role_definition_name": "Contributor", "principal_id": "p"}),
		withUnknown(change("azurerm_role_assignment", "azurerm_role_assignment.named", create, nil, m{"scope": sub, "role_definition_name": "Reader", "principal_id": "p"}), m{"role_definition_id": true}),
		withUnknown(change("azurerm_role_assignment", "azurerm_role_assignment.unknown", create, nil, m{"scope": sub, "principal_id": "p"}), m{"role_definition_id": true, "role_definition_name": true}),
		withUnknown(change("azurerm_role_assignment", "azurerm_role_assignment.newsub", create, nil, m{"role_definition_name": "Contributor", "principal_id": "p"}), m{"scope": true}),
		change("azurerm_key_vault", "azurerm_key_vault.purge", update, m{"purge_protection_enabled": true}, m{"purge_protection_enabled": false}),
		change("azurerm_management_lock", "azurerm_management_lock.gone", del, m{"lock_level": "CanNotDelete"}, nil),
		change("azurerm_storage_account", "azurerm_storage_account.softdelete", update,
			m{"blob_properties": l{m{"versioning_enabled": true, "delete_retention_policy": l{m{"days": 7.0}}}}}, m{"blob_properties": l{m{"versioning_enabled": true, "delete_retention_policy": l{}}}}),
		change("azurerm_resource_group", "azurerm_resource_group.gone", del, m{}, nil),
		change("azurerm_key_vault", "azurerm_key_vault.gone", del, m{}, nil),
	)
}

func TestKubernetesWorkloadsAndManifests(t *testing.T) {
	pod := m{"host_network": true, "container": l{m{"name": "a", "security_context": l{m{"privileged": true}}}}, "volume": l{m{"host_path": l{m{"path": "/"}}}}}
	plainPod := m{"container": l{m{"name": "a"}}, "volume": l{m{"host_path": l{m{"path": "/var/log"}}}}}
	deploy := func(ps m) m { return m{"spec": l{m{"template": l{m{"spec": l{ps}}}}}} }
	binding := func(role, kind, who string) m {
		return m{"role_ref": l{m{"name": role}}, "subject": l{m{"kind": kind, "name": who}}}
	}
	manifest := func(body m) m { return m{"manifest": body} }
	check(t, map[string]Severity{
		"SW011 kubernetes_deployment_v1.priv":           Review,
		"SW011 kubernetes_cron_job_v1.priv":             Review,
		"SW011 kubernetes_pod.caps":                     Review,
		"SW002 kubernetes_persistent_volume_v1.reclaim": Review,
		"SW004 kubernetes_cluster_role_v1.writeall":     Review,
		"SW004 kubernetes_role_v1.impersonate":          Review,
		"SW004 kubernetes_cluster_role_binding_v1.edit": Review,
		"SW004 kubernetes_role_binding_v1.defaultsa":    Review,
		"SW004 kubernetes_cluster_role_binding_v1.view": Deny,
		"SW004 kubernetes_manifest.crb":                 Deny,
		"SW004 kubectl_manifest.crb":                    Review,
		"SW005 kubernetes_manifest.lb":                  Review,
		"SW001 kubernetes_manifest.ns":                  Review,
		"SW001 kubectl_manifest.crd":                    Review,
		"SW011 kubernetes_manifest.ds":                  Review,
		"SW004 kubernetes_manifest.unknown":             Review,
		"SW005 kubernetes_service_v1.wide":              Review,
	},
		change("kubernetes_deployment_v1", "kubernetes_deployment_v1.priv", create, nil, deploy(pod)),
		change("kubernetes_deployment_v1", "kubernetes_deployment_v1.plain", create, nil, deploy(plainPod)),
		change("kubernetes_deployment_v1", "kubernetes_deployment_v1.same", update, deploy(pod), deploy(pod)),
		change("kubernetes_cron_job_v1", "kubernetes_cron_job_v1.priv", create, nil, m{"spec": l{m{"job_template": l{m{"spec": l{m{"template": l{m{"spec": l{pod}}}}}}}}}}),
		change("kubernetes_pod", "kubernetes_pod.caps", create, nil, m{"spec": l{m{"container": l{m{"name": "a", "security_context": l{m{"capabilities": l{m{"add": l{"SYS_ADMIN"}}}}}}}}}}),
		change("kubernetes_persistent_volume_v1", "kubernetes_persistent_volume_v1.reclaim", update,
			m{"spec": l{m{"persistent_volume_reclaim_policy": "Retain"}}}, m{"spec": l{m{"persistent_volume_reclaim_policy": "Delete"}}}),
		change("kubernetes_cluster_role_v1", "kubernetes_cluster_role_v1.writeall", create, nil,
			m{"rule": l{m{"api_groups": l{"*"}, "resources": l{"*"}, "verbs": l{"get", "list", "create", "update", "patch", "delete"}}}}),
		change("kubernetes_cluster_role_v1", "kubernetes_cluster_role_v1.operator", create, nil,
			m{"rule": l{m{"api_groups": l{"widgets.example.com"}, "resources": l{"*"}, "verbs": l{"*"}}}}),
		change("kubernetes_role_v1", "kubernetes_role_v1.impersonate", create, nil, m{"rule": l{m{"api_groups": l{""}, "resources": l{"users"}, "verbs": l{"impersonate"}}}}),
		change("kubernetes_cluster_role_binding_v1", "kubernetes_cluster_role_binding_v1.edit", create, nil, binding("edit", "User", "dev")),
		change("kubernetes_role_binding_v1", "kubernetes_role_binding_v1.defaultsa", create, nil, binding("admin", "ServiceAccount", "default")),
		change("kubernetes_cluster_role_binding_v1", "kubernetes_cluster_role_binding_v1.view", create, nil, binding("view", "Group", "system:authenticated")),
		change("kubernetes_cluster_role_binding_v1", "kubernetes_cluster_role_binding_v1.discovery", create, nil, binding("system:service-account-issuer-discovery", "Group", "system:unauthenticated")),
		change("kubernetes_manifest", "kubernetes_manifest.crb", create, nil, manifest(m{"kind": "ClusterRoleBinding", "roleRef": m{"name": "cluster-admin"},
			"subjects": l{m{"kind": "Group", "name": "system:unauthenticated"}}})),
		change("kubectl_manifest", "kubectl_manifest.crb", create, nil,
			m{"yaml_body_parsed": "kind: ClusterRoleBinding\nroleRef:\n  name: cluster-admin\nsubjects:\n  - kind: ServiceAccount\n    name: ci\n"}),
		change("kubernetes_manifest", "kubernetes_manifest.lb", create, nil, manifest(m{"kind": "Service", "metadata": m{"name": "web"}, "spec": m{"type": "LoadBalancer"}})),
		change("kubernetes_manifest", "kubernetes_manifest.internal", create, nil, manifest(m{"kind": "Service",
			"metadata": m{"annotations": m{"networking.gke.io/load-balancer-type": "Internal"}}, "spec": m{"type": "LoadBalancer"}})),
		change("kubernetes_manifest", "kubernetes_manifest.ns", del, manifest(m{"kind": "Namespace", "metadata": m{"name": "shop"}}), nil),
		change("kubectl_manifest", "kubectl_manifest.crd", del, m{"yaml_body_parsed": "kind: CustomResourceDefinition\nmetadata:\n  name: widgets.example.com\n"}, nil),
		change("kubernetes_manifest", "kubernetes_manifest.ds", create, nil, manifest(m{"kind": "DaemonSet", "spec": m{"template": m{"spec": m{
			"hostPID": true, "containers": l{m{"name": "a", "securityContext": m{"privileged": true}}}, "volumes": l{m{"hostPath": m{"path": "/var/run/docker.sock"}}}}}}})),
		change("kubernetes_manifest", "kubernetes_manifest.configmap", create, nil, manifest(m{"kind": "ConfigMap", "data": m{"a": "b"}})),
		withUnknown(change("kubernetes_manifest", "kubernetes_manifest.unknown", create, nil, m{}), m{"manifest": true}),
		withUnknown(change("kubernetes_manifest", "kubernetes_manifest.computedconfig", create, nil, manifest(m{"kind": "ConfigMap", "data": m{}})), m{"manifest": m{"data": m{"a": true}}}),
		change("kubernetes_service_v1", "kubernetes_service_v1.wide", create, nil, m{"metadata": l{m{}}, "spec": l{m{"type": "LoadBalancer", "load_balancer_source_ranges": l{"0.0.0.0/0"}}}}),
	)
	r := Evaluate(plan(
		change("kubernetes_manifest", "kubernetes_manifest.x", create, nil, manifest(m{"kind": "PodDisruptionBudget"})),
		change("kubernetes_manifest", "kubernetes_manifest.svc", create, nil, manifest(m{"kind": "Service", "spec": m{"type": "ClusterIP"}})),
	), "", DefaultPolicy(), Approval{})
	if len(r.Unchecked) != 1 || r.Unchecked[0] != "kubernetes_manifest (PodDisruptionBudget)" {
		t.Errorf("a manifest of a kind no rule reads should be named as not checked, got %v", r.Unchecked)
	}
}

func TestPlanThatCannotBeReadIsRefused(t *testing.T) {
	wrap := func(rc string) string {
		return `{"format_version":"1.2","terraform_version":"1.9.0","planned_values":{"root_module":{}},"resource_changes":[` + rc + `]}`
	}
	sg := `"address":"aws_security_group.web","type":"aws_security_group","name":"web"`
	for name, body := range map[string]string{
		"no mode":         wrap(`{` + sg + `,"change":{"actions":["create"],"before":null,"after":{}}}`),
		"unknown mode":    wrap(`{` + sg + `,"mode":"ephemeral","change":{"actions":["create"],"before":null,"after":{}}}`),
		"unknown action":  wrap(`{` + sg + `,"mode":"managed","change":{"actions":["bogus"],"before":null,"after":null}}`),
		"no actions":      wrap(`{` + sg + `,"mode":"managed","change":{"actions":[],"before":null,"after":null}}`),
		"after is a list": wrap(`{` + sg + `,"mode":"managed","change":{"actions":["create"],"before":null,"after":[1]}}`),
		"null entry":      wrap(`null`),
		"no change":       wrap(`{` + sg + `,"mode":"managed"}`),
		"two creates":     wrap(`{` + sg + `,"mode":"managed","change":{"actions":["create","create"],"before":null,"after":{}}}`),
		"errored plan":    `{"format_version":"1.2","terraform_version":"1.9.0","planned_values":{"root_module":{}},"resource_changes":[],"errored":true}`,
	} {
		if _, _, err := ParsePlan("p.json", []byte(body)); err == nil {
			t.Errorf("%s: the plan should be refused", name)
		}
	}
	ok := wrap(`{` + sg + `,"mode":"managed","change":{"actions":["no-op"],"before":{},"after":{}}},{"address":"data.aws_ami.a","mode":"data","type":"aws_ami","name":"a","change":{"actions":["read"],"before":null,"after":{}}}`)
	if _, _, err := ParsePlan("p.json", []byte(ok)); err != nil {
		t.Errorf("a normal plan should be read: %v", err)
	}
}

func TestResultSaysWhatWasNotJudged(t *testing.T) {
	loose, _ := ParsePolicy("p", []byte("gate:\n  max_deletes: 500\n  external: { error: info, honor_suppressions: true }\n  rules:\n    \"Checkov:CKV_1\": { severity: info }\n"))
	if got := strings.Join(loose.Overrides(), "; "); got != "Checkov:CKV_1 is set to info; scanner errors are lowered from review to info; scanner suppressions are honored; max_deletes is raised from 10 to 500" {
		t.Errorf("overrides = %q", got)
	}
	// Naming a rule's default severity must not turn its own notices into blockers.
	same, _ := ParsePolicy("p", []byte("gate:\n  rules:\n    SW002: { severity: review }\n"))
	if r := Evaluate(plan(change("aws_db_instance", "aws_db_instance.r", create, nil, m{"backup_retention_period": 0.0, "storage_encrypted": true})), "", same, Approval{}); r.Decision != Allow || !r.Findings[0].Notice {
		t.Errorf("a notice should stay a notice under a policy that names the default: %+v", r)
	}
	forgot := `{"format_version":"1.2","terraform_version":"1.9.0","planned_values":{"root_module":{}},"resource_changes":[{"address":"aws_security_group_rule.x","type":"aws_security_group_rule","name":"x","mode":"managed","change":{"actions":["create","forget"],"before":null,"after":{"type":"ingress","from_port":22,"to_port":22,"protocol":"tcp","cidr_blocks":["0.0.0.0/0"]}}}]}`
	if p, sha, err := ParsePlan("p.json", []byte(forgot)); err != nil || Evaluate(p, sha, DefaultPolicy(), Approval{}).Decision != Denied {
		t.Errorf("a create that also forgets the old object is still a create: %v", err)
	}
	pol, err := ParsePolicy("p", []byte("gate:\n  rules:\n    SW005: { severity: info }\n    SW006: { enabled: false }\n    SW008: { severity: review }\n"))
	if err != nil {
		t.Fatal(err)
	}
	res := Evaluate(plan(
		change("aws_db_instance", "aws_db_instance.p", create, nil, m{"publicly_accessible": true, "storage_encrypted": false}),
		change("aws_iam_user", "aws_iam_user.bot", create, nil, m{}),
		change("aws_vpc", "aws_vpc.main", create, nil, m{}),
	), "", pol, Approval{})
	if res.Decision != Allow {
		t.Fatalf("decision = %s", res.Decision)
	}
	if got := strings.Join(res.Overrides, "; "); got != "SW005 is lowered from deny to info; SW006 is switched off" {
		t.Errorf("overrides = %q", got)
	}
	if got := strings.Join(res.Unchecked, ","); got != "aws_iam_user,aws_vpc" {
		t.Errorf("unchecked = %q", got)
	}
	for _, out := range []string{Text(res), Markdown(res)} {
		for _, want := range []string{"SW005 is lowered from deny to info", "SW006 is switched off", "aws_iam_user, aws_vpc"} {
			if !strings.Contains(out, want) {
				t.Errorf("the report should say %q:\n%s", want, out)
			}
		}
	}
	if _, err := ParsePolicy("p", []byte("gate:\n  max_deletes: 0\n")); err == nil {
		t.Error("max_deletes 0 should be refused, not read as the default")
	}
}

func TestReportKeepsPlanTextOnOneLine(t *testing.T) {
	res := Evaluate(plan(change("aws_security_group_rule", "aws_security_group_rule.x[\"a\n::error::pwned\"]", create, nil,
		m{"type": "ingress", "from_port": 22.0, "to_port": 22.0, "protocol": "tcp", "cidr_blocks": l{"0.0.0.0/0"}})), "", DefaultPolicy(), Approval{})
	for _, line := range strings.Split(Text(res), "\n") {
		if strings.HasPrefix(line, "::") {
			t.Errorf("a plan address started a log line of its own: %q", line)
		}
	}
	res.ApprovedBy = "x](https://evil.example) @someone"
	if md := Markdown(res); !strings.Contains(md, "approved by `x](https://evil.example) @someone`") {
		t.Errorf("the approver name should sit in a code span, where it can't make a link or a mention:\n%s", md)
	}
}

func TestSARIFThatDidNotFinishIsRefused(t *testing.T) {
	for name, body := range map[string]string{
		"crashed":    `{"runs":[{"tool":{"driver":{"name":"Checkov"}},"invocations":[{"executionSuccessful":false}],"results":[]}]}`,
		"no results": `{"runs":[{"tool":{"driver":{"name":"Checkov"}}}]}`,
	} {
		if _, _, err := LoadSARIF(write(t, body), DefaultPolicy()); err == nil {
			t.Errorf("%s: the scan should be refused", name)
		}
	}
	found, _, err := LoadSARIF(write(t, `{"runs":[{"tool":{"driver":{"name":"Checkov"}},"results":[{"ruleId":"CKV_1","level":"ERROR","message":{"text":"x"}}]}]}`), DefaultPolicy())
	if err != nil || len(found) != 1 || found[0].Severity != Review {
		t.Errorf("an upper-case level should still count as an error: %+v %v", found, err)
	}
}
