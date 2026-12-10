package gate

import (
	"fmt"
	"testing"

	tfjson "github.com/hashicorp/terraform-json"
)

func refTo(refs ...string) *tfjson.Expression {
	return &tfjson.Expression{ExpressionData: &tfjson.ExpressionData{References: refs}}
}

func dataDoc(name string, after, unknown m) *tfjson.ResourceChange {
	return &tfjson.ResourceChange{Address: "data.aws_iam_policy_document." + name, Mode: tfjson.DataResourceMode, Type: "aws_iam_policy_document", Name: name,
		Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionRead}, After: after, AfterUnknown: unknown}}
}

func late(typ, name, attr string) *tfjson.ResourceChange {
	rc := withUnknown(change(typ, typ+"."+name, create, nil, m{}), m{attr: true})
	rc.Name = name
	return rc
}

// A policy that is not known until apply is read from the data source it is written with.
func TestUnknownPolicyReadFromItsSource(t *testing.T) {
	stmt := func(principals l, actions, resources l, cond l) m {
		return m{"statement": l{m{"effect": "Allow", "actions": actions, "resources": resources, "principals": principals, "condition": cond, "not_principals": l{}}}}
	}
	web := l{m{"type": "Federated", "identifiers": l{nil}}}
	p := plan(
		dataDoc("trust", stmt(web, l{"sts:AssumeRoleWithWebIdentity"}, nil, l{m{"test": "StringEquals", "variable": "oidc:sub", "values": l{"system:serviceaccount:app:api"}}}), m{"json": true}),
		late("aws_iam_role", "scoped", "assume_role_policy"),
		dataDoc("anyone", stmt(l{m{"type": "*", "identifiers": l{"*"}}}, l{"s3:GetObject"}, l{nil}, l{}), m{"json": true}),
		late("aws_s3_bucket_policy", "open", "policy"),
		dataDoc("admin", stmt(l{}, l{"*"}, l{"*"}, l{}), m{"json": true}),
		late("aws_iam_role_policy", "admin", "policy"),
		dataDoc("narrow", stmt(l{}, l{"s3:GetObject"}, l{nil}, l{}), m{"json": true}),
		late("aws_iam_role_policy", "narrow", "policy"),
		dataDoc("merged", m{"source_policy_documents": l{nil}, "statement": l{}}, m{"json": true, "source_policy_documents": l{true}}),
		late("aws_iam_role_policy", "merged", "policy"),
		dataDoc("open_web", stmt(web, l{"sts:AssumeRoleWithWebIdentity"}, nil, l{}), m{"json": true}),
		late("aws_iam_role", "every_repo", "assume_role_policy"),
		dataDoc("late_actions", m{"statement": l{m{"effect": "Allow", "actions": nil, "resources": l{"*"}}}}, m{"json": true, "statement": l{m{"actions": true}}}),
		late("aws_iam_role_policy", "late_actions", "policy"),
		dataDoc("one", stmt(l{}, l{"s3:GetObject"}, l{"*"}, l{}), m{"json": true}),
		dataDoc("two", stmt(l{}, l{"s3:PutObject"}, l{"*"}, l{}), m{"json": true}),
		late("aws_iam_role_policy", "joined", "policy"),
		withUnknown(func() *tfjson.ResourceChange {
			rc := change("aws_s3_bucket_policy", "aws_s3_bucket_policy.was_open", update,
				m{"policy": doc(m{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::site/*"})}, m{})
			rc.Name = "was_open"
			return rc
		}(), m{"policy": true}),
		dataDoc("late_who", stmt(l{m{"type": "AWS"}}, l{"sts:AssumeRole"}, nil, l{}), m{"json": true, "statement": l{m{"principals": l{m{"identifiers": true}}}}}),
		late("aws_iam_role", "late_who", "assume_role_policy"),
		dataDoc("late_claim", stmt(web, l{"sts:AssumeRoleWithWebIdentity"}, nil, l{m{"test": "StringEquals", "values": l{"system:serviceaccount:app:api"}}}), m{"json": true}),
		late("aws_iam_role", "late_claim", "assume_role_policy"),
		dataDoc("late_variable", stmt(l{m{"type": "*", "identifiers": l{"*"}}}, l{"s3:GetObject"}, l{"*"}, l{m{"test": "Bool", "values": l{"true"}}}), m{"json": true}),
		late("aws_s3_bucket_policy", "late_variable", "policy"),
		late("aws_iam_role_policy", "inline", "policy"),
		late("aws_iam_role_policy", "nosource", "policy"),
		late("aws_iam_role_policy_attachment", "own", "policy_arn"),
		late("aws_iam_role_policy_attachment", "passed_in", "policy_arn"),
	)
	res := func(typ, name, attr string, refs ...string) *tfjson.ConfigResource {
		return &tfjson.ConfigResource{Mode: tfjson.ManagedResourceMode, Type: typ, Name: name, Expressions: map[string]*tfjson.Expression{attr: refTo(refs...)}}
	}
	doc := func(n string) []string {
		return []string{"data.aws_iam_policy_document." + n + ".json", "data.aws_iam_policy_document." + n}
	}
	p.Config = &tfjson.Config{RootModule: &tfjson.ConfigModule{Resources: []*tfjson.ConfigResource{
		res("aws_iam_role", "scoped", "assume_role_policy", doc("trust")...),
		res("aws_s3_bucket_policy", "open", "policy", doc("anyone")...),
		res("aws_iam_role_policy", "admin", "policy", doc("admin")...),
		res("aws_iam_role_policy", "narrow", "policy", doc("narrow")...),
		res("aws_iam_role_policy", "merged", "policy", doc("merged")...),
		res("aws_iam_role", "every_repo", "assume_role_policy", doc("open_web")...),
		res("aws_iam_role_policy", "late_actions", "policy", doc("late_actions")...),
		res("aws_iam_role_policy", "joined", "policy", append(doc("one"), doc("two")...)...),
		res("aws_s3_bucket_policy", "was_open", "policy", doc("anyone")...),
		res("aws_iam_role", "late_who", "assume_role_policy", doc("late_who")...),
		res("aws_iam_role", "late_claim", "assume_role_policy", doc("late_claim")...),
		res("aws_s3_bucket_policy", "late_variable", "policy", doc("late_variable")...),
		res("aws_iam_role_policy", "inline", "policy", "aws_s3_bucket.logs.arn", "aws_s3_bucket.logs"),
		res("aws_iam_role_policy", "nosource", "policy", doc("missing")...),
		res("aws_iam_role_policy_attachment", "own", "policy_arn", "aws_iam_policy.app.arn", "aws_iam_policy.app"),
		res("aws_iam_role_policy_attachment", "passed_in", "policy_arn", "var.policy_arn"),
	}}}
	got := rulesHit(Evaluate(p, "", DefaultPolicy(), Approval{}))
	want := map[string]Severity{
		"SW004 aws_s3_bucket_policy.open":                Deny,
		"SW004 aws_iam_role_policy.admin":                Deny,
		"SW004 aws_iam_role.every_repo":                  Review,
		"SW004 aws_iam_role_policy.late_actions":         Review,
		"SW004 aws_iam_role_policy.joined":               Review,
		"SW004 aws_iam_role.late_who":                    Review,
		"SW004 aws_s3_bucket_policy.late_variable":       Review,
		"SW004 aws_iam_role_policy.merged":               Review,
		"SW004 aws_iam_role_policy.inline":               Review,
		"SW004 aws_iam_role_policy.nosource":             Review,
		"SW004 aws_iam_role_policy_attachment.passed_in": Review,
	}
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

func TestDeploysAreNotMassDeletes(t *testing.T) {
	var deploy, teardown []*tfjson.ResourceChange
	for i := 0; i < 16; i++ {
		deploy = append(deploy, change("aws_ecs_task_definition", fmt.Sprintf("aws_ecs_task_definition.app[%d]", i), replace, m{"revision": 1.0}, m{}))
		deploy = append(deploy, change("terraform_data", fmt.Sprintf("terraform_data.guard[%d]", i), destroy, m{}, nil))
		deploy = append(deploy, change("time_offset", fmt.Sprintf("time_offset.t[%d]", i), destroy, m{}, nil))
		teardown = append(teardown, change("aws_ecs_task_definition", fmt.Sprintf("aws_ecs_task_definition.app[%d]", i), destroy, m{"revision": 1.0}, nil))
	}
	check(t, map[string]Severity{}, deploy...)
	check(t, map[string]Severity{"SW007 (whole plan)": Review}, teardown...)
}

func TestHistoryGaps(t *testing.T) {
	group := func(overrides ...string) m {
		var o l
		for _, name := range overrides {
			o = append(o, m{"name": name, "action_to_use": l{m{"count": l{m{}}}}})
		}
		return m{"name": "common", "override_action": l{m{"none": l{m{}}}},
			"statement": l{m{"managed_rule_group_statement": l{m{"name": "AWSManagedRulesCommonRuleSet", "rule_action_override": o}}}}}
	}
	rate := func(scope l) m {
		return m{"name": "rate", "action": l{m{"block": l{m{}}}}, "statement": l{m{"rate_based_statement": l{m{"limit": 2000.0, "scope_down_statement": scope}}}}}
	}
	param := func(kv ...string) m {
		var ps l
		for i := 0; i < len(kv); i += 2 {
			ps = append(ps, m{"name": kv[i], "value": kv[i+1]})
		}
		return m{"parameter": ps}
	}
	check(t, map[string]Severity{
		"SW009 aws_wafv2_web_acl.softened":              Review,
		"SW009 aws_wafv2_web_acl.narrowed":              Info,
		"SW010 aws_rds_cluster_parameter_group.dropped": Review,
		"SW010 aws_db_parameter_group.off":              Review,
		"SW010 aws_cloudtrail.renamed":                  Review,
		"SW012 aws_db_instance.single":                  Info,
		"SW010 aws_db_instance.single":                  Info,
		"SW010 aws_db_parameter_group.off_with_late":    Review,
		"SW010 aws_rds_cluster_parameter_group.swapped": Review,
		"SW010 aws_made_up_cluster.no_logs":             Review,
		"SW012 aws_ecs_service.all_at_once":             Info,
		"SW010 aws_cloudwatch_metric_alarm.muted":       Info,
		"SW010 aws_cloudwatch_metric_alarm.missing":     Info,
	},
		change("aws_wafv2_web_acl", "aws_wafv2_web_acl.softened", update, m{"rule": l{group()}}, m{"rule": l{group("SizeRestrictions_BODY")}}),
		change("aws_wafv2_web_acl", "aws_wafv2_web_acl.narrowed", update, m{"rule": l{rate(l{})}}, m{"rule": l{rate(l{m{"geo_match_statement": l{m{}}}})}}),
		change("aws_rds_cluster_parameter_group", "aws_rds_cluster_parameter_group.dropped", update, param("log_connections", "1", "max_connections", "100"), param("max_connections", "100")),
		change("aws_db_parameter_group", "aws_db_parameter_group.off", update, param("pgaudit.log", "write,ddl"), param("pgaudit.log", "none")),
		change("aws_made_up_cluster", "aws_made_up_cluster.no_logs", update, m{"enabled_cloudwatch_logs_exports": l{"postgresql"}}, m{"enabled_cloudwatch_logs_exports": l{}}),
		change("aws_ecs_service", "aws_ecs_service.all_at_once", update, m{"deployment_minimum_healthy_percent": 100.0}, m{"deployment_minimum_healthy_percent": 0.0}),
		change("aws_cloudwatch_metric_alarm", "aws_cloudwatch_metric_alarm.muted", update, m{"alarm_actions": l{"arn:aws:sns:us-east-1:111122223333:alerts"}}, m{"alarm_actions": l{}}),
		change("aws_cloudwatch_metric_alarm", "aws_cloudwatch_metric_alarm.missing", update, m{"treat_missing_data": "breaching"}, m{"treat_missing_data": "notBreaching"}),

		withUnknown(change("aws_db_parameter_group", "aws_db_parameter_group.off_with_late", update,
			m{"parameter": l{m{"name": "pgaudit.log", "value": "write,ddl"}}}, m{"parameter": l{m{"name": "pgaudit.log", "value": "none"}, m{"name": "x"}}}), m{"parameter": l{m{}, m{"value": true}}}),
		change("aws_rds_cluster_parameter_group", "aws_rds_cluster_parameter_group.swapped", replace, param("log_connections", "1"), param()),

		change("aws_cloudtrail", "aws_cloudtrail.renamed", replace, m{"name": "audit-dev"}, m{"name": "audit-prod"}),
		change("aws_db_instance", "aws_db_instance.single", update, m{"multi_az": true, "monitoring_interval": 60.0}, m{"multi_az": false, "monitoring_interval": 0.0}),

		// Quiet: the same settings unchanged, tightened, or already loose.
		change("aws_wafv2_web_acl", "aws_wafv2_web_acl.new_group", update, m{"rule": l{rate(l{})}}, m{"rule": l{rate(l{}), group("SizeRestrictions_BODY")}}),
		change("aws_wafv2_web_acl", "aws_wafv2_web_acl.same", update, m{"rule": l{group("SizeRestrictions_BODY")}, "description": "a"}, m{"rule": l{group("SizeRestrictions_BODY")}, "description": "b"}),
		change("aws_wafv2_web_acl", "aws_wafv2_web_acl.enforced", update, m{"rule": l{group("SizeRestrictions_BODY")}}, m{"rule": l{group()}}),
		change("aws_rds_cluster_parameter_group", "aws_rds_cluster_parameter_group.added", update, param(), param("log_connections", "1")),
		change("aws_db_parameter_group", "aws_db_parameter_group.wasoff", update, param("log_statement", "none"), param()),
		change("aws_made_up_cluster", "aws_made_up_cluster.fewer", update, m{"enabled_cloudwatch_logs_exports": l{"error", "slowquery"}}, m{"enabled_cloudwatch_logs_exports": l{"error"}}),
		change("aws_ecs_service", "aws_ecs_service.safer", update, m{"deployment_minimum_healthy_percent": 0.0}, m{"deployment_minimum_healthy_percent": 100.0}),
		change("aws_cloudwatch_metric_alarm", "aws_cloudwatch_metric_alarm.louder", update, m{"alarm_actions": l{}}, m{"alarm_actions": l{"arn:aws:sns:us-east-1:111122223333:alerts"}}),
	)
}
