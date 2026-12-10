package gate

import (
	"regexp"
	"sort"

	tfjson "github.com/hashicorp/terraform-json"
)

// checkedTypes are the types named in a rule's switch or condition instead of one of its maps.
var checkedTypes = map[string]bool{}

func init() {
	for _, t := range []string{
		"aws_security_group", "aws_default_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule",
		"aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block", "aws_s3_bucket_acl", "aws_s3_object",
		"aws_s3_bucket_object", "aws_s3_object_copy", "aws_s3_bucket_versioning", "aws_backup_vault_lock_configuration",
		"aws_lambda_function_url", "aws_ami_launch_permission", "aws_ssm_document", "aws_sagemaker_notebook_instance",
		"aws_cloudfront_distribution", "aws_wafv2_web_acl", "aws_wafv2_web_acl_association", "aws_wafregional_web_acl_association",
		"aws_config_configuration_recorder_status", "aws_cloudwatch_metric_alarm", "google_project_service", "aws_route", "github_repository", "github_branch_protection", "github_branch_protection_v3", "github_repository_ruleset",
		"github_organization_ruleset", "cloudflare_record", "cloudflare_dns_record", "azurerm_private_endpoint", "google_sql_user", "google_iam_workload_identity_pool_provider", "aws_docdb_cluster_parameter_group", "aws_neptune_cluster_parameter_group", "aws_ebs_encryption_by_default", "aws_iam_access_key",
		"google_compute_firewall", "google_compute_firewall_policy_rule", "google_compute_network_firewall_policy_rule",
		"google_compute_region_network_firewall_policy_rule", "google_storage_bucket_acl", "google_storage_default_object_acl",
		"google_storage_object_acl", "google_bigquery_dataset_access", "google_service_account_key",
		"azurerm_network_security_rule", "azurerm_network_security_group", "azurerm_storage_container", "azurerm_role_assignment",
		"azurerm_management_lock", "azurerm_storage_account", "google_compute_security_policy",
		"aws_network_acl", "aws_default_network_acl", "aws_network_acl_rule", "aws_ec2_managed_prefix_list",
		"aws_ec2_managed_prefix_list_entry", "aws_subnet", "aws_api_gateway_method", "aws_apigatewayv2_route",
		"aws_sns_topic", "aws_db_parameter_group", "aws_rds_cluster_parameter_group", "aws_redshift_parameter_group",
		"aws_api_gateway_domain_name", "google_compute_ssl_policy",
	} {
		checkedTypes[t] = true
	}
}

var checkedPatterns = []*regexp.Regexp{
	gcpIAM, gcpIAMPolicy, azureFirewallRule, workloadType, admissionType,
	regexp.MustCompile(`^kubernetes_(cluster_role_binding|role_binding|cluster_role|role|service|network_policy)(_v1)?$`),
}

func checked(typ string) bool {
	if checkedTypes[typ] {
		return true
	}
	_, a := stateful[typ]
	_, b := policyAttrs[typ]
	_, c := attachArn[typ]
	_, d := publicFlag[typ]
	_, e := auditTypes[typ]
	_, f := encryptionKeys[typ]
	_, g := serving[typ]
	_, h := identities[typ]
	if a || b || c || d || e || f || g || h || volumeTypes[typ] {
		return true
	}
	for _, re := range checkedPatterns {
		if re.MatchString(typ) {
			return true
		}
	}
	return false
}

// uncheckedTypes lists the changed resource types no rule reads. SW007 still counts their deletes.
func uncheckedTypes(p *tfjson.Plan) []string {
	seen := map[string]bool{}
	managed(p, func(rc *tfjson.ResourceChange, _, _ map[string]interface{}) {
		switch {
		case isManifest(rc.Type):
			// Still a raw manifest here means no rule reads its kind.
			doc := rawManifest(rc.Type, obj(rc.Change.After))
			if doc == nil {
				doc = rawManifest(rc.Type, obj(rc.Change.Before))
			}
			kind := str(doc["kind"])
			if kind == "" {
				kind = "kind not known"
			}
			seen[rc.Type+" ("+kind+")"] = true
		case !checked(rc.Type):
			seen[rc.Type] = true
		}
	})
	out := make([]string, 0, len(seen))
	for t := range seen {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}
