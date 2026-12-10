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
		"aws_config_configuration_recorder_status", "aws_ebs_encryption_by_default", "aws_iam_access_key",
		"google_compute_firewall", "google_compute_firewall_policy_rule", "google_compute_network_firewall_policy_rule",
		"google_compute_region_network_firewall_policy_rule", "google_storage_bucket_acl", "google_storage_default_object_acl",
		"google_storage_object_acl", "google_bigquery_dataset_access", "google_service_account_key",
		"azurerm_network_security_rule", "azurerm_network_security_group", "azurerm_storage_container", "azurerm_role_assignment",
		"azurerm_management_lock", "azurerm_storage_account", "google_compute_security_policy",
	} {
		checkedTypes[t] = true
	}
}

var checkedPatterns = []*regexp.Regexp{
	gcpIAM, gcpIAMPolicy, azureFirewallRule, workloadType,
	regexp.MustCompile(`^kubernetes_(cluster_role_binding|role_binding|cluster_role|role|service)(_v1)?$`),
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
	if a || b || c || d || e || f {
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
