package gate

import (
	"fmt"
	"regexp"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"
)

var (
	admissionType = regexp.MustCompile(`^kubernetes_(validating_webhook_configuration|validating_admission_policy|validating_admission_policy_binding)(_v1)?$`)
	podSecurity   = map[string]int{"privileged": 0, "baseline": 1, "restricted": 2}
)

const podSecurityLabel = "pod-security.kubernetes.io/enforce"

func binauthz(m map[string]interface{}) bool {
	b := first(m, "binary_authorization")
	on, _ := boolAttr(b, "enabled")
	return on || str(b["evaluation_mode"]) == "PROJECT_SINGLETON_POLICY_ENFORCE"
}

func safeguardOff(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		a := rc.Change.Actions
		add := func(msg string) {
			out = append(out, Finding{Rule: "SW014", Severity: Review, Address: rc.Address, Action: actionName(a), Message: msg})
		}
		if a.Delete() {
			switch {
			case k8sType(rc.Type, "network_policy"):
				add("This deletes a NetworkPolicy, so the pods it selected accept the traffic it was blocking.")
			case admissionType.MatchString(rc.Type):
				add("This deletes an admission check, so what it rejected is let into the cluster.")
			}
			return
		}
		if !a.Update() && !a.Replace() {
			return
		}
		au := obj(rc.Change.AfterUnknown)
		off := func(why, key string, path ...string) {
			name := strings.Join(append(path, key), ".")
			switch gone, unk := turnedOff(rc, before, after, key, path...); {
			case gone:
				add(fmt.Sprintf("%s goes from true to false, so %s.", name, why))
			case unk:
				out = append(out, unknownFinding("SW014", rc, "Whether "+name+" stays on"))
			}
		}
		switch {
		case rc.Type == "google_container_cluster":
			if binauthz(before) && !binauthz(after) && !unknown(rc, "binary_authorization") {
				add("Binary Authorization is turned off, so the cluster runs images that were not approved.")
			}
			// Dataplane V2 enforces network policy itself.
			if str(after["datapath_provider"]) != "ADVANCED_DATAPATH" {
				off("NetworkPolicy objects in the cluster are no longer enforced", "enabled", "network_policy")
			}
			if str(first(before, "workload_identity_config")["workload_pool"]) != "" && str(first(after, "workload_identity_config")["workload_pool"]) == "" &&
				!unknownAt(au, "workload_pool", "workload_identity_config") && !unknown(rc, "workload_identity_config") {
				add("Workload Identity is removed, so pods fall back to the node's service account.")
			}
			off("nodes no longer prove their identity at boot", "enable_shielded_nodes")
		case rc.Type == "azurerm_kubernetes_cluster":
			off("Kubernetes roles are no longer enforced in the cluster", "role_based_access_control_enabled")
			off("the cluster's policy checks stop", "azure_policy_enabled")
			off("pods can no longer take an Entra ID identity of their own", "workload_identity_enabled")
			off("the cluster's shared admin credentials work again, outside Entra ID", "local_account_disabled")
		case k8sType(rc.Type, "namespace"):
			level := func(m map[string]interface{}) string {
				return str(obj(first(m, "metadata")["labels"])[podSecurityLabel])
			}
			was, now := level(before), level(after)
			if podSecurity[was] > podSecurity[now] && !unknownAt(au, "labels", "metadata") {
				if now == "" {
					now = "none"
				}
				add(fmt.Sprintf("The pod security level enforced in this namespace drops from %s to %s, so pods it used to reject are admitted.", was, now))
			}
		}
	})
	return out
}
