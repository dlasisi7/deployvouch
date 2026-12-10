package gate

import (
	"fmt"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"
)

type served struct{ what, loss string }

// Things that hold no data but that traffic or workloads depend on.
var serving = map[string]served{}

func init() {
	lb := "What is served through it goes offline, and its address or DNS name does not come back."
	vm := "What runs on it stops, and disks that are deleted with it are lost."
	group := "Every instance in it is terminated."
	nodes := "Its nodes are removed and the pods on them are evicted."
	dns := "The name stops resolving until a new record is in place."
	ip := "The address is released and cannot be got back."
	app := "Everything that calls it starts failing."
	nat := "Private networks routed through it lose their way out to the internet."
	for what, s := range map[string]struct {
		loss  string
		types []string
	}{
		"a load balancer":           {lb, []string{"aws_lb", "aws_alb", "aws_elb", "azurerm_lb", "azurerm_application_gateway"}},
		"a load balancer listener":  {"The port it served stops answering.", []string{"aws_lb_listener", "aws_alb_listener"}},
		"a load balancer front end": {lb, []string{"google_compute_forwarding_rule", "google_compute_global_forwarding_rule"}},
		"a virtual machine":         {vm, []string{"aws_instance", "google_compute_instance", "azurerm_linux_virtual_machine", "azurerm_windows_virtual_machine", "azurerm_virtual_machine"}},
		"a group of virtual machines": {group, []string{"aws_autoscaling_group", "google_compute_instance_group_manager", "google_compute_region_instance_group_manager",
			"azurerm_linux_virtual_machine_scale_set", "azurerm_windows_virtual_machine_scale_set"}},
		"a cluster node group": {nodes, []string{"aws_eks_node_group", "google_container_node_pool", "azurerm_kubernetes_cluster_node_pool"}},
		"a DNS record": {dns, []string{"aws_route53_record", "google_dns_record_set", "azurerm_dns_a_record", "azurerm_dns_aaaa_record", "azurerm_dns_cname_record",
			"azurerm_private_dns_a_record", "azurerm_private_dns_cname_record", "cloudflare_record", "cloudflare_dns_record", "digitalocean_record"}},
		"a reserved IP address": {ip, []string{"aws_eip", "google_compute_address", "google_compute_global_address", "azurerm_public_ip"}},
		"an API gateway":        {"Its endpoint stops answering, and its URL does not come back.", []string{"aws_api_gateway_rest_api", "aws_apigatewayv2_api"}},
		"a running service": {app, []string{"aws_ecs_service", "aws_lambda_function", "google_cloud_run_service", "google_cloud_run_v2_service",
			"google_cloudfunctions_function", "google_cloudfunctions2_function", "azurerm_linux_web_app", "azurerm_windows_web_app",
			"azurerm_linux_function_app", "azurerm_windows_function_app", "azurerm_container_app"}},
		"a NAT gateway": {nat, []string{"aws_nat_gateway", "google_compute_router_nat", "azurerm_nat_gateway"}},
	} {
		for _, t := range s.types {
			serving[t] = served{what, s.loss}
		}
	}
	for base, s := range map[string]served{
		"deployment": {"a Kubernetes Deployment", "Its pods are deleted."},
		"daemon_set": {"a Kubernetes DaemonSet", "Its pods are deleted from every node."},
		"service":    {"a Kubernetes Service", "Whatever reaches the pods through it stops getting there, and a load balancer it owned gives up its address."},
		"ingress":    {"a Kubernetes Ingress", "The hosts it published stop routing to the service."},
	} {
		serving["kubernetes_"+base], serving["kubernetes_"+base+"_v1"] = s, s
	}
}

type count struct {
	key  string
	path []string
}

// Settings that say how many copies run.
var counts = map[string][]count{
	"kubernetes_deployment":                {{"replicas", []string{"spec"}}},
	"kubernetes_deployment_v1":             {{"replicas", []string{"spec"}}},
	"aws_autoscaling_group":                {{"max_size", nil}, {"desired_capacity", nil}},
	"aws_ecs_service":                      {{"desired_count", nil}},
	"aws_eks_node_group":                   {{"desired_size", []string{"scaling_config"}}},
	"google_container_node_pool":           {{"node_count", nil}},
	"azurerm_kubernetes_cluster_node_pool": {{"node_count", nil}},
}

func servingDown(p *tfjson.Plan, _ Policy) []Finding {
	var out []Finding
	managed(p, func(rc *tfjson.ResourceChange, before, after map[string]interface{}) {
		a := rc.Change.Actions
		add := func(msg string) {
			out = append(out, Finding{Rule: "SW012", Severity: Review, Address: rc.Address, Action: actionName(a), Message: msg})
		}
		if s, ok := serving[rc.Type]; ok && (a.Delete() || a.Replace()) {
			verb := "destroys"
			if a.Replace() {
				verb = "replaces (destroys and recreates)"
			}
			add(fmt.Sprintf("This %s %s. %s", verb, s.what, s.loss))
			return
		}
		if !a.Update() {
			return
		}
		for _, c := range counts[rc.Type] {
			was, _ := numAttr(first(before, c.path...), c.key)
			if now, ok := numAttr(first(after, c.path...), c.key); ok && now == 0 && was > 0 {
				add(fmt.Sprintf("%s goes from %g to 0, so nothing is left running.", strings.Join(append(c.path, c.key), "."), was))
			}
		}
	})
	return out
}
