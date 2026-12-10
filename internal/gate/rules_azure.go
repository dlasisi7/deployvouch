package gate

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"
)

func init() {
	for k, v := range map[string]string{
		"azurerm_resource_group":                      "a resource group (and everything in it)",
		"azurerm_kubernetes_cluster":                  "an AKS cluster",
		"azurerm_cosmosdb_account":                    "a Cosmos DB account",
		"azurerm_cosmosdb_sql_database":               "a Cosmos DB database",
		"azurerm_cosmosdb_sql_container":              "a Cosmos DB container",
		"azurerm_cosmosdb_mongo_database":             "a Cosmos DB database",
		"azurerm_key_vault":                           "a key vault (and the keys and secrets in it)",
		"azurerm_key_vault_key":                       "a Key Vault key (data encrypted with it becomes unreadable)",
		"azurerm_key_vault_secret":                    "a Key Vault secret",
		"azurerm_mssql_server":                        "an Azure SQL server (and its databases)",
		"azurerm_mssql_managed_instance":              "an Azure SQL managed instance",
		"azurerm_postgresql_flexible_server_database": "an Azure PostgreSQL database",
		"azurerm_mysql_flexible_server":               "an Azure MySQL server",
		"azurerm_mysql_flexible_database":             "an Azure MySQL database",
		"azurerm_postgresql_server":                   "an Azure PostgreSQL server",
		"azurerm_mysql_server":                        "an Azure MySQL server",
		"azurerm_mariadb_server":                      "an Azure MariaDB server",
		"azurerm_redis_cache":                         "an Azure Redis cache",
		"azurerm_managed_disk":                        "a managed disk",
		"azurerm_storage_container":                   "a storage container (and the blobs in it)",
		"azurerm_storage_share":                       "a file share",
		"azurerm_recovery_services_vault":             "a Recovery Services vault (the backups)",
		"azurerm_data_protection_backup_vault":        "a backup vault",
		"azurerm_container_registry":                  "a container registry (and the images in it)",
		"azurerm_log_analytics_workspace":             "a Log Analytics workspace (and its logs)",
		"azurerm_eventhub_namespace":                  "an Event Hubs namespace",
		"azurerm_servicebus_namespace":                "a Service Bus namespace (unread messages are lost)",
		"azurerm_dns_zone":                            "a DNS zone",
	} {
		stateful[k] = v
	}
}

var (
	azureFirewallRule = regexp.MustCompile(`^azurerm_(mssql|sql|postgresql|postgresql_flexible_server|mysql|mysql_flexible_server|mariadb|synapse|redis)_firewall_rule$`)
	azureWideScope    = regexp.MustCompile(`(?i)^(/|/subscriptions/[^/]+/?|/providers/microsoft\.management/managementgroups/[^/]+/?)$`)
	// Built-in role ids, for assignments that name the role by id.
	azureRoleIDs = map[string]string{
		"8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
		"b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
		"18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator",
	}
)

// azureRule reads one network security rule, standalone or inline in a group.
func azureRule(r map[string]interface{}) []ingress {
	if !strings.EqualFold(str(r["direction"]), "Inbound") || !strings.EqualFold(str(r["access"]), "Allow") {
		return nil
	}
	proto := strings.ToLower(str(r["protocol"]))
	if proto == "icmp" || proto == "ah" || proto == "esp" {
		return nil
	}
	var sources, cidrs []string
	for _, s := range append(strList(r["source_address_prefixes"]), strList(r["source_address_prefix"])...) {
		switch strings.ToLower(s) {
		case "*", "any":
			sources = append(sources, azureAny)
		case "internet":
			sources = append(sources, azureInternet)
		default:
			cidrs = append(cidrs, s)
		}
	}
	sources = append(sources, wideRanges(cidrs)...)
	var res []ingress
	for _, c := range sources {
		for _, p := range append(strList(r["destination_port_ranges"]), strList(r["destination_port_range"])...) {
			if p = strings.TrimSpace(p); p == "*" {
				res = append(res, ingress{cidr: c, from: 0, to: 65535, proto: proto, allProto: proto == "*"})
				continue
			}
			g := portRange.FindStringSubmatch(p)
			if g == nil {
				continue
			}
			from, _ := strconv.Atoi(g[1])
			to := from
			if g[2] != "" {
				to, _ = strconv.Atoi(g[2])
			}
			res = append(res, ingress{cidr: c, from: from, to: to, proto: proto})
		}
	}
	return res
}

func azureProtection(rc *tfjson.ResourceChange, before, after map[string]interface{}, add func(string)) {
	if rc.Type != "azurerm_storage_account" {
		return
	}
	au := obj(rc.Change.AfterUnknown)
	was, now := first(before, "blob_properties"), first(after, "blob_properties")
	if on, _ := boolAttr(was, "versioning_enabled"); on {
		if still, _ := boolAttr(now, "versioning_enabled"); !still && !unknownAt(au, "versioning_enabled", "blob_properties") {
			add("Blob versioning is turned off, so overwritten and deleted blobs can no longer be recovered.")
		}
	}
	if len(objList(was["delete_retention_policy"])) > 0 && len(objList(now["delete_retention_policy"])) == 0 && !unknownAt(au, "delete_retention_policy", "blob_properties") {
		add("Blob soft delete is removed (delete_retention_policy), so a deleted blob is gone at once.")
	}
}

// azurePublic covers the Azure settings that put something on the internet. orig is the object
// before the change even when it is being replaced.
func azurePublic(rc *tfjson.ResourceChange, orig, before, after map[string]interface{}, add func(Severity, string), unk func(string)) {
	if !strings.HasPrefix(rc.Type, "azurerm_") {
		return
	}
	switch {
	case azureFirewallRule.MatchString(rc.Type):
		sk, ek := "start_ip_address", "end_ip_address"
		if rc.Type == "azurerm_redis_firewall_rule" {
			sk, ek = "start_ip", "end_ip"
		}
		if unknown(rc, sk, ek) {
			unk("The address range this firewall rule allows")
			return
		}
		s, e := str(after[sk]), str(after[ek])
		if s == str(before[sk]) && e == str(before[ek]) {
			return
		}
		from, err1 := netip.ParseAddr(s)
		to, err2 := netip.ParseAddr(e)
		if err1 != nil || err2 != nil || !from.Is4() || !to.Is4() {
			return
		}
		lo, hi := from.As4(), to.As4()
		span := uint64(binary.BigEndian.Uint32(hi[:])) - uint64(binary.BigEndian.Uint32(lo[:])) + 1
		switch {
		case s == "0.0.0.0" && e == "0.0.0.0":
			add(Review, "Allows every Azure service to connect (0.0.0.0 to 0.0.0.0), which includes other customers' resources in Azure, not only yours.")
		case binary.BigEndian.Uint32(hi[:]) < binary.BigEndian.Uint32(lo[:]):
		case span == 1<<32:
			add(Deny, fmt.Sprintf("Allows %s to %s, so it accepts connections from the whole internet.", s, e))
		case span > 1<<24:
			add(Deny, fmt.Sprintf("Allows %s to %s, so it accepts connections from a large part of the internet.", s, e))
		}
	case rc.Type == "azurerm_storage_container":
		if unknown(rc, "container_access_type") {
			unk("Whether the container is public")
		}
		if t := str(after["container_access_type"]); (t == "blob" || t == "container") && t != str(before["container_access_type"]) {
			add(Deny, fmt.Sprintf("container_access_type is %s, so anyone on the internet can read the blobs in it.", t))
		}
	case rc.Type == "azurerm_kubernetes_cluster":
		if was, _ := boolAttr(orig, "private_cluster_enabled"); was {
			if now, _ := boolAttr(after, "private_cluster_enabled"); !now && !unknown(rc, "private_cluster_enabled") {
				add(Review, "private_cluster_enabled goes from true to false, so the Kubernetes API endpoint gets a public address.")
			}
		}
		au := obj(rc.Change.AfterUnknown)
		was, now := strList(first(orig, "api_server_access_profile")["authorized_ip_ranges"]), strList(first(after, "api_server_access_profile")["authorized_ip_ranges"])
		if unknownAt(au, "authorized_ip_ranges", "api_server_access_profile") {
			unk("Which networks can reach the Kubernetes API endpoint")
		} else if len(was) > 0 && len(now) == 0 {
			add(Review, "authorized_ip_ranges is emptied, so the Kubernetes API endpoint is no longer limited to the listed networks.")
		}
		for _, c := range now {
			if size, wide := wideRange(c); wide && !contains(strList(first(before, "api_server_access_profile")["authorized_ip_ranges"]), c) {
				add(Review, fmt.Sprintf("The Kubernetes API endpoint is open to %s, which is %s.", c, size))
			}
		}
	case rc.Type == "azurerm_cosmosdb_account":
		if unknown(rc, "ip_range_filter") {
			unk("Which addresses the Cosmos DB firewall allows")
		}
		// Provider 3.x holds the ranges as one comma-separated string.
		ranges := func(m map[string]interface{}) []string {
			var out []string
			for _, s := range strList(m["ip_range_filter"]) {
				for _, c := range strings.Split(s, ",") {
					out = append(out, strings.TrimSpace(c))
				}
			}
			return out
		}
		was := ranges(before)
		for _, c := range ranges(after) {
			if contains(was, c) {
				continue
			}
			if size, wide := wideRange(c); wide {
				add(Deny, fmt.Sprintf("ip_range_filter allows %s, so the account accepts connections from %s.", c, size))
			} else if c == "0.0.0.0" {
				add(Review, "ip_range_filter allows 0.0.0.0, which lets every Azure service connect. That includes other customers' resources in Azure, not only yours.")
			}
		}
	}
	if was, ok := boolAttr(orig, "public_network_access_enabled"); ok && !was {
		if now, _ := boolAttr(after, "public_network_access_enabled"); now {
			add(Review, "public_network_access_enabled goes from false to true, so it can be reached from the internet.")
		}
	}
	if was, ok := boolAttr(orig, "allow_nested_items_to_be_public"); ok && !was {
		if now, _ := boolAttr(after, "allow_nested_items_to_be_public"); now {
			add(Review, "allow_nested_items_to_be_public goes from false to true, so containers in this account can be made public.")
		}
	}
	for _, block := range []string{"network_acls", "network_rules"} {
		if strings.EqualFold(str(first(orig, block)["default_action"]), "Deny") && strings.EqualFold(str(first(after, block)["default_action"]), "Allow") {
			add(Review, block+".default_action goes from Deny to Allow, so every network can reach it, not only the listed ones.")
		}
	}
}

// azureBroad covers role assignments that hand out control of a subscription or more.
func azureBroad(rc *tfjson.ResourceChange, before, after map[string]interface{}, add func(Severity, string), unk func(string)) {
	if rc.Type != "azurerm_role_assignment" {
		return
	}
	same := true
	for _, k := range []string{"role_definition_name", "role_definition_id", "scope", "principal_id"} {
		same = same && before != nil && str(before[k]) == str(after[k])
	}
	if same {
		return
	}
	role := str(after["role_definition_name"])
	if id := strings.ToLower(str(after["role_definition_id"])); role == "" && id != "" {
		role = azureRoleIDs[id[strings.LastIndex(id, "/")+1:]]
	}
	if role == "" && str(after["role_definition_id"]) == "" && unknown(rc, "role_definition_name", "role_definition_id") {
		unk("The role being assigned")
		return
	}
	scope := str(after["scope"])
	wide := azureWideScope.MatchString(scope)
	where := "on " + scope
	switch {
	case scope == "":
		where = "on a scope that is not known until apply"
	case wide:
		where = "on the whole of " + scope
	}
	switch role {
	case "Owner":
		if wide {
			add(Deny, fmt.Sprintf("Assigns Owner %s, which is full control including who else has access.", where))
		} else {
			add(Review, fmt.Sprintf("Assigns Owner %s, which is full control of it including who else has access.", where))
		}
	case "User Access Administrator", "Role Based Access Control Administrator":
		add(Review, fmt.Sprintf("Assigns %s %s, which the holder can use to give themselves any role there.", role, where))
	case "Contributor":
		if wide {
			add(Review, fmt.Sprintf("Assigns Contributor %s, which can change almost every resource in it.", where))
		} else if scope == "" {
			unk("Where Contributor is assigned")
		}
	}
}
