package gate

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

type schemaBlock struct {
	Attributes map[string]struct {
		Computed bool `json:"computed"`
		Optional bool `json:"optional"`
		Required bool `json:"required"`
	} `json:"attributes"`
	BlockTypes map[string]struct {
		Block schemaBlock `json:"block"`
	} `json:"block_types"`
}

func (b schemaBlock) settings(top bool, fn func(name string, top bool)) {
	for name, a := range b.Attributes {
		if a.Optional || a.Required {
			fn(name, top)
		}
	}
	for name, bt := range b.BlockTypes {
		if !freeMaps[name] {
			bt.Block.settings(false, fn)
		}
	}
}

var policyDocKey = regexp.MustCompile(`^(policy|policy_document|policy_text|resource_policy|access_policy|access_policies|assume_role_policy|.+_policy_(document|json))$`)

// countedClass is settingClass, narrowed to the settings the by-name pass can act on for this type.
func countedClass(typ, key string, top bool) string {
	class := settingClass(key)
	switch {
	case class == "" || owned[class][typ]:
		return ""
	case class == "policy" && (!policyDocKey.MatchString(key) || owned["sharing"][typ]):
		return ""
	case key == "version" && !(top && (strings.Contains(typ, "cluster") || strings.Contains(typ, "node_pool") || strings.Contains(typ, "node_group"))):
		return ""
	case class == "protection" && top && guards[key] != "":
		return ""
	}
	return class
}

var classTitles = [][2]string{
	{"public", "Public switches"}, {"sharing", "Sharing with other accounts"}, {"policy", "Policy documents"},
	{"encryption", "Encryption at rest"}, {"range", "Inbound address ranges"}, {"transit", "Encryption in transit"},
	{"logging", "Logging switches"}, {"auth", "Sign-in settings"}, {"version", "Versions"}, {"protection", "Deletion guards and retention"},
}

// CoverageReport measures the rules against the output of `terraform providers schema -json`
// and returns the result as Markdown.
func CoverageReport(schemaJSON []byte, versions string) (string, error) {
	var s struct {
		ProviderSchemas map[string]struct {
			ResourceSchemas map[string]struct {
				Block schemaBlock `json:"block"`
			} `json:"resource_schemas"`
		} `json:"provider_schemas"`
	}
	if err := json.Unmarshal(schemaJSON, &s); err != nil {
		return "", fmt.Errorf("reading the provider schema: %w", err)
	}
	if len(s.ProviderSchemas) == 0 {
		return "", fmt.Errorf("the file has no provider_schemas, so it is not the output of terraform providers schema -json")
	}
	type count struct{ total, own, named, neither int }
	providers := make([]string, 0, len(s.ProviderSchemas))
	counts := map[string]*count{}
	byClass := map[string]int{}
	var all count
	for name, prov := range s.ProviderSchemas {
		short := name[strings.LastIndex(name, "/")+1:]
		providers = append(providers, short)
		c := &count{}
		counts[short] = c
		for typ, rs := range prov.ResourceSchemas {
			classes := map[string]bool{}
			rs.Block.settings(true, func(key string, top bool) {
				if class := countedClass(typ, key, top); class != "" {
					classes[class] = true
				}
			})
			for class := range classes {
				byClass[class]++
			}
			c.total++
			switch {
			case checked(typ):
				c.own++
			case len(classes) > 0 || holdsData(typ, nil) != "":
				c.named++
			default:
				c.neither++
			}
		}
		all.total, all.own, all.named, all.neither = all.total+c.total, all.own+c.own, all.named+c.named, all.neither+c.neither
	}
	sort.Strings(providers)

	var b strings.Builder
	b.WriteString("# What the gate reads\n\n")
	b.WriteString("This page is generated. Do not edit it by hand. To rebuild it, run `deployvouch coverage --schema schema.json`, where the file is the output of `terraform providers schema -json`.\n\n")
	if versions != "" {
		fmt.Fprintf(&b, "Measured against %s.\n\n", versions)
	}
	fmt.Fprintf(&b, "Of %d resource types, %d have a rule written for them, %d more have at least one setting the gate reads by its name, and %d have nothing the gate reads.\n\n",
		all.total, all.own, all.named, all.neither)
	b.WriteString("| Provider | Resource types | Rule written for the type | Read by setting name only | Nothing read |\n|---|---|---|---|---|\n")
	for _, p := range providers {
		c := counts[p]
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d |\n", p, c.total, c.own, c.named, c.neither)
	}
	b.WriteString("\nA type with nothing read still counts toward SW007 when it is deleted, and SW016 when it is dropped from state.\n\n")
	b.WriteString("## Settings read by name\n\nThese are read on every resource type, except where a rule written for the type already reads them.\n\n")
	b.WriteString("| Kind of setting | Rule | Resource types that have one |\n|---|---|---|\n")
	ruleOf := map[string]string{"public": "SW005", "sharing": "SW005", "policy": "SW004", "encryption": "SW006", "range": "SW003",
		"transit": "SW013", "logging": "SW010", "auth": "SW017", "version": "SW015", "protection": "SW002"}
	for _, ct := range classTitles {
		fmt.Fprintf(&b, "| %s | %s | %d |\n", ct[1], ruleOf[ct[0]], byClass[ct[0]])
	}
	b.WriteString("\nReading by name is a guess from what a setting is called. It catches a switch being turned the unsafe way. It does not know what a type-specific value means, so a rule written for the type always reads more.\n")
	return b.String(), nil
}
