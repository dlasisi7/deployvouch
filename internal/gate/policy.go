package gate

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Policy is the `gate:` section of deployvouch.yaml.
type Policy struct {
	MaxDeletes int                   `yaml:"max_deletes"`
	Rules      map[string]RuleConfig `yaml:"rules"`
	Waivers    []Waiver              `yaml:"waivers"`
	// External sets how findings from other scanners count. Errors need a review by default.
	External External `yaml:"external"`
}

type RuleConfig struct {
	Enabled  *bool    `yaml:"enabled"`
	Severity Severity `yaml:"severity"`
}

// Waiver lets a reviewed exception through, and records why in every receipt.
type Waiver struct {
	Rule    string `yaml:"rule"`
	Address string `yaml:"address"`
	Reason  string `yaml:"reason"`
	re      *regexp.Regexp
}

func DefaultPolicy() Policy { return Policy{MaxDeletes: 10} }

// LoadPolicy reads deployvouch.yaml. A missing file means the defaults.
func LoadPolicy(path string) (Policy, error) {
	pol := DefaultPolicy()
	if path == "" {
		return pol, nil
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return pol, nil
	}
	if err != nil {
		return pol, err
	}
	return ParsePolicy(path, raw)
}

// LoadPolicyAt reads the policy as it is on a git ref, normally the target branch, so a
// change can't waive or switch off the rules that are judging it.
func LoadPolicyAt(ref, path string) (Policy, error) {
	out, err := exec.Command("git", "show", ref+":./"+strings.TrimPrefix(filepath.ToSlash(path), "./")).CombinedOutput()
	if err != nil {
		msg := string(out)
		if strings.Contains(msg, "does not exist") || strings.Contains(msg, "exists on disk, but not in") {
			return DefaultPolicy(), nil
		}
		return DefaultPolicy(), fmt.Errorf("reading %s from %s: %s", path, ref, strings.TrimSpace(msg))
	}
	return ParsePolicy(ref+":"+path, out)
}

// ParsePolicy reads a deployvouch.yaml already in memory; name is only used in errors.
func ParsePolicy(path string, raw []byte) (Policy, error) {
	pol := DefaultPolicy()
	// Other tools may keep their own sections in the file, so only the gate section is strict.
	var top struct {
		Gate yaml.Node `yaml:"gate"`
	}
	docs := yaml.NewDecoder(bytes.NewReader(raw))
	if err := docs.Decode(&top); err != nil && err != io.EOF {
		return pol, fmt.Errorf("%s: %w", path, err)
	}
	if err := docs.Decode(new(yaml.Node)); err != io.EOF {
		return pol, fmt.Errorf("%s: expected a single policy document", path)
	}
	var keys map[string]interface{}
	yaml.Unmarshal(raw, &keys)
	if top.Gate.Kind == 0 && len(keys) > 0 {
		fmt.Fprintf(os.Stderr, "deployvouch: warning: %s has no gate: section, so the default policy applies\n", path)
	}
	if top.Gate.Kind != 0 {
		section, err := yaml.Marshal(&top.Gate)
		if err != nil {
			return pol, err
		}
		dec := yaml.NewDecoder(bytes.NewReader(section))
		dec.KnownFields(true)
		if err := dec.Decode(&pol); err != nil && err != io.EOF {
			return pol, fmt.Errorf("%s: gate: %w", path, err)
		}
	}
	if pol.MaxDeletes <= 0 {
		return pol, fmt.Errorf("%s: max_deletes must be 1 or more (1 asks for a review on any destroy); leave it out for the default of %d", path, DefaultPolicy().MaxDeletes)
	}
	known := map[string]bool{}
	for _, r := range rules {
		known[r.ID] = true
	}
	newer := regexp.MustCompile(`^SW\d{3}$`)
	for id := range pol.Rules {
		switch {
		case known[id] || strings.Contains(id, ":"):
		case newer.MatchString(id):
			// A rule from a newer release, in a policy shared with older binaries.
			fmt.Fprintf(os.Stderr, "deployvouch: warning: %s names rule %s, which this version doesn't have\n", path, id)
		default:
			return pol, fmt.Errorf("%s: unknown rule %q (rule IDs look like SW005; run `deployvouch rules` for the list)", path, id)
		}
	}
	for i, w := range pol.Waivers {
		if w.Rule != "*" && w.Rule != "" && !known[w.Rule] && !strings.Contains(w.Rule, ":") && !newer.MatchString(w.Rule) {
			return pol, fmt.Errorf("%s: waiver %d names unknown rule %q (run `deployvouch rules` for the list)", path, i+1, w.Rule)
		}
	}
	for id, rc := range pol.Rules {
		if rc.Severity != "" && rc.Severity != Info && rc.Severity != Review && rc.Severity != Deny {
			return pol, fmt.Errorf("%s: rule %s has unknown severity %q (use info, review or deny)", path, id, rc.Severity)
		}
	}
	for _, sev := range []Severity{pol.External.Error, pol.External.Warning, pol.External.Note} {
		if sev != "" && sev != Info && sev != Review && sev != Deny {
			return pol, fmt.Errorf("%s: external has unknown severity %q (use info, review or deny)", path, sev)
		}
	}
	for i, w := range pol.Waivers {
		if w.Rule == "" || w.Address == "" || strings.TrimSpace(w.Reason) == "" {
			return pol, fmt.Errorf("%s: waiver %d needs rule, address and a reason", path, i+1)
		}
		if w.Rule == "*" && strings.Contains(w.Address, "*") {
			return pol, fmt.Errorf("%s: waiver %d waives every rule with a wildcard address; name the rule, or the exact resource", path, i+1)
		}
		pol.Waivers[i].re = globToRegexp(w.Address)
	}
	return pol, nil
}

func (p Policy) enabled(rule string) bool {
	rc, ok := p.Rules[rule]
	return !ok || rc.Enabled == nil || *rc.Enabled
}

func (p Policy) severity(rule string) (Severity, bool) {
	rc, ok := p.Rules[rule]
	if !ok || rc.Severity == "" {
		return "", false
	}
	return rc.Severity, true
}

// Overrides lists everything in the policy that makes the gate less strict than its defaults,
// so a result shows it and a change can't loosen the rules judging it unseen.
func (p Policy) Overrides() []string {
	var out []string
	ids := make([]string, 0, len(p.Rules))
	for id := range p.Rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		def, builtin := defaultSeverity[id]
		switch s, tuned := p.severity(id); {
		case !p.enabled(id):
			out = append(out, id+" is switched off")
		case tuned && builtin && rank[s] < rank[def]:
			out = append(out, fmt.Sprintf("%s is lowered from %s to %s", id, def, s))
		case tuned && !builtin && s == Info:
			out = append(out, id+" is set to info")
		}
	}
	if p.External.Error == Info {
		out = append(out, "scanner errors are lowered from review to info")
	}
	if p.External.HonorSuppressions {
		out = append(out, "scanner suppressions are honored")
	}
	if def := DefaultPolicy().MaxDeletes; p.MaxDeletes > def {
		out = append(out, fmt.Sprintf("max_deletes is raised from %d to %d", def, p.MaxDeletes))
	}
	return out
}

func (p Policy) waiver(rule, address string) (string, bool) {
	for _, w := range p.Waivers {
		re := w.re
		if re == nil {
			re = globToRegexp(w.Address)
		}
		if (w.Rule == rule || w.Rule == "*") && re.MatchString(address) {
			return w.Reason, true
		}
	}
	return "", false
}

// Terraform addresses contain brackets and quotes, so only `*` is special here.
func globToRegexp(glob string) *regexp.Regexp {
	parts := strings.Split(glob, "*")
	for i := range parts {
		parts[i] = regexp.QuoteMeta(parts[i])
	}
	return regexp.MustCompile("^" + strings.Join(parts, ".*") + "$")
}
