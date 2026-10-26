// Package gate decides whether a Terraform plan is safe to apply.
package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"

	tfjson "github.com/hashicorp/terraform-json"
)

type Severity string

const (
	Info   Severity = "info"
	Review Severity = "review"
	Deny   Severity = "deny"
)

var rank = map[Severity]int{Info: 0, Review: 1, Deny: 2}

type Decision string

const (
	Allow       Decision = "allow"
	NeedsReview Decision = "review"
	Denied      Decision = "deny"
)

type Finding struct {
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	Address  string   `json:"address"`
	Action   string   `json:"action"`
	Message  string   `json:"message"`
	Waived   bool     `json:"waived,omitempty"`
	Reason   string   `json:"waiver_reason,omitempty"`
}

type Result struct {
	PlanSHA256 string    `json:"plan_sha256"`
	Changes    Summary   `json:"changes"`
	Findings   []Finding `json:"findings"`
	Decision   Decision  `json:"decision"`
	ApprovedBy string    `json:"approved_by,omitempty"`
}

type Summary struct {
	Create  int `json:"create"`
	Update  int `json:"update"`
	Delete  int `json:"delete"`
	Replace int `json:"replace"`
}

// LoadPlan reads the output of `terraform show -json <planfile>`.
func LoadPlan(path string) (*tfjson.Plan, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	var p tfjson.Plan
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, "", fmt.Errorf("%s is not a Terraform JSON plan (run `terraform show -json tfplan`): %w", path, err)
	}
	if p.ResourceChanges == nil && p.FormatVersion == "" {
		return nil, "", fmt.Errorf("%s has no format_version or resource_changes; is it a JSON plan?", path)
	}
	sum := sha256.Sum256(raw)
	return &p, hex.EncodeToString(sum[:]), nil
}

// Evaluate runs every enabled rule, applies waivers and severity overrides, and decides.
// A review decision becomes allow when approvedBy is set; a deny never does, because
// the only way past a deny is a waiver committed to the policy file.
func Evaluate(p *tfjson.Plan, planSHA string, pol Policy, approvedBy string) Result {
	res := Result{PlanSHA256: planSHA, Findings: []Finding{}}
	for _, rc := range p.ResourceChanges {
		if rc.Change == nil || rc.Mode != tfjson.ManagedResourceMode {
			continue
		}
		a := rc.Change.Actions
		switch {
		case a.Replace():
			res.Changes.Replace++
		case a.Delete():
			res.Changes.Delete++
		case a.Create():
			res.Changes.Create++
		case a.Update():
			res.Changes.Update++
		}
	}

	var found []Finding
	for _, r := range rules {
		if !pol.enabled(r.ID) {
			continue
		}
		found = append(found, r.Check(p, pol)...)
	}

	worst := Info
	for _, f := range found {
		if s, ok := pol.severity(f.Rule); ok {
			f.Severity = s
		}
		if reason, ok := pol.waiver(f.Rule, f.Address); ok {
			f.Waived, f.Reason = true, reason
		} else if rank[f.Severity] > rank[worst] {
			worst = f.Severity
		}
		res.Findings = append(res.Findings, f)
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		if rank[res.Findings[i].Severity] != rank[res.Findings[j].Severity] {
			return rank[res.Findings[i].Severity] > rank[res.Findings[j].Severity]
		}
		return res.Findings[i].Address < res.Findings[j].Address
	})

	switch worst {
	case Deny:
		res.Decision = Denied
	case Review:
		res.Decision = NeedsReview
		if approvedBy != "" {
			res.Decision, res.ApprovedBy = Allow, approvedBy
		}
	default:
		res.Decision = Allow
	}
	return res
}

func actionName(a tfjson.Actions) string {
	switch {
	case a.Replace():
		return "replace"
	case a.Delete():
		return "delete"
	case a.Create():
		return "create"
	case a.Update():
		return "update"
	}
	return "no-op"
}
