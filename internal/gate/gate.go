// Package gate decides whether a Terraform plan may be applied under a policy.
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
	Notice   bool     `json:"notice,omitempty"`
	Reason   string   `json:"waiver_reason,omitempty"`
	// External marks a finding that came from another scanner's SARIF, not a built-in rule.
	External bool `json:"external,omitempty"`
}

type Result struct {
	PlanSHA256       string    `json:"plan_sha256"`
	Changes          Summary   `json:"changes"`
	Findings         []Finding `json:"findings"`
	Decision         Decision  `json:"decision"`
	ApprovedBy       string    `json:"approved_by,omitempty"`
	ApprovalRejected string    `json:"approval_rejected,omitempty"`
	// ApprovalDigest is what an approval must name: the plan hash, combined with any scans.
	ApprovalDigest string `json:"approval_digest,omitempty"`
	// Scans are the sha256 of each external scanner result that was merged in.
	Scans map[string]string `json:"scans,omitempty"`
}

// Approval is a human sign-off on one exact plan. It only counts for the plan whose hash it names.
type Approval struct {
	By      string
	PlanSHA string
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
	return ParsePlan(path, raw)
}

// ParsePlan is LoadPlan for a plan already in memory; name is only used in errors.
func ParsePlan(name string, raw []byte) (*tfjson.Plan, string, error) {
	path := name
	var p tfjson.Plan
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, "", fmt.Errorf("%s is not a Terraform JSON plan (run `terraform show -json tfplan`): %w", path, err)
	}
	// `terraform show -json` without a plan file prints state, which has no planned_values.
	// Gating state would always allow, so refuse it.
	if p.PlannedValues == nil {
		return nil, "", fmt.Errorf("%s is not a Terraform plan (no planned_values). Run `terraform show -json tfplan`, with the plan file", path)
	}
	sum := sha256.Sum256(raw)
	return &p, hex.EncodeToString(sum[:]), nil
}

// Evaluate runs every enabled rule, applies waivers and severity overrides, and decides.
// A review decision becomes allow with an approval for this exact plan; a deny never does,
// because the only way past a deny is a waiver in the policy file.
func Evaluate(p *tfjson.Plan, planSHA string, pol Policy, approval Approval, external ...Finding) Result {
	res := Result{PlanSHA256: planSHA, Findings: []Finding{}}
	for _, rc := range p.ResourceChanges {
		if rc == nil || rc.Change == nil || rc.Mode != tfjson.ManagedResourceMode {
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
	for _, f := range external {
		if pol.enabled(f.Rule) {
			found = append(found, f)
		}
	}

	worst := Info
	for _, f := range found {
		s, tuned := pol.severity(f.Rule)
		if tuned {
			// An override retunes the rule's normal severity. It never lowers a finding the
			// rule escalated itself, like a destroy with no final snapshot.
			if !f.External && rank[f.Severity] > rank[defaultSeverity[f.Rule]] && rank[s] < rank[f.Severity] {
				s = f.Severity
			}
			f.Severity = s
		}
		f.Notice = f.Severity == Info && ((f.External && !tuned) || (!f.External && defaultSeverity[f.Rule] == Info))
		if f.Waived {
		} else if reason, ok := pol.waiver(f.Rule, f.Address); ok {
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
		switch {
		case approval.By == "":
		case approval.PlanSHA != planSHA:
			res.ApprovalRejected = fmt.Sprintf("the approval from %s names a different plan or different scanner results, so it does not count", approval.By)
		default:
			res.Decision, res.ApprovedBy = Allow, approval.By
		}
	default:
		res.Decision = Allow
	}
	return res
}

var defaultSeverity = func() map[string]Severity {
	m := map[string]Severity{}
	for _, r := range rules {
		m[r.ID] = r.Default
	}
	return m
}()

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
