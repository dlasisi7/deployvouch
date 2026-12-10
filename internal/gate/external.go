package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// External maps the levels of another scanner's findings onto gate severities.
type External struct {
	Error   Severity `yaml:"error"`
	Warning Severity `yaml:"warning"`
	Note    Severity `yaml:"note"`
	// HonorSuppressions lets a skip comment in the scanned code waive a finding. Off by default,
	// because the author of a change writes those comments.
	HonorSuppressions bool `yaml:"honor_suppressions"`
}

func (e External) severity(level string) Severity {
	pick := func(s, def Severity) Severity {
		if s == "" {
			return def
		}
		return s
	}
	switch strings.ToLower(level) {
	case "error":
		return pick(e.Error, Review)
	case "note", "none":
		return pick(e.Note, Info)
	}
	return pick(e.Warning, Info)
}

type sarif struct {
	Runs []struct {
		Tool struct {
			Driver struct {
				Name  string `json:"name"`
				Rules []struct {
					ID                   string `json:"id"`
					DefaultConfiguration struct {
						Level string `json:"level"`
					} `json:"defaultConfiguration"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Invocations []struct {
			ExecutionSuccessful *bool `json:"executionSuccessful"`
		} `json:"invocations"`
		Results []struct {
			RuleID    string `json:"ruleId"`
			RuleIndex *int   `json:"ruleIndex"`
			Rule      struct {
				ID    string `json:"id"`
				Index *int   `json:"index"`
			} `json:"rule"`
			Level   string `json:"level"`
			Kind    string `json:"kind"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			Suppressions []struct {
				Status        string `json:"status"`
				Justification string `json:"justification"`
			} `json:"suppressions"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

// LoadSARIF reads another scanner's findings and returns the file's sha256 for the receipt.
func LoadSARIF(path string, pol Policy) ([]Finding, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	var doc sarif
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, "", fmt.Errorf("%s is not SARIF: %w", path, err)
	}
	// A file with no runs is not "no findings": it means the scanner did not run.
	if len(doc.Runs) == 0 {
		return nil, "", fmt.Errorf("%s has no runs, so it is not a scanner result", path)
	}
	var out []Finding
	for _, run := range doc.Runs {
		tool := run.Tool.Driver.Name
		if tool == "" {
			tool = "scanner"
		}
		for _, inv := range run.Invocations {
			if inv.ExecutionSuccessful != nil && !*inv.ExecutionSuccessful {
				return nil, "", fmt.Errorf("%s: %s reports that it did not finish, so its results are not complete", path, tool)
			}
		}
		if run.Results == nil {
			return nil, "", fmt.Errorf("%s: %s has no results list, which in SARIF means the scan did not run", path, tool)
		}
		defaults := map[string]string{}
		for _, r := range run.Tool.Driver.Rules {
			defaults[r.ID] = r.DefaultConfiguration.Level
		}
		for _, r := range run.Results {
			if r.Kind != "" && r.Kind != "fail" {
				continue
			}
			// A skip comment in the scanned code still shows up, as waived, so it can't hide a finding.
			suppressed, why := len(r.Suppressions) > 0, "suppressed in the scanner"
			for _, s := range r.Suppressions {
				if s.Status == "underReview" || s.Status == "rejected" {
					suppressed = false
				}
				if s.Justification != "" {
					why = "suppressed in the scanner: " + s.Justification
				}
			}
			// SARIF lets a result name its rule by ruleId, rule.id, or an index into the rule list.
			id := r.RuleID
			if id == "" {
				id = r.Rule.ID
			}
			for _, idx := range []*int{r.RuleIndex, r.Rule.Index} {
				if id == "" && idx != nil && *idx >= 0 && *idx < len(run.Tool.Driver.Rules) {
					id = run.Tool.Driver.Rules[*idx].ID
				}
			}
			level := r.Level
			if level == "" {
				level = defaults[id]
			}
			if level == "" {
				level = "warning"
			}
			addr := tool
			if len(r.Locations) > 0 {
				loc := r.Locations[0].PhysicalLocation
				if loc.ArtifactLocation.URI != "" {
					addr = loc.ArtifactLocation.URI
					if loc.Region.StartLine > 0 {
						addr = fmt.Sprintf("%s:%d", addr, loc.Region.StartLine)
					}
				}
			}
			out = append(out, Finding{
				Rule: tool + ":" + id, Severity: pol.External.severity(level), Address: addr,
				Action: "scan", Message: r.Message.Text, External: true,
			})
			switch {
			case suppressed && pol.External.HonorSuppressions:
				out[len(out)-1].Waived, out[len(out)-1].Reason = true, why
			case suppressed:
				out[len(out)-1].Message += " (It is " + why + ", which only counts when the policy sets external.honor_suppressions.)"
			}
		}
	}
	sum := sha256.Sum256(raw)
	return out, hex.EncodeToString(sum[:]), nil
}
