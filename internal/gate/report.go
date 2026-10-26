package gate

import (
	"fmt"
	"strings"
)

var headline = map[Decision]string{
	Allow:       "✅ Shipwitness: safe to apply",
	NeedsReview: "⚠️ Shipwitness: needs a human approval before apply",
	Denied:      "⛔ Shipwitness: blocked",
}

// Markdown renders the result for a pull request comment or job summary.
func Markdown(r Result) string {
	var b strings.Builder
	title := headline[r.Decision]
	if r.ApprovedBy != "" {
		title = fmt.Sprintf("✅ Shipwitness: approved by %s", r.ApprovedBy)
	}
	fmt.Fprintf(&b, "### %s\n\n", title)
	fmt.Fprintf(&b, "Plan: %d to create, %d to update, %d to replace, %d to destroy. `sha256:%s`\n\n",
		r.Changes.Create, r.Changes.Update, r.Changes.Replace, r.Changes.Delete, short(r.PlanSHA256))

	active, waived := split(r.Findings)
	if len(active) == 0 && len(waived) == 0 {
		b.WriteString("No risky changes found.\n")
		return b.String()
	}
	if len(active) > 0 {
		b.WriteString("| | Rule | Resource | Action | Why |\n|---|---|---|---|---|\n")
		for _, f := range active {
			fmt.Fprintf(&b, "| %s | %s | `%s` | %s | %s |\n", icon(f.Severity), f.Rule, f.Address, f.Action, f.Message)
		}
		b.WriteString("\n")
	}
	if len(waived) > 0 {
		b.WriteString("<details><summary>Waived by policy</summary>\n\n| Rule | Resource | Reason |\n|---|---|---|\n")
		for _, f := range waived {
			fmt.Fprintf(&b, "| %s | `%s` | %s |\n", f.Rule, f.Address, f.Reason)
		}
		b.WriteString("\n</details>\n\n")
	}
	switch r.Decision {
	case NeedsReview:
		b.WriteString("To apply, a reviewer approves this exact plan (for example through a protected environment). The approval is recorded in the receipt and only counts for this plan.\n")
	case Denied:
		b.WriteString("Blocked changes can't be approved in the pipeline. Fix the change, or add a waiver with a reason to `shipwitness.yaml` so it goes through code review.\n")
	}
	return b.String()
}

// Text renders a compact summary for CI logs.
func Text(r Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "shipwitness gate: %s (create %d, update %d, replace %d, destroy %d)\n",
		strings.ToUpper(string(r.Decision)), r.Changes.Create, r.Changes.Update, r.Changes.Replace, r.Changes.Delete)
	for _, f := range r.Findings {
		tag := strings.ToUpper(string(f.Severity))
		if f.Waived {
			tag = "WAIVED"
		}
		fmt.Fprintf(&b, "  [%s] %s %s (%s): %s\n", tag, f.Rule, f.Address, f.Action, f.Message)
	}
	if r.ApprovedBy != "" {
		fmt.Fprintf(&b, "  approved by %s\n", r.ApprovedBy)
	}
	return b.String()
}

func split(fs []Finding) (active, waived []Finding) {
	for _, f := range fs {
		if f.Waived {
			waived = append(waived, f)
		} else if f.Severity != Info {
			active = append(active, f)
		}
	}
	return
}

func icon(s Severity) string {
	switch s {
	case Deny:
		return "⛔"
	case Review:
		return "⚠️"
	}
	return "ℹ️"
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}
