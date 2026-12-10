package gate

import (
	"fmt"
	"strings"
)

var headline = map[Decision]string{
	Allow:       "✅ DeployVouch: no blocking findings under this policy",
	NeedsReview: "⚠️ DeployVouch: needs a human approval before apply",
	Denied:      "⛔ DeployVouch: blocked",
}

// Markdown renders the result for a pull request comment or job summary.
func Markdown(r Result) string {
	var b strings.Builder
	title := headline[r.Decision]
	if r.ApprovedBy != "" {
		title = fmt.Sprintf("✅ DeployVouch: approved by `%s`", cell(r.ApprovedBy))
	}
	fmt.Fprintf(&b, "### %s\n\n", title)
	fmt.Fprintf(&b, "Plan: %d to create, %d to update, %d to replace, %d to destroy. `sha256:%s`\n\n",
		r.Changes.Create, r.Changes.Update, r.Changes.Replace, r.Changes.Delete, short(r.PlanSHA256))

	if r.ApprovalDigest != "" && r.ApprovalDigest != r.PlanSHA256 {
		fmt.Fprintf(&b, "Scanner results were judged with this plan, so an approval names both: `%s`\n\n", r.ApprovalDigest)
	}

	active, notices, waived := split(r.Findings)
	if len(active) == 0 {
		b.WriteString("None of the enabled rules found a change that needs review. This covers the rules listed in the README, not every possible risk.\n\n")
	} else {
		b.WriteString("| | Rule | Resource | Action | Why |\n|---|---|---|---|---|\n")
		for _, f := range active {
			fmt.Fprintf(&b, "| %s | %s | `%s` | %s | %s |\n", icon(f.Severity), cell(f.Rule), cell(f.Address), f.Action, cell(f.Message))
		}
		b.WriteString("\n")
	}
	if len(notices) > 0 {
		b.WriteString("<details><summary>Notices</summary>\n\n| Rule | Resource | Note |\n|---|---|---|\n")
		for _, f := range notices {
			fmt.Fprintf(&b, "| %s | `%s` | %s |\n", cell(f.Rule), cell(f.Address), cell(f.Message))
		}
		b.WriteString("\n</details>\n\n")
	}
	if len(waived) > 0 {
		b.WriteString("<details><summary>Waived or suppressed</summary>\n\n| Rule | Resource | Reason |\n|---|---|---|\n")
		for _, f := range waived {
			fmt.Fprintf(&b, "| %s | `%s` | %s |\n", cell(f.Rule), cell(f.Address), cell(f.Reason))
		}
		b.WriteString("\n</details>\n\n")
	}
	if len(r.Overrides) > 0 {
		fmt.Fprintf(&b, "Policy overrides in effect: %s.\n\n", cell(strings.Join(r.Overrides, "; ")))
	}
	if len(r.Unchecked) > 0 {
		fmt.Fprintf(&b, "No rule of its own: %s. On %s the gate only read settings with a common name, such as a public switch or an encryption flag.\n\n", cell(uncheckedLine(r.Unchecked)), plural(len(r.Unchecked), "this type", "these types"))
	}
	switch r.Decision {
	case NeedsReview:
		b.WriteString("To apply, a reviewer approves this exact plan (for example through a protected environment). The approval is recorded in the receipt and only counts for this plan.\n")
	case Denied:
		b.WriteString("Blocked changes can't be approved in the pipeline. Fix the change, or add a waiver with a reason to `deployvouch.yaml` so it goes through code review.\n")
	}
	return b.String()
}

// Text renders a compact summary for CI logs.
func Text(r Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "deployvouch gate: %s (create %d, update %d, replace %d, destroy %d)\n",
		strings.ToUpper(string(r.Decision)), r.Changes.Create, r.Changes.Update, r.Changes.Replace, r.Changes.Delete)
	for _, f := range r.Findings {
		if f.Severity == Info && !f.Notice && !f.Waived {
			continue
		}
		tag := strings.ToUpper(string(f.Severity))
		if f.Waived {
			tag = "WAIVED"
		}
		fmt.Fprintf(&b, "  [%s] %s %s (%s): %s\n", tag, oneLine(f.Rule), oneLine(f.Address), f.Action, oneLine(f.Message))
	}
	for _, o := range r.Overrides {
		fmt.Fprintf(&b, "  policy: %s\n", oneLine(o))
	}
	if len(r.Unchecked) > 0 {
		fmt.Fprintf(&b, "  no rule of its own (only commonly named settings were read on %s): %s\n", plural(len(r.Unchecked), "this type", "these types"), oneLine(uncheckedLine(r.Unchecked)))
	}
	if r.ApprovedBy != "" {
		fmt.Fprintf(&b, "  approved by %s\n", oneLine(r.ApprovedBy))
	}
	if r.Decision == NeedsReview && r.ApprovalDigest != "" && r.ApprovalDigest != r.PlanSHA256 {
		fmt.Fprintf(&b, "  an approval must name %s (the plan with its scanner results)\n", r.ApprovalDigest)
	}
	return b.String()
}

// split sorts findings for the report. Info findings show only for rules that are notices by
// default; a rule a team lowered to info stays quiet, as they asked.
func split(fs []Finding) (active, notices, waived []Finding) {
	for _, f := range fs {
		switch {
		case f.Waived:
			waived = append(waived, f)
		case f.Severity != Info:
			active = append(active, f)
		case f.Notice:
			notices = append(notices, f)
		}
	}
	return
}

// oneLine keeps text from a plan or a scanner on its own log line, so it can't start a new
// line that a CI system would read as a command.
func oneLine(s string) string { return strings.Map(printable, s) }

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func uncheckedLine(types []string) string {
	const show = 8
	if len(types) <= show {
		return strings.Join(types, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(types[:show], ", "), len(types)-show)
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

// cell keeps text from a scanner or a waiver inside one markdown table cell.
var cellEscape = strings.NewReplacer("\r", " ", "\n", " ", "|", "\\|", "<", "&lt;", ">", "&gt;", "`", "'")

func cell(s string) string { return cellEscape.Replace(s) }
