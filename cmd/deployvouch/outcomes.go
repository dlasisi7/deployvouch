package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/dlasisi7/deployvouch/internal/receipt"
	"github.com/dlasisi7/deployvouch/internal/verify"
)

type outputOptions struct {
	service, summary, format string
	replay                   bool
}

func bindOutput(f *flag.FlagSet) *outputOptions {
	o := new(outputOptions)
	f.StringVar(&o.service, "service", "", "verify only this service plus global checks")
	f.StringVar(&o.summary, "summary", "", "write a Markdown deployment summary")
	if f.Name() == "verify" {
		f.BoolVar(&o.replay, "replay", false, "explicitly run historical replay checks")
		f.StringVar(&o.format, "format", "text", "text or json")
	}
	return o
}
func (o outputOptions) selectChecks(spec *verify.Spec, run bool) error {
	if o.format != "" && o.format != "text" && o.format != "json" {
		return errors.New("expected text or json")
	}
	found := o.service == ""
	var selected []verify.Check
	replay := false
	for _, c := range spec.Checks {
		if c.Fleet != nil && c.Fleet.Replay {
			replay = true
		}
		if replay && (run || o.service != "" || !o.replay) {
			return errors.New("historical evidence requires verify --replay without a service filter")
		}
		if c.Service == o.service {
			found = true
		}
		if o.service == "" || c.Service == "" || c.Service == o.service {
			selected = append(selected, c)
		}
	}
	if replay != o.replay {
		return errors.New("--replay needs a historical fleet check")
	}
	if !found {
		return errors.New("unknown service. Check the service labels in your checks file")
	}
	spec.Checks = selected
	return nil
}

type finding struct {
	Service  string            `json:"service"`
	Kind     string            `json:"kind"`
	Passed   bool              `json:"passed"`
	Duration int64             `json:"ms"`
	Attempts int               `json:"attempts"`
	Advice   string            `json:"advice,omitempty"`
	Fleet    *verify.Inventory `json:"fleet,omitempty"`
}

var commitPattern = regexp.MustCompile("^[a-fA-F0-9]{7,64}$")

func revision(s string) string {
	if commitPattern.MatchString(s) {
		return s
	}
	return ""
}

type result struct {
	// Local metadata for deduplicating reports. Excluded from all exports.
	receiptID   string
	channel     string
	created     time.Time
	Commit      string    `json:"ci_commit,omitempty"`
	Time        time.Time `json:"time"`
	Project     string    `json:"project"`
	Environment string    `json:"environment"`
	Owner       string    `json:"owner"`
	Kind        string    `json:"kind"`
	Outcome     string    `json:"outcome"`
	Signature   string    `json:"signature"`
	Digest      string    `json:"receipt_sha256,omitempty"`
	Subjects    []string  `json:"subject_sha256,omitempty"`
	Checks      []finding `json:"checks"`
}

func label(s string) string {
	if verify.Label.MatchString(s) {
		return s
	}
	return "-"
}
func projectReport(rep verify.Report, kind, outcome string) result {
	r := result{Time: rep.Finished, Project: label(rep.Project), Environment: label(rep.Environment), Owner: label(rep.Owner), Kind: kind, Outcome: outcome, Signature: "unverified"}
	for _, c := range rep.Checks {
		f := finding{Service: label(c.Service), Kind: label(c.Kind), Passed: c.Passed, Duration: c.DurationMS, Attempts: c.Attempts}
		if !c.Passed {
			f.Advice = verify.NextStep(c.Kind, c.Detail)
		}
		if inv := c.Inventory; inv != nil {
			copy := *inv
			if !validHash(copy.ExpectedHash) {
				copy.ExpectedHash = ""
			}
			if !validHash(copy.ObservedHash) {
				copy.ObservedHash = ""
			}
			f.Fleet = &copy
		}
		r.Checks = append(r.Checks, f)
	}
	return r
}
func (r result) services() string {
	names := []string{}
	seen := map[string]bool{}
	for _, f := range r.Checks {
		if !seen[f.Service] {
			names = append(names, f.Service)
			seen[f.Service] = true
		}
	}
	return strings.Join(names, ", ")
}
func (r result) score() string {
	if len(r.Checks) == 0 {
		return "no checks"
	}
	n := 0
	for _, f := range r.Checks {
		if f.Passed {
			n++
		}
	}
	return fmt.Sprintf("%d/%d", n, len(r.Checks))
}
func (r result) markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "### DeployVouch · %s / %s · %s\n\n%s · %s checks · Receipt signature %s\n\n", r.Project, r.Environment, r.Outcome, r.Kind, r.score(), r.Signature)
	if r.Commit != "" {
		fmt.Fprintf(&b, "CI revision `%s`\n\n", r.Commit)
	}
	if len(r.Checks) == 0 {
		return b.String()
	}
	b.WriteString("| Service | Probe | Result | Last attempt | Attempts |\n|---|---|---|---:|---:|\n")
	for _, c := range r.Checks {
		mark := "FAIL"
		if c.Passed {
			mark = "PASS"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %d ms | %d |\n", c.Service, c.Kind, mark, c.Duration, c.Attempts)
	}
	for _, c := range r.Checks {
		if c.Advice != "" {
			fmt.Fprintf(&b, "\n**%s** %s\n", c.Service, c.Advice)
		}
		if i := c.Fleet; i != nil && c.Passed {
			fmt.Fprintf(&b, "\n%d/%d workloads healthy · %d changed · %d unchanged\n", i.Verified, i.Total, i.Changed, i.Total-i.Changed)
		}
	}
	return b.String()
}
func (o outputOptions) output(checks string, rep verify.Report, kind, outcome string, signed, stored bool) error {
	if !rep.Passed && len(rep.Checks) > 0 && o.format != "json" {
		recheck := "dv verify --checks '" + strings.ReplaceAll(checks, "'", "'\\''") + "'"
		if o.service != "" {
			recheck += " --service " + o.service
		}
		if rep.Replay {
			recheck += " --replay"
		}
		if !rep.Started.IsZero() {
			recheck += " --started-at " + rep.Started.Format(time.RFC3339Nano)
		}
		fmt.Fprintln(os.Stderr, "Recheck:", recheck)
	}
	r := projectReport(rep, kind, outcome)
	r.Commit = revision(receipt.DetectCI().Commit)
	if !stored {
		r.Signature = "skipped"
	} else if !signed {
		r.Signature = "unsigned"
	}
	if o.summary != "" {
		if err := writeFile(o.summary, r.markdown()); err != nil {
			return err
		}
	}
	if o.format == "json" {
		return json.NewEncoder(os.Stdout).Encode(r)
	}
	return nil
}
