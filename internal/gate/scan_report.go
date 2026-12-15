package gate

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"
)

// Use the native reports to distinguish a clean run from an empty input,
// parser error or suppressed finding. Never persist scanner source excerpts.
type ScanReport struct {
	Tool     string    `json:"tool"`
	Version  string    `json:"version"`
	Checks   int       `json:"checks"`
	Findings []Finding `json:"findings"`
}

func (r ScanReport) Digest() string {
	// Upstream timestamps, report UUIDs and iteration order vary between runs.
	raw, _ := json.Marshal(r)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func cleanField(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return ' '
		}
		return r
	}, s))
}

func (r *ScanReport) add(id, file string, line int, msg string, level Severity) error {
	id, file, msg = cleanField(id), cleanField(file), cleanField(msg)
	if id == "" || file == "" || msg == "" {
		return errors.New("incomplete finding")
	}
	if line > 0 {
		file = fmt.Sprintf("%s:%d", file, line)
	}
	r.Findings = append(r.Findings, Finding{Rule: r.Tool + ":" + id, Address: file, Message: msg, Severity: level, Action: "scan", External: true})
	return nil
}

func (r *ScanReport) finish() error {
	if r.Checks <= 0 {
		return errors.New("no checks ran on supported files")
	}
	sort.Slice(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		if a.Address != b.Address {
			return a.Address < b.Address
		}
		if a.Severity != b.Severity {
			return a.Severity < b.Severity
		}
		return a.Message < b.Message
	})
	return nil
}

type checkovFinding struct {
	ID       string `json:"check_id"`
	Title    string `json:"check_name"`
	Path     string `json:"file_path"`
	Lines    []int  `json:"file_line_range"`
	Resource string
}
type checkovRun struct {
	Kind    string `json:"check_type"`
	Summary struct {
		Version                 string `json:"checkov_version"`
		Errors                  int    `json:"parsing_errors"`
		Passed, Failed, Skipped int
	}
	Results struct {
		Failed  []checkovFinding  `json:"failed_checks"`
		Skipped []checkovFinding  `json:"skipped_checks"`
		Passed  []json.RawMessage `json:"passed_checks"`
		Errors  []json.RawMessage `json:"parsing_errors"`
	}
}

func checkovReport(raw []byte, code int) (ScanReport, error) {
	r := ScanReport{Tool: "Checkov", Version: "3.4.15", Findings: []Finding{}}
	var runs []checkovRun
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '{' {
		raw = append(append([]byte{'['}, raw...), ']')
	}
	if json.Unmarshal(raw, &runs) != nil {
		return r, errors.New("invalid Checkov JSON")
	}
	failures := 0
	for _, g := range runs {
		s, res := g.Summary, g.Results
		if g.Kind == "" || s.Version != r.Version || s.Errors != 0 || len(res.Errors) != 0 || s.Skipped != len(res.Skipped) || s.Passed != len(res.Passed) || s.Failed != len(res.Failed) || res.Failed == nil {
			return r, errors.New("incomplete Checkov report, parsing error or no supported files")
		}
		r.Checks += s.Passed + s.Failed + s.Skipped
		failures += s.Failed
		for index, f := range append(res.Failed, res.Skipped...) {
			if len(f.Lines) == 0 || f.Title == "" {
				return r, errors.New("missing location for Checkov finding")
			}
			msg := f.Title
			if index >= s.Failed {
				msg = "Skipped in source. " + msg
			}
			if f.Resource != "" {
				msg += " (" + f.Resource + ")"
			}
			if err := r.add(f.ID, strings.TrimPrefix(f.Path, "/"), f.Lines[0], msg, Review); err != nil {
				return r, err
			}
		}
	}
	if (code != 0 && code != 1) || (code == 1) != (failures > 0) {
		return r, errors.New("Checkov status disagrees with its report")
	}
	err := r.finish()
	return r, err
}

func trivyReport(raw []byte, code int) (ScanReport, error) {
	r := ScanReport{Tool: "Trivy", Version: "0.76.1", Findings: []Finding{}}
	var doc struct {
		SchemaVersion int
		Trivy         struct{ Version string }
		Results       []struct {
			Target, Class     string
			MisconfSummary    *struct{ Successes, Failures, Exceptions int }
			Misconfigurations []struct {
				ID, Title, Severity, Status string
				CauseMetadata               struct {
					StartLine int
					Resource  string
				}
			}
		}
	}
	if code != 0 || json.Unmarshal(raw, &doc) != nil || doc.SchemaVersion != 2 || doc.Trivy.Version != r.Version {
		return r, errors.New("invalid Trivy report or failed scan")
	}
	for _, g := range doc.Results {
		s := g.MisconfSummary
		if g.Class != "config" || g.Target == "" || s == nil || s.Successes < 0 || s.Exceptions != 0 || s.Failures != len(g.Misconfigurations) {
			return r, errors.New("incomplete Trivy report or excluded checks")
		}
		r.Checks += s.Successes + s.Failures
		for _, f := range g.Misconfigurations {
			if f.Status != "FAIL" {
				return r, errors.New("unexpected Trivy finding status")
			}
			level := Review
			switch f.Severity {
			case "HIGH", "CRITICAL":
				level = Deny
			case "MEDIUM", "UNKNOWN":
			case "LOW":
				level = Info
			default:
				return r, errors.New("invalid Trivy severity")
			}
			if f.Title == "" {
				return r, errors.New("missing Trivy title")
			}
			msg := f.Severity + " " + f.Title
			if f.CauseMetadata.Resource != "" {
				msg += " (" + f.CauseMetadata.Resource + ")"
			}
			if err := r.add(f.ID, g.Target, f.CauseMetadata.StartLine, msg, level); err != nil {
				return r, err
			}
		}
	}
	err := r.finish()
	return r, err
}
