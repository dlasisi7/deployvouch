// Package examples contains offline scenarios for the CLI and website.
// Only the fixed inputs embedded here can enter the walkthroughs.
package examples

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/dlasisi7/deployvouch/internal/contract"
	"github.com/dlasisi7/deployvouch/internal/gate"
	"github.com/dlasisi7/deployvouch/internal/receipt"
	"github.com/dlasisi7/deployvouch/internal/verify"
	"gopkg.in/yaml.v3"
)

//go:embed roles/catalog.yaml roles/*/*.yaml roles/*/*.json roles/*/public.txt api/*.json
var samples embed.FS

type Scenario struct {
	ID        string `json:"id"`
	Role      string `json:"role"`
	Kind      string `json:"kind"`
	Title     string `json:"title"`
	Situation string `json:"situation"`
	Evidence  string `json:"evidence"`
	Revised   string `json:"revised"`
	Fix       string `json:"fix"`
	Other     string `json:"other"`
	Why       string `json:"why"`
	Success   string `json:"success"`
	Next      string `json:"next"`
	Exit      int    `json:"exit"`
}

type Step struct {
	Command string `json:"command"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail"`
	Code    int    `json:"code"`
}

type Lesson struct {
	Scenario
	Project string            `json:"project"`
	First   Step              `json:"first"`
	Second  Step              `json:"second"`
	Files   map[string][]byte `json:"-"`
}

func Catalog() ([]Scenario, error) {
	raw, err := samples.ReadFile("roles/catalog.yaml")
	if err != nil {
		return nil, err
	}
	var entries []Scenario
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&entries); err != nil {
		return nil, err
	}
	return entries, nil
}

// Run requires the initial finding and recovery to agree with the real checks.
// The expected exit code cannot turn an unexpected result into a passing demo.
func (s Scenario) Run() (Lesson, error) {
	dir := "roles/" + s.ID
	if s.Kind == "contract" {
		dir = "api"
	}
	files, err := fs.ReadDir(samples, dir)
	if err != nil {
		return Lesson{}, err
	}
	l := Lesson{Scenario: s, Files: make(map[string][]byte)}
	for _, file := range files {
		b, err := samples.ReadFile(dir + "/" + file.Name())
		if err != nil {
			return Lesson{}, err
		}
		l.Files[file.Name()] = b
	}
	l.First, err = l.evaluate(false)
	if err != nil {
		return Lesson{}, fmt.Errorf("%s initial check: %w", s.ID, err)
	}
	l.Second, err = l.evaluate(true)
	if err != nil {
		return Lesson{}, fmt.Errorf("%s second check: %w", s.ID, err)
	}
	if s.Exit == 0 || l.First.Code != s.Exit || l.Second.Code != 0 {
		return Lesson{}, fmt.Errorf("%s example expected exits %d and 0, got %d and %d", s.ID, s.Exit, l.First.Code, l.Second.Code)
	}
	// Commands for the reader's own files stay separate from the sample run.
	switch s.Kind {
	case "plan":
		l.Project = "dv gate --plan plan.json --receipts -"
	case "manifests":
		l.Project = "dv gate --manifests rendered.yaml --live current.yaml --receipts -"
	case "file":
		l.Project = "EVIDENCE_FILE=report.json dv verify --checks checks.yaml --receipts -"
	case "contract":
		l.Project = "dv diff --pin /total expected.json candidate.json"
	case "receipt":
		l.Project = `dv receipt verify --public-key "$DEPLOYVOUCH_PUBLIC_KEY" receipt.json`
	}
	return l, nil
}

func (l Lesson) evaluate(revised bool) (Step, error) {
	file := func(before, after string) string {
		if revised {
			return after
		}
		return before
	}
	f := l.Files
	switch l.Kind {
	case "plan":
		name := file("proposed.json", "revised.json")
		p, hash, err := gate.ParsePlan(name, f[name])
		if err != nil {
			return Step{}, err
		}
		return decision("dv gate --plan "+name+" --receipts -", gate.Evaluate(p, hash, gate.DefaultPolicy(), gate.Approval{}))
	case "manifests":
		name := file("proposed.yaml", "revised.yaml")
		next, err := gate.ParseManifests(name, f[name])
		if err != nil {
			return Step{}, err
		}
		live, err := gate.ParseManifests("live.yaml", f["live.yaml"])
		if err != nil {
			return Step{}, err
		}
		p, hash, err := gate.ManifestPlan(next, live, nil, gate.InferNamespace(live))
		if err != nil {
			return Step{}, err
		}
		return decision("dv gate --manifests "+name+" --live live.yaml --receipts -", gate.Evaluate(p, hash, gate.DefaultPolicy(), gate.Approval{}))
	case "file":
		var spec verify.Spec
		dec := yaml.NewDecoder(bytes.NewReader(f["checks.yaml"]))
		dec.KnownFields(true)
		if err := dec.Decode(&spec); err != nil {
			return Step{}, err
		}
		if len(spec.Checks) != 1 || spec.Checks[0].File == nil || spec.Checks[0].File.Path != "${EVIDENCE_FILE}" {
			return Step{}, errors.New("expected one evidence file check")
		}
		name := file("before.json", "after.json")
		if !json.Valid(f[name]) {
			return Step{}, fmt.Errorf("bad sample %s", name)
		}
		cmd := "EVIDENCE_FILE=" + name + " dv verify --checks checks.yaml --receipts -"
		assertions := spec.Checks[0].File.JSON
		if err := verify.CheckSample(f[name], assertions); err != nil {
			return Step{cmd, "Failed", err.Error(), 4}, nil
		}
		return Step{cmd, "Passed", fmt.Sprintf("All %d expectations matched.", len(assertions)), 0}, nil
	case "contract":
		rule, _, err := contract.Learn(f["before.json"], []string{"/total"})
		if err != nil {
			return Step{}, err
		}
		name := file("broken.json", "fixed.json")
		report, err := rule.Compare(f[name])
		if err != nil {
			return Step{}, err
		}
		cmd := "dv diff --pin /total before.json " + name
		if !report.Passed {
			return Step{cmd, "Failed", report.String(), 4}, nil
		}
		return Step{cmd, "Passed", report.String(), 0}, nil
	case "receipt":
		pub, err := receipt.ParsePublicKey(strings.TrimSpace(string(f["public.txt"])))
		if err != nil {
			return Step{}, err
		}
		name := file("edited.json", "original.json")
		cmd := `dv receipt verify --public-key "$(cat public.txt)" ` + name
		var envelope receipt.Envelope
		if err := json.Unmarshal(f[name], &envelope); err != nil {
			return Step{}, err
		}
		st, err := envelope.Open(pub)
		if err != nil {
			if !errors.Is(err, receipt.ErrSignature) {
				return Step{}, err
			}
			return Step{cmd, "Invalid signature", "The statement does not match the supplied public key.", 1}, nil
		}
		if st.Predicate.Outcome != "silent_failure" {
			return Step{}, errors.New("expected a signed record of a failed check")
		}
		return Step{cmd, "Signature valid", "Recorded outcome: silent_failure. The deployment failed.", 0}, nil
	default:
		return Step{}, fmt.Errorf("unknown example kind %q", l.Kind)
	}
}

func decision(command string, result gate.Result) (Step, error) {
	switch result.Decision {
	case gate.Allow:
		return Step{command, "Allow", "The revised proposal passes the default policy.", 0}, nil
	case gate.Denied, gate.NeedsReview:
		for _, finding := range result.Findings {
			if finding.Waived {
				continue
			}
			detail := finding.Rule + " · " + finding.Message
			if finding.Severity == gate.Deny && result.Decision == gate.Denied {
				return Step{command, "Deny", detail, 2}, nil
			}
			if finding.Severity == gate.Review && result.Decision == gate.NeedsReview {
				return Step{command, "Review", detail, 3}, nil
			}
		}
	}
	return Step{}, errors.New("missing policy decision or supporting finding")
}
