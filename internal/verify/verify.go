// Package verify checks that a job actually did what it was supposed to, independent of its exit code.
package verify

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Spec struct {
	Project      string            `yaml:"project"`
	Environment  string            `yaml:"environment"`
	Owner        string            `yaml:"owner"`
	SourceDigest [sha256.Size]byte `yaml:"-" json:"-"`
	Checks       []Check           `yaml:"checks"`
	// Withhold names extra variables the job must not see, such as credentials the checks use.
	Withhold []string `yaml:"withhold"`
	Warnings []string `yaml:"-"`
}

// unwithheld warns about ${VAR}s the checks use that the job being checked can still see. It doesn't
// withhold them, since the job might need them too; that choice is the user's.
func unwithheld(s Spec) []string {
	hidden := map[string]bool{}
	for _, w := range Withheld(s) {
		hidden[strings.ToUpper(w)] = true
	}
	seen := map[string]bool{}
	for _, c := range s.Checks {
		var fields []string
		if h := c.HTTP; h != nil {
			fields = append(fields, h.URL, h.BodyContains)
			for _, v := range h.Headers {
				fields = append(fields, v)
			}
		}
		if g := c.GitHubComment; g != nil {
			fields = append(fields, g.API, g.Repo)
		}
		if a := c.AWSResource; a != nil {
			fields = append(fields, a.ID, a.Type, a.Region, a.Profile)
		}
		if g := c.GCPResource; g != nil {
			fields = append(fields, g.Describe, g.Project)
		}
		if k := c.K8sResource; k != nil {
			fields = append(fields, k.Kind, k.Name, k.Namespace, k.Context, k.Kubeconfig)
		}
		for _, list := range c.asserts() {
			for _, a := range *list {
				fields = append(fields, a.Path, a.Contains, a.Matches)
				for _, p := range []*any{a.Equals, a.NotEquals} {
					if p != nil {
						if v, ok := (*p).(string); ok {
							fields = append(fields, v)
						}
					}
				}
			}
		}
		for _, f := range fields {
			for _, m := range braced.FindAllStringSubmatch(f, -1) {
				up := strings.ToUpper(m[1])
				if m[1] == "" || hidden[up] || (strings.HasPrefix(up, "DEPLOYVOUCH_") && !settingVars[up]) {
					continue
				}
				seen[m[1]] = true
			}
		}
	}
	var out []string
	for v := range seen {
		out = append(out, fmt.Sprintf("the checks use ${%s}, which the job being checked can still see; add it to withhold if it's a credential", v))
	}
	sort.Strings(out)
	return out
}

// Check is one expected outcome. Exactly one of the kinds is set.
type Check struct {
	Service          string                 `yaml:"service"`
	Fleet            *Fleet                 `yaml:"fleet"`
	Name             string                 `yaml:"name"`
	HTTP             *HTTPCheck             `yaml:"http"`
	File             *FileCheck             `yaml:"file"`
	Command          *CommandCheck          `yaml:"command"`
	GitHubComment    *GitHubCommentCheck    `yaml:"github_comment"`
	AWSResource      *AWSResourceCheck      `yaml:"aws_resource"`
	GCPResource      *GCPResourceCheck      `yaml:"gcp_resource"`
	K8sResource      *K8sResourceCheck      `yaml:"k8s_resource"`
	TerraformApplied *TerraformAppliedCheck `yaml:"terraform_applied"`
	Retry            Retry                  `yaml:"retry"`
}

// Retry covers outcomes that land a little after the job, like a deploy rolling out.
type Retry struct {
	Attempts int           `yaml:"attempts"`
	Interval time.Duration `yaml:"interval"`
}

type Outcome struct {
	Service    string     `json:"service,omitempty"`
	DurationMS int64      `json:"duration_ms"`
	Inventory  *Inventory `json:"inventory,omitempty"`
	Advice     string     `json:"advice,omitempty"`
	PlanDigest string     `json:"-"`
	Name       string     `json:"name"`
	Kind       string     `json:"kind"`
	Passed     bool       `json:"passed"`
	Detail     string     `json:"detail"`
	Attempts   int        `json:"attempts"`
}

type Report struct {
	Project     string    `json:"project,omitempty"`
	Environment string    `json:"environment,omitempty"`
	Owner       string    `json:"owner,omitempty"`
	Replay      bool      `json:"replay,omitempty"`
	Finished    time.Time `json:"finished"`
	Started     time.Time `json:"started"`
	Checks      []Outcome `json:"checks"`
	Passed      bool      `json:"passed"`
	ExitCode    *int      `json:"command_exit_code,omitempty"`
	Command     []string  `json:"command,omitempty"`
}

// Load reads a checks file. ${VAR} in URLs, paths, headers and match strings is filled in from
// the environment, so one file can use CI_COMMIT_SHORT_SHA and the like. Command probes are left
// alone because the shell already sees the environment, and $1 or $? there must survive.
func Load(path string) (Spec, error) {
	var s Spec
	raw, err := os.ReadFile(path)
	if err != nil {
		return s, err
	}
	// Unknown keys are errors: a misspelled withhold would otherwise leak a credential silently.
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil && err != io.EOF {
		return s, fmt.Errorf("%s: %w", path, err)
	}
	if err := dec.Decode(new(yaml.Node)); err != io.EOF {
		return s, fmt.Errorf("%s: expected a single checks document", path)
	}
	if err := checkContractValues(raw); err != nil {
		return s, fmt.Errorf("%s: %w", path, err)
	}
	s.SourceDigest = sha256.Sum256(raw)
	if len(s.Checks) == 0 {
		return s, fmt.Errorf("%s: no checks defined", path)
	}
	for _, label := range []string{s.Project, s.Environment, s.Owner} {
		if label != "" && !Label.MatchString(label) {
			return s, errors.New("invalid project, environment or owner label")
		}
	}
	for i, c := range s.Checks {
		if c.Service != "" && !Label.MatchString(c.Service) {
			return s, fmt.Errorf("invalid service at check %d", i+1)
		}
		if c.Fleet != nil && s.Environment == "" {
			return s, errors.New("fleet needs a top-level environment")
		}
		n := 0
		for _, set := range []bool{c.Fleet != nil, c.HTTP != nil, c.File != nil, c.Command != nil, c.GitHubComment != nil, c.AWSResource != nil, c.GCPResource != nil, c.K8sResource != nil, c.TerraformApplied != nil} {
			if set {
				n++
			}
		}
		if n != 1 {
			return s, fmt.Errorf("%s: check %d (%q) must set exactly one of fleet, http, file, command, github_comment, aws_resource, gcp_resource, k8s_resource, terraform_applied", path, i+1, c.Name)
		}
		if err := c.validate(); err != nil {
			return s, fmt.Errorf("%s: check %d (%q): %w", path, i+1, c.Name, err)
		}
		if c.Name == "" {
			s.Checks[i].Name = fmt.Sprintf("check %d", i+1)
		}
	}
	s.Warnings = unwithheld(s)
	for i := range s.Checks {
		if err := expandCheck(&s.Checks[i]); err != nil {
			return s, fmt.Errorf("%s: check %d (%q): %w", path, i+1, s.Checks[i].Name, err)
		}
	}
	return s, nil
}

// A YAML null bypasses UnmarshalYAML and leaves a nil pointer. In particular,
// "contract:" on a line by itself must never turn into a status-only check.
func checkContractValues(raw []byte) error {
	var doc struct {
		Checks []struct{ HTTP, File map[string]any }
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return err
	}
	var complete func(any) bool
	complete = func(value any) bool {
		if value == nil || value == "" {
			return false
		}
		if obj, ok := value.(map[string]any); ok {
			for _, v := range obj {
				if !complete(v) {
					return false
				}
			}
		}
		return true
	}
	for i, c := range doc.Checks {
		for _, source := range []map[string]any{c.HTTP, c.File} {
			if rule, present := source["contract"]; present && !complete(rule) {
				return fmt.Errorf("check %d has an empty contract setting. Supply a value or omit the setting", i+1)
			}
		}
	}
	return nil
}

var braced = regexp.MustCompile(`\$\$|\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// expand replaces ${VAR} only; $$ is a literal $.
func expand(v string) string { return expandWith(v, func(s string) string { return s }) }

func expandWith(v string, quote func(string) string) string {
	return braced.ReplaceAllStringFunc(v, func(m string) string {
		if m == "$$" {
			return quote("$")
		}
		return quote(os.Getenv(m[2 : len(m)-1]))
	})
}

// expandCheck fills in ${VAR}. A field that decides what the check looks for must not expand to
// nothing: an unset variable would otherwise turn the condition off and let the check pass.
func expandCheck(c *Check) error {
	var blank []string
	need := func(name, v string, fn func(string) string) string {
		out := fn(v)
		unset := false
		for _, m := range braced.FindAllStringSubmatch(v, -1) {
			if m[1] != "" {
				if _, ok := os.LookupEnv(m[1]); !ok {
					unset = true
				}
			}
		}
		if v != "" && (out == "" || unset) {
			blank = append(blank, name)
		}
		return out
	}
	quoted := func(v string) string { return expandWith(v, regexp.QuoteMeta) }
	c.Name = expand(c.Name)
	if f := c.Fleet; f != nil {
		f.Expected = need("expected", f.Expected, expand)
		f.Observed = need("observed", f.Observed, expand)
	}
	if h := c.HTTP; h != nil {
		h.URL, h.BodyContains = need("url", h.URL, expand), need("body_contains", h.BodyContains, expand)
		for k, v := range h.Headers {
			h.Headers[k] = expand(v)
		}
	}
	if f := c.File; f != nil {
		f.Path = need("path", f.Path, expand)
	}
	if cmd := c.Command; cmd != nil {
		if strings.TrimSpace(cmd.Run) == "" {
			return errors.New("command.run is empty, so the check would prove nothing")
		}
		cmd.StdoutContains, cmd.StdoutMatches = need("stdout_contains", cmd.StdoutContains, expand), need("stdout_matches", cmd.StdoutMatches, quoted)
	}
	if g := c.GitHubComment; g != nil {
		g.API, g.Repo, g.PullRequest = expand(g.API), expand(g.Repo), expand(g.PullRequest)
		g.Author, g.BodyContains = need("author", g.Author, expand), need("body_contains", g.BodyContains, expand)
	}
	if a := c.AWSResource; a != nil {
		a.Type, a.ID = need("type", a.Type, expand), need("id", a.ID, expand)
		a.Region, a.Profile = expand(a.Region), expand(a.Profile)
	}
	if g := c.GCPResource; g != nil {
		g.Describe, g.Project = need("describe", g.Describe, expand), need("project", g.Project, expand)
	}
	if k := c.K8sResource; k != nil {
		k.Kind, k.Name = need("kind", k.Kind, expand), need("name", k.Name, expand)
		k.Namespace, k.Context, k.Kubeconfig = need("namespace", k.Namespace, expand), need("context", k.Context, expand), need("kubeconfig", k.Kubeconfig, expand)
	}
	if t := c.TerraformApplied; t != nil {
		t.pinned = t.SHA256 != ""
		t.Plan, t.State, t.Dir, t.SHA256 = need("plan", t.Plan, expand), need("state", t.State, expand), need("dir", t.Dir, expand), need("sha256", t.SHA256, expand)
	}
	for _, list := range c.asserts() {
		for i := range *list {
			(*list)[i].expand()
			if b := (*list)[i].blank; b != "" {
				blank = append(blank, b+" for "+(*list)[i].Path)
			} else if _, err := parsePath((*list)[i].Path); err != nil {
				return err
			}
		}
	}
	if len(blank) > 0 {
		return fmt.Errorf("%s is empty after filling in ${...}, or names a variable that is not set; is the variable set?", strings.Join(blank, ", "))
	}
	return nil
}

func (c *Check) asserts() []*[]Assert {
	var out []*[]Assert
	if c.File != nil {
		out = append(out, &c.File.JSON)
	}
	if c.HTTP != nil {
		out = append(out, &c.HTTP.JSON)
	}
	if c.Command != nil {
		out = append(out, &c.Command.JSON)
	}
	if c.AWSResource != nil {
		out = append(out, &c.AWSResource.Expect)
	}
	if c.GCPResource != nil {
		out = append(out, &c.GCPResource.Expect)
	}
	if c.K8sResource != nil {
		out = append(out, &c.K8sResource.Expect)
	}
	return out
}

func (c *Check) validate() error {
	if h := c.HTTP; h != nil && h.Contract != nil {
		if err := h.Contract.Validate(); err != nil {
			return err
		}
		if h.URL == "" || (h.Method != "" && h.Method != "GET") || (h.Status != 0 && (h.Status < 200 || h.Status >= 300)) {
			return errors.New("HTTP contracts require a URL, GET and a success status")
		}
	}
	if f := c.File; f != nil && f.Contract != nil {
		if f.Path == "" {
			return errors.New("file contracts need a path")
		}
		if err := f.Contract.Validate(); err != nil {
			return err
		}
	}
	if f := c.Fleet; f != nil && (f.Expected == "" || f.Observed == "" || f.Expected == f.Observed || (!f.Replay && f.MaxAge <= 0)) {
		return errors.New("fleet needs separate expected and observed files and a positive max_age for live checks")
	}
	if c.Fleet != nil && c.Service != "" {
		return errors.New("fleet checks must be global")
	}
	if c.HTTP != nil && c.HTTP.MaxLatency < 0 {
		return errors.New("max_latency cannot be negative")
	}
	for _, list := range c.asserts() {
		for _, a := range *list {
			if err := a.validate(); err != nil {
				return err
			}
		}
	}
	if a := c.AWSResource; a != nil {
		if a.Type == "" || a.ID == "" {
			return errors.New("aws_resource needs type (such as AWS::S3::Bucket) and id")
		}
		if a.Absent && len(a.Expect) > 0 {
			return errors.New("aws_resource can't set both absent and expect")
		}
	}
	if g := c.GCPResource; g != nil {
		if _, err := describeArgs(g.Describe); err != nil {
			return err
		}
		if g.Absent && len(g.Expect) > 0 {
			return errors.New("gcp_resource can't set both absent and expect")
		}
	}
	if k := c.K8sResource; k != nil {
		if k.Kind == "" || k.Name == "" {
			return errors.New("k8s_resource needs kind (such as deployment) and name")
		}
		if k.Absent && (len(k.Expect) > 0 || k.RolledOut) {
			return errors.New("k8s_resource can't set absent together with expect or rolled_out")
		}
	}
	if t := c.TerraformApplied; t != nil {
		if t.Plan == "" {
			return errors.New("terraform_applied needs plan, the JSON plan that was applied")
		}
		if (t.State == "") == (t.Dir == "") {
			return errors.New("terraform_applied needs exactly one of state (terraform show -json output) or dir (the Terraform directory)")
		}
	}
	return nil
}

// Run evaluates every check. started is when the job began; checks that look for
// "new since the job started" use it, and fail when it is zero rather than guess.
func Run(s Spec, started time.Time) Report {
	rep := Report{Started: started.UTC(), Passed: len(s.Checks) > 0, Project: s.Project, Environment: s.Environment, Owner: s.Owner}
	for _, c := range s.Checks {
		attempts, interval := c.Retry.Attempts, c.Retry.Interval
		if attempts < 1 {
			attempts = 1
		}
		if interval <= 0 {
			interval = 5 * time.Second
		}
		var o Outcome
		for i := 1; i <= attempts; i++ {
			attemptStart := time.Now()
			if c.Fleet != nil {
				inv, msg, err := c.Fleet.check(s.Environment, attemptStart)
				o = Outcome{Inventory: inv, Kind: "fleet", Passed: err == nil, Detail: msg}
				if err != nil {
					o.Detail = err.Error()
				}
				rep.Replay = rep.Replay || c.Fleet.Replay
			} else {
				o = run(c, started)
			}
			o.DurationMS = time.Since(attemptStart).Milliseconds()
			o.Attempts = i
			if o.Passed {
				break
			}
			if i < attempts {
				time.Sleep(interval)
			}
		}
		o.Name = c.Name
		o.Service = c.Service
		if !o.Passed {
			o.Advice = NextStep(o.Kind, o.Detail)
		}
		rep.Checks = append(rep.Checks, o)
		rep.Passed = rep.Passed && o.Passed
	}
	rep.Finished = time.Now().UTC()
	return rep
}

func run(c Check, started time.Time) Outcome {
	var (
		kind       string
		planDigest string
		err        error
		msg        string
	)
	switch {
	case c.HTTP != nil:
		kind = "http"
		msg, err = c.HTTP.check()
	case c.File != nil:
		kind = "file"
		msg, err = c.File.check(started)
	case c.Command != nil:
		kind = "command"
		msg, err = c.Command.check()
	case c.GitHubComment != nil:
		kind = "github_comment"
		msg, err = c.GitHubComment.check(started)
	case c.AWSResource != nil:
		kind = "aws_resource"
		msg, err = c.AWSResource.check()
	case c.GCPResource != nil:
		kind = "gcp_resource"
		msg, err = c.GCPResource.check()
	case c.K8sResource != nil:
		kind = "k8s_resource"
		msg, err = c.K8sResource.check()
	case c.TerraformApplied != nil:
		kind = "terraform_applied"
		// Keep each attempt independent, including concurrent runs of the same spec.
		check := *c.TerraformApplied
		msg, err = check.check()
		planDigest = check.checkedSHA
	}
	if err != nil {
		return Outcome{PlanDigest: planDigest, Kind: kind, Passed: false, Detail: err.Error()}
	}
	return Outcome{PlanDigest: planDigest, Kind: kind, Passed: true, Detail: msg}
}
