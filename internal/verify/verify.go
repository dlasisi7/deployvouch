// Package verify checks that a job actually did what it was supposed to, independent of its exit code.
package verify

import (
	"bytes"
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
	Checks []Check `yaml:"checks"`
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
		for _, f := range fields {
			for _, m := range braced.FindAllStringSubmatch(f, -1) {
				up := strings.ToUpper(m[1])
				if m[1] == "" || hidden[up] || (strings.HasPrefix(up, "SHIPWITNESS_") && !settingVars[up]) {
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
	Name          string              `yaml:"name"`
	HTTP          *HTTPCheck          `yaml:"http"`
	File          *FileCheck          `yaml:"file"`
	Command       *CommandCheck       `yaml:"command"`
	GitHubComment *GitHubCommentCheck `yaml:"github_comment"`
	Retry         Retry               `yaml:"retry"`
}

// Retry covers outcomes that land a little after the job, like a deploy rolling out.
type Retry struct {
	Attempts int           `yaml:"attempts"`
	Interval time.Duration `yaml:"interval"`
}

type Outcome struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Passed   bool   `json:"passed"`
	Detail   string `json:"detail"`
	Attempts int    `json:"attempts"`
}

type Report struct {
	Started  time.Time `json:"started"`
	Checks   []Outcome `json:"checks"`
	Passed   bool      `json:"passed"`
	ExitCode *int      `json:"command_exit_code,omitempty"`
	Command  []string  `json:"command,omitempty"`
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
	if len(s.Checks) == 0 {
		return s, fmt.Errorf("%s: no checks defined", path)
	}
	for i, c := range s.Checks {
		n := 0
		for _, set := range []bool{c.HTTP != nil, c.File != nil, c.Command != nil, c.GitHubComment != nil} {
			if set {
				n++
			}
		}
		if n != 1 {
			return s, fmt.Errorf("%s: check %d (%q) must set exactly one of http, file, command, github_comment", path, i+1, c.Name)
		}
		if c.Name == "" {
			s.Checks[i].Name = fmt.Sprintf("check %d", i+1)
		}
	}
	s.Warnings = unwithheld(s)
	for i := range s.Checks {
		expandCheck(&s.Checks[i])
	}
	return s, nil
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

func expandCheck(c *Check) {
	c.Name = expand(c.Name)
	if h := c.HTTP; h != nil {
		h.URL, h.BodyContains = expand(h.URL), expand(h.BodyContains)
		for k, v := range h.Headers {
			h.Headers[k] = expand(v)
		}
	}
	if f := c.File; f != nil {
		f.Path = expand(f.Path)
	}
	if cmd := c.Command; cmd != nil {
		cmd.StdoutContains, cmd.StdoutMatches = expand(cmd.StdoutContains), expandWith(cmd.StdoutMatches, regexp.QuoteMeta)
	}
	if g := c.GitHubComment; g != nil {
		g.API, g.Repo, g.PullRequest = expand(g.API), expand(g.Repo), expand(g.PullRequest)
		g.Author, g.BodyContains = expand(g.Author), expand(g.BodyContains)
	}
}

// Run evaluates every check. started is when the job began; checks that look for
// "new since the job started" use it, and fail when it is zero rather than guess.
func Run(s Spec, started time.Time) Report {
	rep := Report{Started: started.UTC(), Passed: true}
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
			o = run(c, started)
			o.Attempts = i
			if o.Passed {
				break
			}
			if i < attempts {
				time.Sleep(interval)
			}
		}
		o.Name = c.Name
		rep.Checks = append(rep.Checks, o)
		rep.Passed = rep.Passed && o.Passed
	}
	return rep
}

func run(c Check, started time.Time) Outcome {
	var (
		kind string
		err  error
		msg  string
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
	}
	if err != nil {
		return Outcome{Kind: kind, Passed: false, Detail: err.Error()}
	}
	return Outcome{Kind: kind, Passed: true, Detail: msg}
}
