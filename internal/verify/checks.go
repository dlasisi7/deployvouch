package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type HTTPCheck struct {
	URL          string            `yaml:"url"`
	Method       string            `yaml:"method"`
	Headers      map[string]string `yaml:"headers"`
	Status       int               `yaml:"status"`
	BodyContains string            `yaml:"body_contains"`
	Timeout      time.Duration     `yaml:"timeout"`
}

func (h *HTTPCheck) check() (string, error) {
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	method := h.Method
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequest(method, h.URL, nil)
	if err != nil {
		return "", err
	}
	for k, v := range h.Headers {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	want := h.Status
	if want == 0 {
		want = 200
	}
	if resp.StatusCode != want {
		return "", fmt.Errorf("%s returned %d, expected %d", h.URL, resp.StatusCode, want)
	}
	if h.BodyContains != "" && !strings.Contains(string(body), h.BodyContains) {
		return "", fmt.Errorf("%s returned %d but the body does not contain %q", h.URL, resp.StatusCode, h.BodyContains)
	}
	return fmt.Sprintf("%s returned %d", h.URL, resp.StatusCode), nil
}

type FileCheck struct {
	Path           string `yaml:"path"`
	MinBytes       int64  `yaml:"min_bytes"`
	NewerThanStart bool   `yaml:"newer_than_start"`
	MustNotBeEmpty *bool  `yaml:"must_not_be_empty"`
}

func (f *FileCheck) check(started time.Time) (string, error) {
	if f.NewerThanStart && started.IsZero() {
		return "", errors.New("newer_than_start needs the job's start time; pass --since or --started-at")
	}
	st, err := os.Stat(f.Path)
	if err != nil {
		return "", fmt.Errorf("%s does not exist", f.Path)
	}
	size, newest, what := st.Size(), st.ModTime(), "is"
	if st.IsDir() {
		entries, err := os.ReadDir(f.Path)
		if err != nil {
			return "", err
		}
		if len(entries) == 0 {
			return "", fmt.Errorf("%s is an empty directory", f.Path)
		}
		size, newest, what = 0, time.Time{}, "holds"
		for _, e := range entries {
			info, err := e.Info()
			if err != nil || info.IsDir() {
				continue
			}
			size += info.Size()
			if info.ModTime().After(newest) {
				newest = info.ModTime()
			}
		}
	}
	min := f.MinBytes
	if min == 0 && (f.MustNotBeEmpty == nil || *f.MustNotBeEmpty) {
		min = 1
	}
	if size < min {
		return "", fmt.Errorf("%s %s %d bytes, expected at least %d", f.Path, what, size, min)
	}
	if f.NewerThanStart && newest.Before(started) {
		return "", fmt.Errorf("%s was last written %s, before this job started, so the job did not produce it", f.Path, newest.UTC().Format(time.RFC3339))
	}
	return fmt.Sprintf("%s %s %d bytes", f.Path, what, size), nil
}

// CommandCheck runs a probe (a SQL count, an aws cli call) and checks its output.
type CommandCheck struct {
	Run            string        `yaml:"run"`
	ExitCode       int           `yaml:"exit_code"`
	StdoutContains string        `yaml:"stdout_contains"`
	StdoutMatches  string        `yaml:"stdout_matches"`
	NumberMin      *float64      `yaml:"number_min"`
	NumberMax      *float64      `yaml:"number_max"`
	Timeout        time.Duration `yaml:"timeout"`
}

func (c *CommandCheck) check() (string, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", c.Run)
	// A background child can keep stdout open after sh exits; don't wait on it forever.
	cmd.WaitDelay = 5 * time.Second
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		return "", fmt.Errorf("could not run probe: %v", err)
	}
	if ctx.Err() != nil {
		return "", fmt.Errorf("probe timed out after %s", timeout)
	}
	stdout := strings.TrimSpace(out.String())
	if code != c.ExitCode {
		return "", fmt.Errorf("probe exited %d, expected %d: %s", code, c.ExitCode, firstLine(errb.String()))
	}
	if c.StdoutContains != "" && !strings.Contains(stdout, c.StdoutContains) {
		return "", fmt.Errorf("probe output does not contain %q (got %q)", c.StdoutContains, firstLine(stdout))
	}
	if c.StdoutMatches != "" {
		re, err := regexp.Compile(c.StdoutMatches)
		if err != nil {
			return "", fmt.Errorf("bad stdout_matches: %v", err)
		}
		if !re.MatchString(stdout) {
			return "", fmt.Errorf("probe output %q does not match %s", firstLine(stdout), c.StdoutMatches)
		}
	}
	if c.NumberMin != nil || c.NumberMax != nil {
		n, err := strconv.ParseFloat(firstLine(stdout), 64)
		if err != nil {
			return "", fmt.Errorf("probe output %q is not a number", firstLine(stdout))
		}
		if c.NumberMin != nil && n < *c.NumberMin {
			return "", fmt.Errorf("probe returned %g, expected at least %g", n, *c.NumberMin)
		}
		if c.NumberMax != nil && n > *c.NumberMax {
			return "", fmt.Errorf("probe returned %g, expected at most %g", n, *c.NumberMax)
		}
		return fmt.Sprintf("probe returned %g", n), nil
	}
	return fmt.Sprintf("probe passed: %s", firstLine(stdout)), nil
}

// GitLabNoteCheck proves a bot or reviewer actually posted on a merge request,
// rather than trusting the job that was supposed to post it.
type GitLabNoteCheck struct {
	URL          string `yaml:"url"`
	Project      string `yaml:"project"`
	MergeRequest string `yaml:"merge_request"`
	Author       string `yaml:"author"`
	BodyContains string `yaml:"body_contains"`
	SinceStart   *bool  `yaml:"since_start"`
	TokenEnv     string `yaml:"token_env"`
}

func (g *GitLabNoteCheck) check(started time.Time) (string, error) {
	base := g.URL
	if base == "" {
		base = os.Getenv("CI_API_V4_URL")
	}
	if base == "" {
		base = "https://gitlab.com/api/v4"
	}
	if g.Project == "" || g.MergeRequest == "" {
		return "", errors.New("gitlab_note needs project and merge_request")
	}
	tokenEnv := g.TokenEnv
	if tokenEnv == "" {
		tokenEnv = "SHIPWITNESS_GITLAB_TOKEN"
	}
	token := os.Getenv(tokenEnv)
	if token == "" {
		return "", fmt.Errorf("set %s to a token that can read merge request notes", tokenEnv)
	}
	u := fmt.Sprintf("%s/projects/%s/merge_requests/%s/notes?sort=desc&order_by=created_at&per_page=100",
		strings.TrimSuffix(base, "/"), url.PathEscape(g.Project), g.MergeRequest)
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	req.Header.Set("PRIVATE-TOKEN", token)
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("GitLab notes API returned %d", resp.StatusCode)
	}
	var notes []struct {
		Body      string    `json:"body"`
		System    bool      `json:"system"`
		CreatedAt time.Time `json:"created_at"`
		Author    struct {
			Username string `json:"username"`
		} `json:"author"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&notes); err != nil {
		return "", err
	}
	since := g.SinceStart == nil || *g.SinceStart
	if since && started.IsZero() {
		return "", errors.New("since_start needs the job's start time; pass --since or --started-at, or set since_start: false")
	}
	for _, n := range notes {
		if n.System || (g.Author != "" && n.Author.Username != g.Author) || (since && n.CreatedAt.Before(started)) {
			continue
		}
		if g.BodyContains != "" && !strings.Contains(n.Body, g.BodyContains) {
			continue
		}
		return fmt.Sprintf("found a note by %s at %s", n.Author.Username, n.CreatedAt.UTC().Format(time.RFC3339)), nil
	}
	who := "anyone"
	if g.Author != "" {
		who = g.Author
	}
	return "", fmt.Errorf("no note by %s on !%s since the job started, so the job reported success without posting", who, g.MergeRequest)
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
