package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/dlasisi7/deployvouch/internal/contract"
	"github.com/dlasisi7/deployvouch/internal/jsondoc"
	"github.com/dlasisi7/deployvouch/internal/receipt"
)

type HTTPCheck struct {
	Contract     *contract.Rule    `yaml:"contract,omitempty"`
	MaxLatency   time.Duration     `yaml:"max_latency"`
	URL          string            `yaml:"url"`
	Method       string            `yaml:"method"`
	Headers      map[string]string `yaml:"headers"`
	Status       int               `yaml:"status"`
	BodyContains string            `yaml:"body_contains"`
	JSON         []Assert          `yaml:"json"`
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
	client := &http.Client{Timeout: timeout}
	if h.Contract != nil {
		if !contract.ValidURL(h.URL) {
			return "", errors.New("invalid contract URL")
		}
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	req, err := http.NewRequest(method, h.URL, nil)
	if err != nil {
		if h.Contract != nil {
			return "", errors.New("invalid contract request")
		}
		return "", err
	}
	if h.Contract != nil {
		req.Header.Set("Accept", "application/json")
	}
	for k, v := range h.Headers {
		req.Header.Set(k, v)
	}
	began := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		if h.Contract != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return "", errors.New("contract request timed out")
			}
			return "", errors.New("contract request failed. Check the endpoint and network")
		}
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return "", err
	}
	if len(body) > 1<<20 && (h.Contract != nil || len(h.JSON) > 0 || h.BodyContains != "" || h.MaxLatency > 0) {
		return "", errors.New("response exceeds 1 MiB verification limit")
	}
	want := h.Status
	if want == 0 {
		want = 200
	}
	if resp.StatusCode != want {
		if h.Contract != nil {
			return "", fmt.Errorf("contract endpoint returned %d, expected %d", resp.StatusCode, want)
		}
		return "", fmt.Errorf("%s returned %d, expected %d", h.URL, resp.StatusCode, want)
	}
	if elapsed := time.Since(began); h.MaxLatency > 0 && elapsed > h.MaxLatency {
		return "", fmt.Errorf("response took %s, latency budget %s", elapsed.Round(time.Millisecond), h.MaxLatency)
	}
	if h.BodyContains != "" && !strings.Contains(string(body), h.BodyContains) {
		if h.Contract != nil {
			return "", errors.New("contract response is missing expected text")
		}
		return "", fmt.Errorf("%s returned %d but the body does not contain %q", h.URL, resp.StatusCode, h.BodyContains)
	}
	if h.Contract != nil {
		detail, err := h.Contract.Check(body)
		if err != nil {
			return "", err
		}
		if len(h.JSON) > 0 && checkJSON(body, h.JSON) != nil {
			return "", errors.New("additional JSON assertion failed")
		}
		return fmt.Sprintf("HTTP %d · %s", resp.StatusCode, detail), nil
	}
	if len(h.JSON) > 0 {
		if err := checkJSON(body, h.JSON); err != nil {
			return "", fmt.Errorf("%s returned %d but %v", h.URL, resp.StatusCode, err)
		}
		return fmt.Sprintf("%s returned %d and meets %d expectation(s)", h.URL, resp.StatusCode, len(h.JSON)), nil
	}
	return fmt.Sprintf("%s returned %d", h.URL, resp.StatusCode), nil
}

type FileCheck struct {
	Contract       *contract.Rule `yaml:"contract,omitempty"`
	JSON           []Assert       `yaml:"json"`
	Path           string         `yaml:"path"`
	MinBytes       int64          `yaml:"min_bytes"`
	NewerThanStart bool           `yaml:"newer_than_start"`
	MustNotBeEmpty *bool          `yaml:"must_not_be_empty"`
}

func (f *FileCheck) check(started time.Time) (string, error) {
	if f.NewerThanStart && started.IsZero() {
		return "", errors.New("newer_than_start needs the job's start time; pass --since or --started-at")
	}
	st, err := os.Stat(f.Path)
	if err != nil {
		return "", fmt.Errorf("%s does not exist", f.Path)
	}
	if f.Contract != nil && !st.Mode().IsRegular() {
		return "", errors.New("JSON contract requires a regular file")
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
		filepath.WalkDir(f.Path, func(_ string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if info, err := d.Info(); err == nil {
				size += info.Size()
				if info.ModTime().After(newest) {
					newest = info.ModTime()
				}
			}
			return nil
		})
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
	if f.Contract != nil {
		fd, err := os.Open(f.Path)
		if err != nil {
			return "", err
		}
		defer fd.Close()
		raw, err := contract.Read(fd)
		if err != nil {
			return "", err
		}
		detail, err := f.Contract.Check(raw)
		if err != nil {
			return "", err
		}
		if len(f.JSON) > 0 && checkJSON(raw, f.JSON) != nil {
			return "", errors.New("additional JSON assertion failed")
		}
		return detail, nil
	}
	if len(f.JSON) > 0 {
		if !st.Mode().IsRegular() || size > 1<<20 {
			return "", errors.New("JSON check requires a regular file up to 1 MiB")
		}
		raw, err := os.ReadFile(f.Path)
		if err != nil {
			return "", err
		}
		if err := checkJSON(raw, f.JSON); err != nil {
			return "", fmt.Errorf("%s: %w", f.Path, err)
		}
	}
	return fmt.Sprintf("%s %s %d bytes", f.Path, what, size), nil
}

// CommandCheck runs a probe (a SQL count, an aws cli call) and checks its output.
type CommandCheck struct {
	Run            string        `yaml:"run"`
	ExitCode       int           `yaml:"exit_code"`
	StdoutContains string        `yaml:"stdout_contains"`
	StdoutMatches  string        `yaml:"stdout_matches"`
	NumberMin      *bound        `yaml:"number_min"`
	NumberMax      *bound        `yaml:"number_max"`
	JSON           []Assert      `yaml:"json"`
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
	switch {
	case errors.As(err, &ee):
		code = ee.ExitCode()
	case errors.Is(err, exec.ErrWaitDelay):
		// The probe exited cleanly but left a background process holding its output.
	case err != nil:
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
	if len(c.JSON) > 0 {
		if err := checkJSON(out.Bytes(), c.JSON); err != nil {
			return "", fmt.Errorf("probe output: %v", err)
		}
	}
	if c.NumberMin != nil || c.NumberMax != nil {
		value := strings.TrimSpace(firstLine(stdout))
		n, err := jsondoc.Decimal(value)
		if err != nil {
			return "", fmt.Errorf("probe output %q is not a number", firstLine(stdout))
		}
		if c.NumberMin != nil && n.Cmp(c.NumberMin.value) < 0 {
			return "", fmt.Errorf("probe returned %s, expected at least %s", value, c.NumberMin.text)
		}
		if c.NumberMax != nil && n.Cmp(c.NumberMax.value) > 0 {
			return "", fmt.Errorf("probe returned %s, expected at most %s", value, c.NumberMax.text)
		}
		return fmt.Sprintf("probe returned %s", value), nil
	}
	if len(c.JSON) > 0 {
		return fmt.Sprintf("probe output meets %d expectation(s)", len(c.JSON)), nil
	}
	return fmt.Sprintf("probe passed: %s", firstLine(stdout)), nil
}

// GitHubCommentCheck proves a bot or reviewer actually commented on or reviewed a pull request,
// rather than trusting the job that was supposed to do it.
type GitHubCommentCheck struct {
	API          string `yaml:"api"`
	Repo         string `yaml:"repo"`
	PullRequest  string `yaml:"pull_request"`
	Author       string `yaml:"author"`
	BodyContains string `yaml:"body_contains"`
	SinceStart   *bool  `yaml:"since_start"`
	TokenEnv     string `yaml:"token_env"`
}

type ghPost struct {
	Body        string    `json:"body"`
	CreatedAt   time.Time `json:"created_at"`
	SubmittedAt time.Time `json:"submitted_at"`
	User        struct {
		Login string `json:"login"`
	} `json:"user"`
}

// The check uses its own token, never the job's GITHUB_TOKEN, so it can be withheld from the job.
func (g *GitHubCommentCheck) tokenEnv() string {
	if g.TokenEnv != "" {
		return g.TokenEnv
	}
	return "DEPLOYVOUCH_GITHUB_TOKEN"
}

// Comments carry created_at and reviews submitted_at.
func (p ghPost) at() time.Time {
	if p.CreatedAt.IsZero() {
		return p.SubmittedAt
	}
	return p.CreatedAt
}

func (g *GitHubCommentCheck) check(started time.Time) (string, error) {
	api := g.API
	if api == "" {
		api = os.Getenv("GITHUB_API_URL")
	}
	if api == "" {
		api = "https://api.github.com"
	}
	repo := g.Repo
	if repo == "" {
		repo = os.Getenv("GITHUB_REPOSITORY")
	}
	if repo == "" {
		return "", errors.New("github_comment needs repo, or GITHUB_REPOSITORY")
	}
	since := g.SinceStart == nil || *g.SinceStart
	if since && started.IsZero() {
		return "", errors.New("since_start needs the job's start time; pass --since or --started-at, or set since_start: false")
	}
	tokenEnv := g.tokenEnv()
	token := os.Getenv(tokenEnv)
	base := fmt.Sprintf("%s/repos/%s", strings.TrimSuffix(api, "/"), repo)

	pr := g.PullRequest
	if pr == "" {
		pr = receipt.DetectCI().PullRequest
	}
	if pr == "" {
		return "", errors.New("github_comment needs pull_request, or must run in a pull_request workflow")
	}
	match := func(p ghPost) bool {
		return (g.Author == "" || p.User.Login == g.Author) && (!since || !p.at().Before(started)) &&
			(g.BodyContains == "" || strings.Contains(p.Body, g.BodyContains))
	}
	comments := fmt.Sprintf("%s/issues/%s/comments?per_page=100", base, url.PathEscape(pr))
	if since {
		comments += "&since=" + url.QueryEscape(started.UTC().Format(time.RFC3339))
	}
	for _, u := range []string{comments, fmt.Sprintf("%s/pulls/%s/reviews?per_page=100", base, url.PathEscape(pr))} {
		// GitHub lists oldest first, so follow the pages; a busy pull request has more than 100.
		for page := 0; u != ""; page++ {
			if page == 50 {
				return "", fmt.Errorf("stopped after 50 pages of %s without finding the post; the pull request has too many posts to check", u)
			}
			if !sameHost(u, api) {
				return "", fmt.Errorf("GitHub pointed the next page at %s, which isn't %s, so the token was not sent", u, api)
			}
			req, _ := http.NewRequest(http.MethodGet, u, nil)
			req.Header.Set("Accept", "application/vnd.github+json")
			req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
			if err != nil {
				return "", err
			}
			var batch []ghPost
			err = json.NewDecoder(resp.Body).Decode(&batch)
			resp.Body.Close()
			if resp.StatusCode != 200 {
				return "", fmt.Errorf("GitHub API returned %d for %s (set %s to a token that can read the pull request)", resp.StatusCode, u, tokenEnv)
			}
			if err != nil {
				return "", err
			}
			for _, p := range batch {
				if match(p) {
					return fmt.Sprintf("found a comment or review by %s at %s", p.User.Login, p.at().UTC().Format(time.RFC3339)), nil
				}
			}
			u = nextLink(resp.Header.Get("Link"))
		}
	}
	who := "anyone"
	if g.Author != "" {
		who = g.Author
	}
	return "", fmt.Errorf("no comment or review by %s on #%s since the job started, so the job reported success without posting", who, pr)
}

func sameHost(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	return errA == nil && errB == nil && ua.Scheme == ub.Scheme && ua.Hostname() == ub.Hostname() && port(ua) == port(ub)
}

func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "http" {
		return "80"
	}
	return "443"
}

var linkNext = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

func nextLink(h string) string {
	if m := linkNext.FindStringSubmatch(h); m != nil {
		return m[1]
	}
	return ""
}

// Settings a job may legitimately pass on; every other DEPLOYVOUCH_ variable is treated as secret.
var settingVars = map[string]bool{"DEPLOYVOUCH_ACTOR": true, "DEPLOYVOUCH_POLICY_REF": true, "DEPLOYVOUCH_STARTED_AT": true}

// WithoutSecrets drops DEPLOYVOUCH_ secrets (key, approvals, tokens) and the named variables from
// the environment of the job being checked. Names are compared without case, as Windows does.
// A same-user process can still read its parent's memory; see the README.
func WithoutSecrets(env []string, withhold ...string) []string {
	drop := map[string]bool{}
	for _, n := range withhold {
		drop[strings.ToUpper(n)] = true
	}
	out := env[:0:0]
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		up := strings.ToUpper(name)
		if drop[up] || (strings.HasPrefix(up, "DEPLOYVOUCH_") && !settingVars[up]) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// Withheld lists what the job must not see: the github_comment tokens and the spec's withhold list.
func Withheld(s Spec) []string {
	out := append([]string{}, s.Withhold...)
	for _, c := range s.Checks {
		if c.GitHubComment != nil {
			out = append(out, c.GitHubComment.tokenEnv())
		}
	}
	return out
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
