package verify

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func load(t *testing.T, yaml string) Spec {
	t.Helper()
	path := filepath.Join(t.TempDir(), "checks.yaml")
	os.WriteFile(path, []byte(yaml), 0o644)
	s, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestFileMustBeNewAndNonEmpty(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "old.sql")
	os.WriteFile(old, []byte("data"), 0o644)
	past := time.Now().Add(-time.Hour)
	os.Chtimes(old, past, past)
	empty := filepath.Join(dir, "empty.sql")
	os.WriteFile(empty, nil, 0o644)

	rep := Run(load(t, fmt.Sprintf(`checks:
  - name: stale backup
    file: { path: %s, newer_than_start: true }
  - name: empty backup
    file: { path: %s }
  - name: missing
    file: { path: %s/nope }
`, old, empty, dir)), time.Now())
	if rep.Passed {
		t.Fatal("all three should fail")
	}
	for _, c := range rep.Checks {
		if c.Passed {
			t.Errorf("%s passed: %s", c.Name, c.Detail)
		}
	}
	if !strings.Contains(rep.Checks[0].Detail, "before this job started") {
		t.Errorf("stale message: %s", rep.Checks[0].Detail)
	}
}

func TestCommandNumber(t *testing.T) {
	rep := Run(load(t, `checks:
  - name: rows synced
    command: { run: "echo 0", number_min: 1 }
  - name: rows ok
    command: { run: "echo 1500", number_min: 1 }
`), time.Now())
	if rep.Checks[0].Passed || !rep.Checks[1].Passed {
		t.Errorf("got %+v", rep.Checks)
	}
}

func TestHTTPWithRetry(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls < 3 {
			fmt.Fprint(w, `{"version":"old"}`)
			return
		}
		fmt.Fprint(w, `{"version":"abc123"}`)
	}))
	defer srv.Close()
	t.Setenv("WANT", "abc123")
	rep := Run(load(t, `checks:
  - name: new version live
    http: { url: `+srv.URL+`, body_contains: "${WANT}" }
    retry: { attempts: 3, interval: 10ms }
`), time.Now())
	if !rep.Passed || rep.Checks[0].Attempts != 3 {
		t.Errorf("want pass on attempt 3, got %+v", rep.Checks[0])
	}
}

func TestGitHubComment(t *testing.T) {
	start := time.Now().UTC()
	posted := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer t" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/repos/me/infra/issues/7/comments":
			fmt.Fprintf(w, `[{"body":"old review","created_at":%q,"user":{"login":"review-bot"}}]`, start.Add(-time.Hour).Format(time.RFC3339))
		case "/repos/me/infra/pulls/7/reviews":
			if posted {
				fmt.Fprintf(w, `[{"body":"LGTM with notes","submitted_at":%q,"user":{"login":"review-bot"}}]`, start.Add(time.Minute).Format(time.RFC3339))
				return
			}
			fmt.Fprint(w, `[]`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	t.Setenv("DEPLOYVOUCH_GITHUB_TOKEN", "t")
	spec := load(t, `checks:
  - name: reviewer posted
    github_comment: { api: `+srv.URL+`, repo: me/infra, pull_request: "7", author: review-bot }
`)
	rep := Run(spec, start)
	if rep.Passed || !strings.Contains(rep.Checks[0].Detail, "reported success without posting") {
		t.Fatalf("an old comment must not count as this run's review: %+v", rep.Checks[0])
	}
	posted = true
	if rep := Run(spec, start); !rep.Passed {
		t.Errorf("a review submitted after the start should pass: %+v", rep.Checks[0])
	}
}

func TestLoadRejectsAmbiguousChecks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(path, []byte("checks:\n  - name: two kinds\n    file: { path: a }\n    command: { run: 'true' }\n"), 0o644)
	if _, err := Load(path); err == nil {
		t.Error("a check with two kinds should be rejected")
	}
}

func TestExpansionLeavesShellAlone(t *testing.T) {
	t.Setenv("SHA", "abc123")
	s := load(t, `checks:
  - name: version ${SHA}
    http: { url: "https://x/${SHA}", body_contains: "costs $$5" }
  - name: probe
    command: { run: "echo a b | awk '{print $2}'", stdout_contains: b }
`)
	if s.Checks[0].Name != "version abc123" || s.Checks[0].HTTP.URL != "https://x/abc123" || s.Checks[0].HTTP.BodyContains != "costs $5" {
		t.Errorf("expansion: %+v %+v", s.Checks[0], s.Checks[0].HTTP)
	}
	if !strings.Contains(s.Checks[1].Command.Run, "$2") {
		t.Fatalf("$2 in a probe must survive: %q", s.Checks[1].Command.Run)
	}
	if rep := Run(Spec{Checks: s.Checks[1:]}, time.Now()); !rep.Passed {
		t.Errorf("awk probe should pass: %+v", rep.Checks)
	}
}

func TestAgeChecksNeedAStartTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	os.WriteFile(path, []byte("x"), 0o644)
	rep := Run(load(t, "checks:\n  - file: { path: "+path+", newer_than_start: true }\n"), time.Time{})
	if rep.Passed || !strings.Contains(rep.Checks[0].Detail, "start time") {
		t.Errorf("no start time must fail clearly, got %+v", rep.Checks[0])
	}
}

func TestDirectoryAgeAndSize(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "old.bak")
	os.WriteFile(f, []byte("data"), 0o644)
	past := time.Now().Add(-time.Hour)
	os.Chtimes(f, past, past)
	rep := Run(load(t, "checks:\n  - file: { path: "+dir+", newer_than_start: true }\n  - file: { path: "+dir+", min_bytes: 100 }\n"), time.Now())
	if rep.Checks[0].Passed || rep.Checks[1].Passed {
		t.Errorf("a stale or too-small directory must fail: %+v", rep.Checks)
	}
}

func TestNestedBackupDirAndBackgroundProbe(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "2026-10-26"), 0o755)
	os.WriteFile(filepath.Join(dir, "2026-10-26", "db.sql.gz"), []byte("backup"), 0o644)
	t.Setenv("WANT", "42")
	rep := Run(load(t, "checks:\n  - file: { path: "+dir+", newer_than_start: true }\n  - command: { run: \"sleep 30 & echo 42\", stdout_contains: \"${WANT}\", timeout: 20s }\n"), time.Now().Add(-time.Minute))
	if !rep.Passed {
		t.Errorf("nested backup and a probe with a background child should pass: %+v", rep.Checks)
	}
}

func TestGitHubCommentPaginatesAndUsesSince(t *testing.T) {
	start := time.Now().UTC()
	var sawSince bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/repos/me/infra/issues/9/comments":
			sawSince = r.URL.Query().Get("since") != ""
			fmt.Fprint(w, `[]`)
		case r.URL.Path == "/repos/me/infra/pulls/9/reviews" && r.URL.Query().Get("page") == "":
			w.Header().Set("Link", `<`+"http://"+r.Host+`/repos/me/infra/pulls/9/reviews?page=2>; rel="next"`)
			fmt.Fprintf(w, `[{"body":"old","submitted_at":%q,"user":{"login":"bot"}}]`, start.Add(-time.Hour).Format(time.RFC3339))
		case r.URL.Path == "/repos/me/infra/pulls/9/reviews":
			fmt.Fprintf(w, `[{"body":"new","submitted_at":%q,"user":{"login":"bot"}}]`, start.Add(time.Minute).Format(time.RFC3339))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	rep := Run(load(t, "checks:\n  - github_comment: { api: "+srv.URL+", repo: me/infra, pull_request: \"9\", author: bot }\n"), start)
	if !rep.Passed || !sawSince {
		t.Errorf("the new review is on page 2 and comments should use since: passed=%v since=%v %+v", rep.Passed, sawSince, rep.Checks)
	}
}

func TestStdoutMatchesQuotesEnv(t *testing.T) {
	t.Setenv("VERSION", "1.2.3")
	rep := Run(load(t, "checks:\n  - command: { run: \"echo 1x2y3\", stdout_matches: \"^${VERSION}$\" }\n  - command: { run: \"echo 1.2.3\", stdout_matches: \"^${VERSION}$\" }\n"), time.Now())
	if rep.Checks[0].Passed || !rep.Checks[1].Passed {
		t.Errorf("dots in VERSION must match literally: %+v", rep.Checks)
	}
}

func TestProbesSeeTheCheckersEnvironment(t *testing.T) {
	t.Setenv("API_TOKEN", "secret")
	spec := Spec{Withhold: []string{"API_TOKEN"}, Checks: []Check{
		{Name: "probe", Command: &CommandCheck{Run: `test -n "$API_TOKEN"`}},
	}}
	if rep := Run(spec, time.Now()); !rep.Checks[0].Passed {
		t.Errorf("probes are part of the checker and should keep API_TOKEN: %+v", rep.Checks[0])
	}
}

func TestUnknownKeysAndHeaderWarning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(path, []byte("withold: [API_TOKEN]\nchecks:\n  - file: { path: a }\n"), 0o644)
	if _, err := Load(path); err == nil {
		t.Error("a misspelled withhold must be an error")
	}
	s := load(t, "checks:\n  - name: api\n    http: { url: https://x, headers: { Authorization: \"Bearer ${API_TOKEN}\", X-Lit: \"$${HOME}\" } }\n")
	if len(s.Warnings) != 1 || !strings.Contains(s.Warnings[0], "API_TOKEN") {
		t.Errorf("want one warning for API_TOKEN, got %v", s.Warnings)
	}
	t.Setenv("GH_PAT", "x")
	if s := load(t, "checks:\n  - github_comment: { pull_request: \"1\", token_env: GH_PAT }\n  - http: { url: \"https://x/?t=${GH_PAT}\", headers: { A: \"${GH_PAT}\" } }\n"); len(s.Warnings) != 0 {
		t.Errorf("a token the comment check withholds needs no warning: %v", s.Warnings)
	}
	empty := filepath.Join(t.TempDir(), "e.yaml")
	os.WriteFile(empty, []byte("# nothing yet\n"), 0o644)
	if _, err := Load(empty); err == nil || !strings.Contains(err.Error(), "no checks defined") {
		t.Errorf("an empty file should say no checks defined, got %v", err)
	}
	if s := load(t, "withhold: [api_token]\nchecks:\n  - http: { url: https://x, headers: { Authorization: \"Bearer ${API_TOKEN}\" } }\n"); len(s.Warnings) != 0 {
		t.Errorf("a withheld header variable needs no warning: %v", s.Warnings)
	}
}
