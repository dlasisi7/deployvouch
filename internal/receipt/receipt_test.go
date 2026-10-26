package receipt

import (
	"os"
	"strings"
	"testing"
)

func TestSealCheckAndTamper(t *testing.T) {
	t.Setenv("SHIPWITNESS_ACTOR", "agent:claude-code")
	r, err := New("gate", "test", "deny", map[string]string{"plan_sha256": "abc"})
	if err != nil {
		t.Fatal(err)
	}
	key := []byte("secret")
	if err := r.Seal(key); err != nil {
		t.Fatal(err)
	}
	if r.Actor.Kind != "agent" || r.Actor.Name != "claude-code" {
		t.Errorf("actor %+v", r.Actor)
	}

	path, err := r.Write(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	back, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := back.Check(key); err != nil {
		t.Fatalf("round trip should verify: %v", err)
	}
	if err := back.Check([]byte("wrong")); err == nil {
		t.Error("wrong key should fail")
	}

	raw, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(raw), `"outcome": "deny"`, `"outcome": "allow"`, 1)), 0o644)
	edited, _ := Read(path)
	if err := edited.Check(nil); err != ErrTampered {
		t.Errorf("edited outcome should be detected, got %v", err)
	}
}

func TestDetectGitHub(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REPOSITORY", "me/infra")
	t.Setenv("GITHUB_RUN_ID", "99")
	t.Setenv("GITHUB_SERVER_URL", "https://github.com")
	t.Setenv("GITHUB_REF", "refs/pull/12/merge")
	t.Setenv("GITHUB_ACTOR", "jdoe")
	t.Setenv("SHIPWITNESS_ACTOR", "")
	ci := DetectCI()
	if ci.Provider != "github" || ci.PullRequest != "12" || ci.JobURL != "https://github.com/me/infra/actions/runs/99" {
		t.Errorf("ci %+v", ci)
	}
	if a := detectActor(ci); a.Kind != "human" || a.Name != "jdoe" {
		t.Errorf("actor %+v", a)
	}
}

func TestBranchNamedMergeIsNotAPullRequest(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REF", "refs/heads/release/merge")
	if pr := DetectCI().PullRequest; pr != "" {
		t.Errorf("a branch is not a pull request, got %q", pr)
	}
}
