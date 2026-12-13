package receipt

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

func TestSealOpenAndTamper(t *testing.T) {
	t.Setenv("DEPLOYVOUCH_ACTOR", "agent:deploy-bot")
	t.Setenv("GITHUB_ACTIONS", "")
	subj := []Subject{{Name: "plan.json", Digest: map[string]string{"sha256": "abc"}}}
	s, err := New("gate", "test", "deny", map[string]string{"plan_sha256": "abc"}, subj)
	if err != nil {
		t.Fatal(err)
	}
	if s.Predicate.Actor.Kind != "agent" || s.Predicate.Actor.Name != "deploy-bot" {
		t.Errorf("actor %+v", s.Predicate.Actor)
	}
	privB64, pubB64, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := ParsePrivateKey(privB64)
	pub, _ := ParsePublicKey(pubB64)
	env, err := s.Seal(priv)
	if err != nil {
		t.Fatal(err)
	}
	path, err := Write(t.TempDir(), s, env)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := back.Open(pub)
	if err != nil {
		t.Fatalf("round trip should verify: %v", err)
	}
	if got.Type != StatementType || got.Subject[0].Digest["sha256"] != "abc" || got.Predicate.Outcome != "deny" {
		t.Errorf("statement %+v", got)
	}

	_, otherB64, _ := GenerateKey()
	other, _ := ParsePublicKey(otherB64)
	if _, err := back.Open(other); err == nil {
		t.Error("another key must not verify")
	}

	payload, _ := base64.StdEncoding.DecodeString(back.Payload)
	back.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(payload), `"outcome":"deny"`, `"outcome":"allow"`, 1)))
	if _, err := back.Open(pub); err == nil {
		t.Error("an edited outcome must not verify")
	}
}

func TestUnsignedReceipt(t *testing.T) {
	s, err := New("verify", "test", "verified", struct{}{}, []Subject{{Name: "c.yaml", Digest: map[string]string{"sha256": "1"}}})
	if err != nil {
		t.Fatal(err)
	}
	env, _ := s.Seal(nil)
	if _, err := env.Open(nil); err != nil {
		t.Errorf("unsigned receipts can be read without a key: %v", err)
	}
	_, pubB64, _ := GenerateKey()
	pub, _ := ParsePublicKey(pubB64)
	if _, err := env.Open(pub); err != ErrUnsigned {
		t.Errorf("with a key, an unsigned receipt must fail, got %v", err)
	}
}

func TestNeedsSubject(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "")
	if _, err := New("verify", "test", "verified", struct{}{}, nil); err == nil {
		t.Error("a receipt with no subject is not a valid in-toto statement")
	}
}

func TestOldFormatIsRefused(t *testing.T) {
	p := t.TempDir() + "/old.json"
	os.WriteFile(p, []byte(`{"schema":"deployvouch.receipt/v1","outcome":"allow"}`), 0o644)
	if _, err := Read(p); err == nil {
		t.Error("a v0.1 receipt must not be read as valid")
	}
}

func TestDetectGitHub(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REPOSITORY", "me/infra")
	t.Setenv("GITHUB_RUN_ID", "99")
	t.Setenv("GITHUB_SERVER_URL", "https://github.com")
	t.Setenv("GITHUB_REF", "refs/pull/12/merge")
	t.Setenv("GITHUB_ACTOR", "jdoe")
	t.Setenv("GITHUB_SHA", "deadbeef")
	t.Setenv("DEPLOYVOUCH_ACTOR", "")
	ci := DetectCI()
	if ci.Provider != "github" || ci.PullRequest != "12" || ci.JobURL != "https://github.com/me/infra/actions/runs/99" {
		t.Errorf("ci %+v", ci)
	}
	if a := detectActor(ci); a.Kind != "human" || a.Name != "jdoe" {
		t.Errorf("actor %+v", a)
	}
	s, err := New("run", "test", "verified", struct{}{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Subject[0].Name != "git+https://github.com/me/infra" || s.Subject[0].Digest["gitCommit"] != "deadbeef" {
		t.Errorf("the commit should be a subject: %+v", s.Subject)
	}
}

func TestBranchNamedMergeIsNotAPullRequest(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REF", "refs/heads/release/merge")
	if pr := DetectCI().PullRequest; pr != "" {
		t.Errorf("a branch is not a pull request, got %q", pr)
	}
}

func TestReceiptFromBeforeTheRenameStillOpens(t *testing.T) {
	priv, pub, _ := GenerateKey()
	key, _ := ParsePrivateKey(priv)
	s, err := New("verify", "0.2.0", "verified", map[string]string{}, []Subject{{Name: "x", Digest: map[string]string{"sha256": "00"}}})
	if err != nil {
		t.Fatal(err)
	}
	s.PredicateType = oldPredicateType
	env, err := s.Seal(key)
	if err != nil {
		t.Fatal(err)
	}
	pk, _ := ParsePublicKey(pub)
	if _, err := env.Open(pk); err != nil {
		t.Errorf("a receipt written under the old name should verify: %v", err)
	}
}

func TestGitLabRevision(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "")
	t.Setenv("GITLAB_CI", "true")
	t.Setenv("CI_PROJECT_PATH", "team/shop")
	t.Setenv("CI_MERGE_REQUEST_IID", "45")
	t.Setenv("CI_SERVER_URL", "https://gitlab.example")
	t.Setenv("CI_COMMIT_SHA", strings.Repeat("a", 40))
	s, err := New("verify", "dev", "verified", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Predicate.CI.Provider != "gitlab" || s.Predicate.CI.PullRequest != "45" || s.Subject[0].Name != "git+https://gitlab.example/team/shop" || s.Subject[0].Digest["gitCommit"] != strings.Repeat("a", 40) {
		t.Fatal(s)
	}
}
