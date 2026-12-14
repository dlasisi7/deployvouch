package docs_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/dlasisi7/deployvouch/docs"
	"github.com/dlasisi7/deployvouch/internal/verify"
)

func TestOfflineTopics(t *testing.T) {
	for title, phrase := range map[string]string{
		"verify":         "--since DURATION | --started-at TIME",
		"receipt verify": "--public-key",
		"history":        "--environment",
		"exits":          "Wrapped command failed",
		"env":            "DEPLOYVOUCH_SIGNING_KEY",
	} {
		body, ok := docs.Topic(title)
		if !ok || !strings.Contains(body, phrase) || strings.Contains(body, "```") {
			t.Errorf("incomplete offline topic %q", title)
		}
	}
	if _, ok := docs.Topic("verif"); ok {
		t.Fatal("partial command resolved to a different help topic")
	}
}

// Load complete examples with the production parser, without running external probes.
func TestHandbookCheckExamples(t *testing.T) {
	for _, key := range []string{"API_TOKEN", "GIT_SHA", "WEB_IMAGE", "PLAN_SHA256"} {
		t.Setenv(key, "fixture")
	}
	pattern := regexp.MustCompile("(?ms)^```yaml\\n(.*?)^```$")
	file := filepath.Join(t.TempDir(), "checks.yaml")
	for _, source := range []string{"checks.md", "workflows.md"} {
		b, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		blocks := pattern.FindAllSubmatch(b, -1)
		if len(blocks) == 0 {
			t.Fatalf("no YAML examples in %s", source)
		}
		for i, match := range blocks {
			if strings.HasPrefix(string(match[1]), "- name:") {
				continue // GitHub Actions step
			}
			if err := os.WriteFile(file, match[1], 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := verify.Load(file); err != nil {
				t.Errorf("%s YAML example %d: %v", source, i+1, err)
			}
		}
	}
}
