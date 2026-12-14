package examples

import (
	"os"
	"strings"
	"testing"
)

func TestRoleGuides(t *testing.T) {
	rows, err := Catalog()
	if err != nil || len(rows) == 0 {
		t.Fatalf("empty or invalid catalog: %v", err)
	}
	index, err := os.ReadFile("../docs/roles.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		t.Run(row.ID, func(t *testing.T) {
			selected, err := Select(row.ID)
			if err != nil || len(selected) != 1 || selected[0] != row {
				t.Fatalf("ambiguous or unreachable example %q", row.ID)
			}
			if !strings.Contains(string(index), "`dv demo "+row.ID+"`") {
				t.Errorf("%s is missing from the handbook", row.ID)
			}
			lesson, err := row.Run()
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range []string{row.Role, row.Title, row.Situation, row.Evidence, row.Revised, row.Fix,
				row.Other, row.Why, row.Success, row.Next, lesson.Project, lesson.First.Detail, lesson.Second.Detail} {
				if strings.TrimSpace(s) == "" {
					t.Fatalf("incomplete walkthrough for %s", row.ID)
				}
			}
			if row.Evidence == row.Revised || row.Fix == row.Other {
				t.Error("decision and evidence must have distinct alternatives")
			}
			guide := lesson.Guide()
			for _, command := range []string{lesson.First.Command, lesson.Second.Command, lesson.Project} {
				if !strings.Contains(guide, command) {
					t.Errorf("missing command in exported README: %s", command)
				}
			}
			changed := row
			changed.Exit = 0
			if _, err := changed.Run(); err == nil {
				t.Error("a missing initial failure must invalidate a demo")
			}
		})
	}
}

func TestRoleSelection(t *testing.T) {
	for alias, want := range map[string]string{
		"K8s": "kubernetes", "sysadmin": "backup", "CI": "devops", "developer": "api",
		"manager": "release", "agent": "agents", "oncall": "sre", "compliance": "audit",
	} {
		rows, err := Select(alias)
		if err != nil || len(rows) != 1 || rows[0].ID != want {
			t.Errorf("expected only %q for %q", want, alias)
		}
	}
	cloud, err := Select("cloud")
	if err != nil || len(cloud) != 3 || cloud[0].ID != "aws" || cloud[1].ID != "azure" || cloud[2].ID != "gcp" {
		t.Error("unexpected cloud examples")
	}
	if _, err := Select("invalid"); err == nil {
		t.Error("unknown roles must not run any examples")
	}
}

func TestAuditRequiresAuthenticFailure(t *testing.T) {
	rows, err := Select("audit")
	if err != nil || len(rows) != 1 {
		t.Fatal("audit example unavailable")
	}
	lesson, err := rows[0].Run()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lesson.Second.Detail, "silent_failure") || !strings.Contains(lesson.Success, "hold") {
		t.Fatal("a valid signature cannot change the outcome")
	}
	lesson.Files["original.json"] = lesson.Files["edited.json"]
	if step, err := lesson.evaluate(true); err == nil && step.Code == 0 {
		t.Error("an edited receipt passed as the original")
	}
	lesson.Files["edited.json"] = []byte("invalid")
	if _, err := lesson.evaluate(false); err == nil {
		t.Error("a parse error must not count as the expected signature failure")
	}
}
