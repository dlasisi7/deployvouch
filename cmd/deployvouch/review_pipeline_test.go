package main

import "testing"

func TestReviewPipeline(t *testing.T) {
	for _, c := range []struct {
		github, gitlab string
		want           bool
	}{
		{"pull_request", "", true},
		{"pull_request_target", "", true},
		{"push", "", false},
		{"", "merge_request_event", true},
		{"", "external_pull_request_event", true},
		{"", "parent_pipeline", true},
		{"", "push", false},
		{"", "schedule", false},
		{"", "", false},
	} {
		if got := reviewPipeline(c.github, c.gitlab); got != c.want {
			t.Errorf("reviewPipeline(%q, %q) = %v, want %v", c.github, c.gitlab, got, c.want)
		}
	}
}
