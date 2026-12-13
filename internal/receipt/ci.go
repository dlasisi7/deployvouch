package receipt

import (
	"os"
	"strings"
)

type CI struct {
	Provider    string `json:"provider"`
	Project     string `json:"project,omitempty"`
	Pipeline    string `json:"pipeline,omitempty"`
	Job         string `json:"job,omitempty"`
	JobURL      string `json:"job_url,omitempty"`
	Commit      string `json:"commit,omitempty"`
	Ref         string `json:"ref,omitempty"`
	PullRequest string `json:"pull_request,omitempty"`
	TriggeredBy string `json:"triggered_by,omitempty"`
}

func DetectCI() CI {
	e := os.Getenv
	switch {
	case e("GITHUB_ACTIONS") == "true":
		ci := CI{
			Provider: "github", Project: e("GITHUB_REPOSITORY"), Pipeline: e("GITHUB_RUN_ID"), Job: e("GITHUB_JOB"),
			Commit: e("GITHUB_SHA"), Ref: e("GITHUB_REF_NAME"), TriggeredBy: e("GITHUB_ACTOR"),
		}
		if ci.Project != "" && ci.Pipeline != "" {
			ci.JobURL = strings.TrimSuffix(e("GITHUB_SERVER_URL"), "/") + "/" + ci.Project + "/actions/runs/" + ci.Pipeline
		}
		if ref := e("GITHUB_REF"); strings.HasPrefix(ref, "refs/pull/") && strings.HasSuffix(ref, "/merge") {
			ci.PullRequest = strings.TrimSuffix(strings.TrimPrefix(ref, "refs/pull/"), "/merge")
		}
		return ci
	case e("GITLAB_CI") == "true":
		return CI{
			Provider: "gitlab", Project: e("CI_PROJECT_PATH"), Pipeline: e("CI_PIPELINE_ID"),
			Job: e("CI_JOB_ID"), JobURL: e("CI_JOB_URL"), Commit: e("CI_COMMIT_SHA"),
			Ref: e("CI_COMMIT_REF_NAME"), PullRequest: e("CI_MERGE_REQUEST_IID"),
			TriggeredBy: e("GITLAB_USER_LOGIN"),
		}
	}
	return CI{Provider: "local"}
}

func detectActor(ci CI) Actor {
	if a := os.Getenv("DEPLOYVOUCH_ACTOR"); a != "" {
		if kind, name, ok := strings.Cut(a, ":"); ok {
			return Actor{Kind: kind, Name: name}
		}
		return Actor{Kind: "unknown", Name: a}
	}
	if ci.TriggeredBy != "" {
		return Actor{Kind: "human", Name: ci.TriggeredBy}
	}
	if u := os.Getenv("USER"); u != "" {
		return Actor{Kind: "human", Name: u}
	}
	return Actor{Kind: "unknown"}
}
