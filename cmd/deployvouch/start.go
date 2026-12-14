package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dlasisi7/deployvouch/internal/receipt"
	"github.com/dlasisi7/deployvouch/internal/verify"
	"gopkg.in/yaml.v3"
)

func demo(args []string) error {
	if len(args) == 1 && args[0] == "api" {
		return demoAPI(os.Stdout)
	}
	if len(args) > 0 {
		return errors.New("usage: dv demo [api]")
	}
	var corrected atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sha := "4b17fd2"
		if corrected.Load() {
			sha = "7a89b98"
		}
		fmt.Fprintf(w, `{"sha":%q}`, sha)
	}))
	defer server.Close()
	var expected any = "7a89b98"
	spec := verify.Spec{Project: "demo", Environment: "loopback", Checks: []verify.Check{{Name: "Release served to customers", Service: "checkout", HTTP: &verify.HTTPCheck{URL: server.URL, JSON: []verify.Assert{{Path: "sha", Equals: &expected}}}}}}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	for _, fixed := range []bool{false, true} {
		corrected.Store(fixed)
		fmt.Println("Simulated pipeline exited 0. Checking the local endpoint for 7a89b98…")
		r := verify.Run(spec, time.Now())
		printChecks(r)
		if r.Passed != fixed || (!fixed && !strings.Contains(r.Checks[0].Detail, "4b17fd2")) {
			return errors.New("unexpected demo response")
		}
		outcome := "silent_failure"
		if fixed {
			outcome = "verified"
		}
		statement, err := receipt.New("demo", version, outcome, r, []receipt.Subject{{Name: "expected-release", Digest: map[string]string{"sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(expected.(string))))}}})
		if err != nil {
			return err
		}
		envelope, err := statement.Seal(key)
		if err != nil {
			return err
		}
		if _, err = envelope.Open(pub); err != nil {
			return err
		}
		if !fixed {
			fmt.Println("Caught the stale release. Switching the fixture to the intended version…")
		}
	}
	fmt.Println("Verified 7a89b98 and checked both receipt signatures with a temporary key. Try dv init --url https://your-service.example/version")
	return nil
}

func endpoint(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Hostname() != "" && u.User == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Fragment == ""
}
func initChecks(args []string) error {
	f := flag.NewFlagSet("init", flag.ContinueOnError)
	link := f.String("url", "", "version endpoint returning JSON with a sha field")
	file := f.String("file", "", "local release JSON with a sha field")
	project := f.String("project", "app", "project label")
	env := f.String("environment", "local", "target environment")
	service := f.String("service", "web", "service label")
	write := f.Bool("write", false, "create the file exclusively")
	out := f.String("out", "deployvouch.checks.yaml", "destination for --write")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || (*link != "" && *file != "") {
		return errors.New("choose --url or --file")
	}
	for _, v := range []string{*project, *service, *env} {
		if !verify.Label.MatchString(v) {
			return errors.New("invalid project, environment or service")
		}
	}
	kind, target := "file", map[string]any{"path": "release.json"}
	switch {
	case *link != "":
		if !endpoint(*link) {
			return errors.New("use an absolute HTTP(S) URL without embedded credentials")
		}
		kind, target = "http", map[string]any{"url": *link, "timeout": "5s", "max_latency": "2s"}
	case *file != "":
		target["path"] = *file
	default:
		for _, p := range []string{"dist/release.json", "build/release.json", "release.json"} {
			if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
				target["path"] = p
				break
			}
		}
	}
	target["json"] = []any{map[string]string{"path": "sha", "equals": "${GIT_SHA}"}}
	data, err := yaml.Marshal(map[string]any{"project": *project, "environment": *env, "checks": []any{map[string]any{"name": "Release matches intended commit", "service": *service, kind: target}}})
	if err != nil {
		return err
	}
	if !*write {
		_, err = os.Stdout.Write(data)
		return err
	}
	fd, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = fd.Write(data)
	closeErr := fd.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	fmt.Fprintf(os.Stderr, "Created %s. Set GIT_SHA to the intended commit, then run dv doctor --checks %q.\n", *out, *out)
	return nil
}

func doctor(args []string) error {
	f := flag.NewFlagSet("doctor", flag.ContinueOnError)
	path := f.String("checks", "deployvouch.checks.yaml", "checks file")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected doctor arguments")
	}
	key, err := signingKey()
	if err != nil {
		return err
	}
	if s := os.Getenv("DEPLOYVOUCH_PUBLIC_KEY"); s != "" {
		pub, err := receipt.ParsePublicKey(s)
		if err != nil {
			return err
		}
		if key != nil && !pub.Equal(key.Public()) {
			return errors.New("public and signing keys do not match")
		}
	}
	if key == nil {
		fmt.Println("Signing disabled. Receipts will be unsigned.")
	} else {
		fmt.Println("Signing key configured.")
	}
	spec, err := verify.Load(*path)
	if err != nil {
		return err
	}
	for _, w := range spec.Warnings {
		fmt.Println("Warning:", w)
	}
	var issues []error
	for i, c := range spec.Checks {
		problem := func(msg string) { issues = append(issues, fmt.Errorf("check %d: %s", i+1, msg)) }
		if err := c.Preflight(); err != nil {
			problem(err.Error())
		}
		if c.HTTP != nil && !endpoint(c.HTTP.URL) {
			problem("invalid HTTP endpoint")
		}
		var paths []string
		var bin string
		switch {
		case c.File != nil:
			paths = []string{c.File.Path}
		case c.Fleet != nil:
			paths = []string{c.Fleet.Expected, c.Fleet.Observed}
		case c.Command != nil:
			bin = "sh"
		case c.K8sResource != nil:
			bin = "kubectl"
		case c.AWSResource != nil:
			bin = "aws"
		case c.GCPResource != nil:
			bin = "gcloud"
		case c.TerraformApplied != nil:
			t := c.TerraformApplied
			paths = []string{t.Plan, t.State}
			if t.Dir != "" {
				bin = "terraform"
				paths[1] = t.Dir
			}
		}
		if bin != "" {
			if _, err := exec.LookPath(bin); err != nil {
				problem(bin + " missing from PATH")
			}
		}
		for _, p := range paths {
			if _, err := os.Stat(p); err != nil {
				problem("evidence path unavailable. Produce the artifact before verification.")
			}
		}
	}
	if len(issues) > 0 {
		return errors.Join(issues...)
	}
	unit := "checks"
	if len(spec.Checks) == 1 {
		unit = "check"
	}
	fmt.Printf("%d %s configured. No probes executed.\n", len(spec.Checks), unit)
	return nil
}
