package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var (
	kubectlCLI = "kubectl"
	gcloudCLI  = "gcloud"

	klogLine       = regexp.MustCompile(`^[EWIF]\d{4} `)
	projectMissing = regexp.MustCompile(`projects/[^/'"\s]+['"]? (was not found|not found|does not exist)`)
)

// readCLI runs a read-only CLI call. A failure that isn't "not found" means nothing was
// verified, so it is never treated as the resource being absent.
func readCLI(bin, what string, timeout time.Duration, notFound func(stderr string) bool, args ...string) (out []byte, missing bool, err error) {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// gcloud is a wrapper around a child process that can outlive it and hold the output open.
	cmd.WaitDelay = 3 * time.Second
	runErr := cmd.Run()
	if errors.Is(runErr, exec.ErrWaitDelay) {
		runErr = nil
	}
	if ctx.Err() != nil {
		return nil, false, fmt.Errorf("reading %s timed out after %s", what, timeout)
	}
	if runErr != nil {
		var ee *exec.ExitError
		if !errors.As(runErr, &ee) {
			return nil, false, fmt.Errorf("could not run %s: %v", bin, runErr)
		}
		if notFound(stderr.String()) {
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("could not read %s: %s", what, errorLine(stderr.String()))
	}
	return stdout.Bytes(), false, nil
}

// errorLine skips the log lines kubectl prints before it says what went wrong.
func errorLine(stderr string) string {
	for _, line := range strings.Split(stderr, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !klogLine.MatchString(line) {
			return line
		}
	}
	return firstLine(stderr)
}

func judge(what string, raw []byte, missing, wantAbsent bool, expect []Assert) (string, error) {
	switch {
	case missing && wantAbsent:
		return what + " does not exist", nil
	case missing:
		return "", fmt.Errorf("%s does not exist", what)
	case wantAbsent:
		return "", fmt.Errorf("%s still exists", what)
	}
	if err := checkJSON(raw, expect); err != nil {
		return "", fmt.Errorf("%s: %v", what, err)
	}
	if len(expect) == 0 {
		return what + " exists", nil
	}
	return fmt.Sprintf("%s exists and meets %d expectation(s)", what, len(expect)), nil
}

// K8sResourceCheck reads one object with kubectl and checks it. It needs kubectl and
// credentials that can read the object.
type K8sResourceCheck struct {
	Kind       string `yaml:"kind"`
	Name       string `yaml:"name"`
	Namespace  string `yaml:"namespace"`
	Context    string `yaml:"context"`
	Kubeconfig string `yaml:"kubeconfig"`
	Absent     bool   `yaml:"absent"`
	// RolledOut passes only when a Deployment, StatefulSet or DaemonSet has finished rolling out.
	RolledOut bool          `yaml:"rolled_out"`
	Expect    []Assert      `yaml:"expect"`
	Timeout   time.Duration `yaml:"timeout"`
}

func (k *K8sResourceCheck) check() (string, error) {
	if strings.HasPrefix(k.Kind, "-") || strings.HasPrefix(k.Name, "-") {
		return "", errors.New("kind and name can't start with a dash")
	}
	what := k.Kind + " " + k.Name
	args := []string{"get", k.Kind, k.Name, "-o", "json"}
	if k.Namespace != "" {
		args = append(args, "--namespace", k.Namespace)
		what = k.Kind + " " + k.Namespace + "/" + k.Name
	}
	if k.Context != "" {
		args = append(args, "--context", k.Context)
	}
	if k.Kubeconfig != "" {
		args = append(args, "--kubeconfig", k.Kubeconfig)
	}
	// An unknown kind or a missing namespace permission is not the same as the object being gone.
	notFound := func(stderr string) bool { return strings.Contains(stderr, "Error from server (NotFound)") }
	raw, missing, err := readCLI(kubectlCLI, what, k.Timeout, notFound, args...)
	if err != nil {
		return "", err
	}
	msg, err := judge(what, raw, missing, k.Absent, k.Expect)
	if err == nil && missing && k.Namespace != "" {
		// kubectl answers "not found" for any name in a namespace that doesn't exist, so a
		// typo in the namespace would pass. A reader who may not look at namespaces is told so.
		nsArgs := []string{"get", "namespace", k.Namespace, "-o", "name"}
		nsArgs = append(nsArgs, args[5:]...)
		_, nsMissing, nsErr := readCLI(kubectlCLI, "namespace "+k.Namespace, k.Timeout, notFound, nsArgs...)
		switch {
		case nsMissing:
			return "", fmt.Errorf("namespace %s does not exist, so nothing was checked", k.Namespace)
		case nsErr != nil:
			msg += " (could not confirm that namespace " + k.Namespace + " exists)"
		}
	}
	if err != nil || !k.RolledOut {
		return msg, err
	}
	done, err := rolledOut(raw)
	if err != nil {
		return "", fmt.Errorf("%s: %v", what, err)
	}
	return fmt.Sprintf("%s finished rolling out (%s)", what, done), nil
}

func rolledOut(raw []byte) (string, error) {
	var o struct {
		Kind     string
		Metadata struct{ Generation int64 }
		Spec     struct {
			Replicas       *int64
			UpdateStrategy struct {
				Type          string
				RollingUpdate struct{ Partition int64 }
			}
		}
		Status struct {
			ObservedGeneration     int64
			Replicas               int64
			UpdatedReplicas        int64
			AvailableReplicas      int64
			ReadyReplicas          int64
			CurrentRevision        string
			UpdateRevision         string
			DesiredNumberScheduled int64
			UpdatedNumberScheduled int64
			NumberAvailable        int64
		}
	}
	if err := json.Unmarshal(raw, &o); err != nil {
		return "", fmt.Errorf("unexpected kubectl answer: %v", err)
	}
	if o.Status.ObservedGeneration < o.Metadata.Generation {
		return "", errors.New("the controller has not seen the latest change yet")
	}
	want := int64(1)
	if o.Spec.Replicas != nil {
		want = *o.Spec.Replicas
	}
	s := o.Status
	switch o.Kind {
	case "Deployment":
		switch {
		case s.UpdatedReplicas < want:
			return "", fmt.Errorf("%d of %d replicas are on the new version", s.UpdatedReplicas, want)
		case s.Replicas > s.UpdatedReplicas:
			return "", fmt.Errorf("%d old replica(s) are still running", s.Replicas-s.UpdatedReplicas)
		case s.AvailableReplicas < want:
			return "", fmt.Errorf("%d of %d replicas are available", s.AvailableReplicas, want)
		}
		return fmt.Sprintf("%d of %d replicas updated and available", s.AvailableReplicas, want), nil
	case "StatefulSet":
		if o.Spec.UpdateStrategy.Type == "OnDelete" {
			return "", errors.New("this StatefulSet uses the OnDelete strategy, so pods only change when someone deletes them; check the pods with expect instead of rolled_out")
		}
		// With a partition, only the pods at or above it are meant to move.
		toUpdate := want - o.Spec.UpdateStrategy.RollingUpdate.Partition
		if toUpdate < 0 {
			toUpdate = 0
		}
		switch {
		case s.UpdatedReplicas < toUpdate:
			return "", fmt.Errorf("%d of %d replicas are on the new version", s.UpdatedReplicas, toUpdate)
		case toUpdate == want && s.UpdateRevision != "" && s.CurrentRevision != s.UpdateRevision:
			return "", errors.New("the StatefulSet has not switched to the new revision yet")
		case s.ReadyReplicas < want:
			return "", fmt.Errorf("%d of %d replicas are ready", s.ReadyReplicas, want)
		}
		if toUpdate < want {
			return fmt.Sprintf("%d of %d replicas updated (partition %d) and %d ready", s.UpdatedReplicas, toUpdate, o.Spec.UpdateStrategy.RollingUpdate.Partition, s.ReadyReplicas), nil
		}
		return fmt.Sprintf("%d of %d replicas updated and ready", s.ReadyReplicas, want), nil
	case "DaemonSet":
		if o.Spec.UpdateStrategy.Type == "OnDelete" {
			return "", errors.New("this DaemonSet uses the OnDelete strategy, so pods only change when someone deletes them; check the pods with expect instead of rolled_out")
		}
		want = s.DesiredNumberScheduled
		switch {
		case s.UpdatedNumberScheduled < want:
			return "", fmt.Errorf("%d of %d pods are on the new version", s.UpdatedNumberScheduled, want)
		case s.NumberAvailable < want:
			return "", fmt.Errorf("%d of %d pods are available", s.NumberAvailable, want)
		}
		return fmt.Sprintf("%d of %d pods updated and available", s.NumberAvailable, want), nil
	}
	return "", fmt.Errorf("rolled_out works for a Deployment, StatefulSet or DaemonSet, not a %s", o.Kind)
}

// GCPResourceCheck reads one resource with a gcloud describe command and checks it.
// It needs the gcloud CLI and credentials that can read the resource.
type GCPResourceCheck struct {
	// Describe is the gcloud command without "gcloud", such as
	// "sql instances describe main-db". Words are split on spaces.
	Describe string        `yaml:"describe"`
	Project  string        `yaml:"project"`
	Absent   bool          `yaml:"absent"`
	Expect   []Assert      `yaml:"expect"`
	Timeout  time.Duration `yaml:"timeout"`
}

var (
	gcloudWord = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	// Verbs that change things. A resource can be named "describe", so the word alone proves nothing.
	gcloudWrites = regexp.MustCompile(`^(add|remove|set|clear|create|delete|update|patch|replace|apply|deploy|destroy|import|export|restore|start|stop|restart|reset|resize|move|migrate|run|enable|disable|promote|failover|rollback|undelete|attach|detach|submit|cancel|approve|reject|rotate|sign|ssh|scp|copy|cp|mv|rm)(-.*)?$`)
	// Command groups that only look like one of those verbs.
	gcloudGroups = map[string]bool{"resize-requests": true}
)

// describeArgs keeps gcp_resource read-only. The command must read as
// <group...> describe [name] [flags], with describe as the verb.
func describeArgs(s string) ([]string, error) {
	words := strings.Fields(s)
	if len(words) > 0 && words[0] == "gcloud" {
		words = words[1:]
	}
	refuse := errors.New(`gcp_resource only reads: describe must be a gcloud describe command, such as "sql instances describe main-db"`)
	verb, group := -1, 0
	for group < len(words) && (words[group] == "alpha" || words[group] == "beta" || words[group] == "preview") {
		group++
	}
	for i, w := range words {
		if flag := strings.SplitN(w, "=", 2)[0]; flag == "--format" || flag == "--project" {
			return nil, fmt.Errorf("leave %s out of describe; set project in the check, and the output is always JSON", flag)
		}
		if verb >= 0 {
			continue
		}
		switch {
		case w == "describe":
			verb = i
		case !gcloudWord.MatchString(w):
			// A flag or a name came first, so describe is not the command.
			return nil, refuse
		case i > group && !gcloudGroups[w] && (gcloudWrites.MatchString(w) || w == "list"):
			// Products such as "run" and "deploy" are named like verbs, so the first word is exempt.
			return nil, refuse
		}
	}
	if verb <= group {
		return nil, refuse
	}
	return words, nil
}

// describedName is the resource a describe command names, if it names one.
func describedName(args []string) string {
	for i, w := range args {
		if w == "describe" && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			return args[i+1]
		}
	}
	return ""
}

// namesResource reports whether the message mentions name as a whole word, so "prod" is not
// found inside "prod-db".
func namesResource(msg, name string) bool {
	if name == "" {
		return false
	}
	re, err := regexp.Compile(`(^|[^A-Za-z0-9_.-])` + regexp.QuoteMeta(name) + `($|[^A-Za-z0-9_-])`)
	return err == nil && re.MatchString(msg)
}

// parentFlags reports flags that point at something other than a place, such as --instance
// or --keyring. A typo there also answers "not found".
func parentFlags(args []string) bool {
	seen := false
	for _, w := range args {
		if w == "describe" {
			seen = true
			continue
		}
		if !seen || !strings.HasPrefix(w, "--") {
			continue
		}
		switch strings.SplitN(w, "=", 2)[0] {
		case "--zone", "--region", "--location", "--global", "--regional":
		default:
			return true
		}
	}
	return false
}

func (g *GCPResourceCheck) check() (string, error) {
	args, err := describeArgs(g.Describe)
	if err != nil {
		return "", err
	}
	what := "gcloud " + strings.Join(args, " ")
	described := append([]string(nil), args...)
	args = append(args, "--format=json", "--quiet")
	if g.Project != "" {
		args = append(args, "--project", g.Project)
	}
	// A 403 is not treated as absent, and neither is a project that can't be found: a typo in
	// the project must not pass an absent check.
	notFound := func(stderr string) bool {
		if strings.Contains(stderr, "PERMISSION_DENIED") || projectMissing.MatchString(stderr) {
			return false
		}
		for _, m := range []string{"NOT_FOUND", "was not found", "notFound", "HTTPError 404"} {
			if strings.Contains(stderr, m) {
				return true
			}
		}
		return false
	}
	var said string
	raw, missing, err := readCLI(gcloudCLI, what, g.Timeout, func(stderr string) bool { said = stderr; return notFound(stderr) }, args...)
	if err != nil {
		return "", err
	}
	// "Not found" can be about a parent named in a flag. Unless gcloud names the resource
	// itself, that proves nothing about whether the resource is gone.
	if name := describedName(described); missing && g.Absent && parentFlags(described) && !namesResource(said, name) {
		return "", fmt.Errorf("%s: gcloud said not found without naming %q, so it may be a parent that is missing: %s", what, name, errorLine(said))
	}
	return judge(what, raw, missing, g.Absent, g.Expect)
}
