// Command shipwitness gates infrastructure changes before they apply and proves jobs did their work after.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/dlasisi7/shipwitness/internal/gate"
	"github.com/dlasisi7/shipwitness/internal/receipt"
	"github.com/dlasisi7/shipwitness/internal/verify"
)

var version = "0.1.0-dev"

// Exit codes are part of the CI contract, so they never change meaning.
const (
	exitOK           = 0
	exitError        = 1
	exitDenied       = 2
	exitNeedsReview  = 3
	exitSilentFailed = 4
	exitJobFailed    = 5
)

const usage = `shipwitness: a gate before infrastructure changes, and proof after.

Usage:
  shipwitness gate    --plan plan.json [--policy shipwitness.yaml] [--policy-ref origin/main] [--format text|markdown|json] [--report report.md]
                      [--approve-as NAME --write-approval approval.env] [--approved-by NAME --approved-plan SHA256]
  shipwitness run     --checks checks.yaml -- <command> [args...]
  shipwitness verify  --checks checks.yaml (--since 30m | --started-at 2026-01-02T15:04:05Z)
  shipwitness receipt verify <receipt.json>...
  shipwitness rules
  shipwitness version

Exit codes: 0 ok, 1 error, 2 denied, 3 needs approval, 4 job exited 0 but its checks failed, 5 the wrapped job failed.
Receipts go to .shipwitness/receipts (change with --receipts, "-" to skip).
Set SHIPWITNESS_SIGNING_KEY to sign them and SHIPWITNESS_ACTOR (e.g. agent:claude-code) to say who made the change.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(exitError)
	}
	var code int
	switch os.Args[1] {
	case "gate":
		code = cmdGate(os.Args[2:], os.Stdout)
	case "run":
		code = cmdRun(os.Args[2:])
	case "verify":
		code = cmdVerify(os.Args[2:])
	case "receipt":
		code = cmdReceipt(os.Args[2:])
	case "rules":
		for _, r := range gate.Rules() {
			fmt.Printf("%s  %-7s %s\n", r.ID, r.Default, r.Title)
		}
	case "version", "--version", "-v":
		fmt.Println("shipwitness", version)
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		code = exitError
	}
	os.Exit(code)
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "shipwitness:", err)
	return exitError
}

func cmdGate(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	plan := fs.String("plan", "", "output of `terraform show -json tfplan`")
	policy := fs.String("policy", "shipwitness.yaml", "policy file (optional)")
	format := fs.String("format", "text", "text, markdown or json")
	report := fs.String("report", "", "also write the markdown report to this file")
	receipts := fs.String("receipts", ".shipwitness/receipts", `receipt directory, "-" to skip`)
	policyRef := fs.String("policy-ref", os.Getenv("SHIPWITNESS_POLICY_REF"), "read the policy from this git ref (the target branch) instead of the working tree")
	approvedBy := fs.String("approved-by", os.Getenv("SHIPWITNESS_APPROVED_BY"), "an earlier approval: who approved")
	approvedPlan := fs.String("approved-plan", os.Getenv("SHIPWITNESS_APPROVED_PLAN"), "an earlier approval: the plan sha256 it was for")
	approveAs := fs.String("approve-as", "", "approve this exact plan as NAME")
	writeApproval := fs.String("write-approval", "", "with --approve-as, write the approval as a dotenv file")
	outputs := fs.String("outputs", "", "append decision= and plan_sha256= lines to this file (e.g. $GITHUB_OUTPUT)")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if *plan == "" {
		return fail(errors.New("gate needs --plan"))
	}
	p, sha, err := gate.LoadPlan(*plan)
	if err != nil {
		return fail(err)
	}
	pol, err := gate.LoadPolicy(*policy)
	if *policyRef != "" {
		pol, err = gate.LoadPolicyAt(*policyRef, *policy)
	}
	if err != nil {
		return fail(err)
	}
	approval := gate.Approval{By: strings.TrimSpace(*approvedBy), PlanSHA: strings.TrimSpace(*approvedPlan)}
	if *approveAs != "" {
		approval = gate.Approval{By: strings.TrimSpace(*approveAs), PlanSHA: sha}
	}
	res := gate.Evaluate(p, sha, pol, approval)
	if res.ApprovalRejected != "" {
		fmt.Fprintln(os.Stderr, "shipwitness:", res.ApprovalRejected)
	}

	switch *format {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(res)
	case "markdown", "md":
		fmt.Fprint(stdout, gate.Markdown(res))
	default:
		fmt.Fprint(stdout, gate.Text(res))
	}
	if *report != "" {
		if err := writeFile(*report, gate.Markdown(res)); err != nil {
			return fail(err)
		}
	}
	if *outputs != "" {
		f, err := os.OpenFile(*outputs, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(f, "decision=%s\nplan_sha256=%s\n", res.Decision, sha)
		f.Close()
	}
	if *writeApproval != "" && res.ApprovedBy != "" {
		env := fmt.Sprintf("SHIPWITNESS_APPROVED_BY=%s\nSHIPWITNESS_APPROVED_PLAN=%s\n", res.ApprovedBy, sha)
		if err := writeFile(*writeApproval, env); err != nil {
			return fail(err)
		}
	}
	if err := writeReceipt(*receipts, "gate", string(res.Decision), res); err != nil {
		return fail(err)
	}
	switch res.Decision {
	case gate.Denied:
		return exitDenied
	case gate.NeedsReview:
		return exitNeedsReview
	}
	return exitOK
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	checks := fs.String("checks", "shipwitness.checks.yaml", "expected outcomes")
	receipts := fs.String("receipts", ".shipwitness/receipts", `receipt directory, "-" to skip`)
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	command := fs.Args()
	if len(command) == 0 {
		return fail(errors.New("run needs a command after --, e.g. shipwitness run --checks c.yaml -- ./deploy.sh"))
	}
	spec, err := verify.Load(*checks)
	if err != nil {
		return fail(err)
	}
	for _, w := range spec.Warnings {
		fmt.Fprintln(os.Stderr, "shipwitness: warning:", w)
	}

	started := time.Now()
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = verify.WithoutSecrets(os.Environ(), verify.Withheld(spec)...)
	runErr := cmd.Run()
	exit := 0
	var ee *exec.ExitError
	if errors.As(runErr, &ee) {
		exit = ee.ExitCode()
	} else if runErr != nil {
		return fail(runErr)
	}

	// The job's own failure is already the answer, so skip the checks and their retries.
	var rep verify.Report
	if exit == 0 {
		rep = verify.Run(spec, started)
		printChecks(rep)
	} else {
		rep = verify.Report{Started: started.UTC()}
	}
	rep.ExitCode, rep.Command = &exit, command

	outcome, code := "verified", exitOK
	switch {
	case exit != 0:
		outcome, code = "failed", exitJobFailed
		fmt.Fprintf(os.Stderr, "shipwitness: the command failed with exit %d\n", exit)
	case !rep.Passed:
		outcome, code = "silent_failure", exitSilentFailed
		fmt.Fprintln(os.Stderr, "shipwitness: the command exited 0, but its expected outcomes did not happen")
	}
	if err := writeReceipt(*receipts, "run", outcome, rep); err != nil {
		return fail(err)
	}
	return code
}

func cmdVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	checks := fs.String("checks", "shipwitness.checks.yaml", "expected outcomes")
	since := fs.Duration("since", 0, "the job being checked started this long ago")
	startedAt := fs.String("started-at", os.Getenv("SHIPWITNESS_STARTED_AT"), "when the job being checked started (RFC 3339)")
	receipts := fs.String("receipts", ".shipwitness/receipts", `receipt directory, "-" to skip`)
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	spec, err := verify.Load(*checks)
	if err != nil {
		return fail(err)
	}
	// verify runs after the job it checks, so its own start time is too late. With no start
	// given, age checks fail instead of guessing.
	var started time.Time
	switch {
	case *since > 0:
		started = time.Now().Add(-*since)
	case *startedAt != "":
		t, err := time.Parse(time.RFC3339, *startedAt)
		if err != nil {
			return fail(fmt.Errorf("bad --started-at %q: %w", *startedAt, err))
		}
		started = t
	}
	rep := verify.Run(spec, started)
	printChecks(rep)
	outcome, code := "verified", exitOK
	if !rep.Passed {
		outcome, code = "silent_failure", exitSilentFailed
	}
	if err := writeReceipt(*receipts, "verify", outcome, rep); err != nil {
		return fail(err)
	}
	return code
}

func cmdReceipt(args []string) int {
	if len(args) < 2 || args[0] != "verify" {
		return fail(errors.New("usage: shipwitness receipt verify <receipt.json>..."))
	}
	key := []byte(os.Getenv("SHIPWITNESS_SIGNING_KEY"))
	code := exitOK
	for _, path := range args[1:] {
		r, err := receipt.Read(path)
		if err == nil {
			err = r.Check(key)
		}
		if err != nil {
			fmt.Printf("FAIL  %s: %v\n", path, err)
			code = exitError
			continue
		}
		signed := "digest only"
		if len(key) > 0 {
			signed = "signature valid"
		}
		fmt.Printf("OK    %s: %s %s by %s:%s (%s)\n", path, r.Kind, r.Outcome, r.Actor.Kind, r.Actor.Name, signed)
	}
	return code
}

func printChecks(rep verify.Report) {
	for _, c := range rep.Checks {
		mark := "PASS"
		if !c.Passed {
			mark = "FAIL"
		}
		fmt.Fprintf(os.Stderr, "  [%s] %s: %s\n", mark, c.Name, c.Detail)
	}
}

func writeFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

func writeReceipt(dir, kind, outcome string, detail interface{}) error {
	if dir == "-" {
		return nil
	}
	r, err := receipt.New(kind, version, outcome, detail)
	if err != nil {
		return err
	}
	if err := r.Seal([]byte(os.Getenv("SHIPWITNESS_SIGNING_KEY"))); err != nil {
		return err
	}
	path, err := r.Write(dir)
	if err == nil {
		fmt.Fprintln(os.Stderr, "shipwitness: receipt", path)
	}
	return err
}
