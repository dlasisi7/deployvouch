// Command deployvouch gates infrastructure changes before they apply and proves jobs did their work after.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	tfjson "github.com/hashicorp/terraform-json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/dlasisi7/deployvouch/docs"
	"github.com/dlasisi7/deployvouch/internal/gate"
	"github.com/dlasisi7/deployvouch/internal/receipt"
	"github.com/dlasisi7/deployvouch/internal/verify"
)

var version = "0.12.1"

// Exit codes are part of the CI contract, so they never change meaning.
const (
	exitOK           = 0
	exitError        = 1
	exitDenied       = 2
	exitNeedsReview  = 3
	exitSilentFailed = 4
	exitJobFailed    = 5
)

const usage = `DeployVouch checks API changes, infrastructure plans and live releases.

Start with a task
  Find an example for your role      dv demo list
  Review AWS, Azure and GCP changes  dv demo cloud
  Try an incident without a server   dv demo sre
  Catch a broken checkout locally     dv demo api
  Check your own JSON or endpoint     dv help api
  Spot a stale release after HTTP 200 dv demo
  Review infrastructure changes       dv help gate
  Run Checkov and Trivy              dv scan ./infra
  Check a job or an agent's output    dv help run
  Review past checks                  dv history
  Count local runs without sharing    dv usage
  Look up examples and flags          dv help COMMAND
  Understand settings and results     dv help env  /  dv help exits

Usage:
  deployvouch demo [list | cloud | ROLE [--out NEW_DIR]]
  deployvouch diff [--pin /field] [--format json|markdown] BEFORE AFTER
  deployvouch capture [--pin /field] [--out FILE] URL_OR_JSON_FILE
    Compare JSON files or GET endpoints, or save a check to rerun with dv verify.
  deployvouch init [--url URL | --file FILE] [--service NAME] [--write]
  deployvouch doctor [--checks FILE]
  deployvouch history|export|dashboard [--public-key KEY] [--project NAME] [--service NAME] [files or directories...]
  deployvouch compare BEFORE AFTER
  deployvouch usage [--source project|trial|internal] [--share] [--format text|json] [files or directories...]
  deployvouch notify --format slack|teams [BEFORE] AFTER
  deployvouch scan    [--format text|json] DIR
  deployvouch gate    --plan plan.json [--scan DIR] [--sarif checkov.sarif]... [--policy deployvouch.yaml] [--policy-ref origin/main] [--format text|markdown|json] [--report report.md]
                      [--approve-as NAME --write-approval approval.env] [--approved-by NAME --approved-plan SHA256]
  deployvouch gate    --manifests app.yaml [--previous last.yaml] [--live live.json] [--context CTX] [--namespace NS]   (Kubernetes YAML)
  deployvouch run     --checks checks.yaml -- <command> [args...]
  deployvouch verify  --checks checks.yaml [--format json] [--summary FILE] [--service NAME] [--since 30m | --started-at 2026-01-02T15:04:05Z] [--replay]
  deployvouch agent-check [--command "terraform apply tfplan" --dir .]   (by default reads a Claude Code hook event on stdin)
  deployvouch receipt verify [--public-key KEY] <receipt.json>...
  deployvouch receipt show <receipt.json>
  deployvouch keygen
  deployvouch rules
  deployvouch coverage --schema FILE [--versions TEXT]
  deployvouch version

Homebrew and the release archives also install this program as dv.

Exit codes: 0 ok, 1 error, 2 denied, 3 needs approval, 4 mismatch or failed check, 5 the wrapped job failed.
Receipts go to .deployvouch/receipts (change with --receipts, "-" to skip).
Receipts are in-toto statements in DSSE envelopes. Set DEPLOYVOUCH_SIGNING_KEY (from keygen) to sign them,
DEPLOYVOUCH_PUBLIC_KEY to verify them, and DEPLOYVOUCH_ACTOR (e.g. agent:deploy-bot) to say who made the change.
`

func main() {
	if err := isolateSigningKey(); err != nil {
		os.Exit(fail(err))
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(exitError)
	}
	if old := oldSettings(os.Environ()); len(old) > 0 {
		fmt.Fprintf(os.Stderr, "deployvouch: %s is set, but settings now start with DEPLOYVOUCH_. Rename it, or it would be ignored.\n", strings.Join(old, ", "))
		os.Exit(exitError)
	}
	// Handle help for commands without flag sets before they can run. In
	// particular, requesting keygen help must never print a new secret.
	if args := os.Args[1:]; len(args) >= 2 && (args[len(args)-1] == "--help" || args[len(args)-1] == "-h") {
		if len(args) == 3 && args[0] == "demo" {
			os.Exit(printHelp(args[:2]))
		}
		switch strings.Join(args[:len(args)-1], " ") {
		case "help", "keygen", "demo", "rules", "version", "receipt", "receipt show":
			os.Exit(printHelp(args[:len(args)-1]))
		}
	}
	var code int
	switch os.Args[1] {
	case "diff", "capture":
		code = cmdAPI(os.Args[1], os.Args[2:], os.Stdout)
	case "usage":
		if err := usageCommand(os.Args[2:], os.Stdout, time.Now(), shareUsage); err != nil && !errors.Is(err, flag.ErrHelp) {
			code = fail(err)
		}
	case "demo", "doctor", "init", "history", "export", "dashboard", "compare", "notify":
		handler := map[string]func([]string) error{"demo": demo, "doctor": doctor, "init": initChecks}[os.Args[1]]
		if handler == nil {
			handler = func(args []string) error { return history(os.Args[1], args) }
		}
		if err := handler(os.Args[2:]); err != nil && !errors.Is(err, flag.ErrHelp) {
			code = fail(err)
		}
	case "gate":
		code = cmdGate(os.Args[2:], os.Stdout)
	case "scan":
		code = cmdScan(os.Args[2:], os.Stdout, gate.Scan)
	case "run":
		code = cmdRun(os.Args[2:])
	case "verify":
		code = cmdVerify(os.Args[2:])
	case "receipt":
		code = cmdReceipt(os.Args[2:])
	case "agent-check":
		code = cmdAgentCheck(os.Args[2:], os.Stdin, os.Stdout)
	case "keygen":
		if len(os.Args) != 2 {
			code = fail(errors.New("usage: dv keygen (use dv help keygen to learn about key storage)"))
		} else {
			code = cmdKeygen()
		}
	case "rules":
		for _, r := range gate.Rules() {
			fmt.Printf("%s  %-7s %s\n", r.ID, r.Default, r.Title)
		}
	case "coverage":
		code = cmdCoverage(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println("deployvouch", version)
	case "help", "--help", "-h":
		code = printHelp(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		code = exitError
	}
	os.Exit(code)
}

func printHelp(args []string) int {
	name := strings.Join(args, " ")
	switch name {
	case "":
		fmt.Print(usage)
	case "api", "demo api":
		fmt.Print(apiGuide)
	default:
		guide, ok := docs.Topic(name)
		if !ok {
			if found, err := roleHelp(strings.TrimPrefix(name, "demo "), os.Stdout); found {
				if err != nil {
					return fail(err)
				}
				return exitOK
			}
			return fail(fmt.Errorf("unknown help topic %q. Run dv help to list commands", name))
		}
		fmt.Print(guide)
	}
	return exitOK
}

func flagExit(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	return exitError
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// cmdCoverage prints the provider coverage report for maintainers.
func cmdCoverage(args []string) int {
	fs := flag.NewFlagSet("coverage", flag.ContinueOnError)
	schema := fs.String("schema", "", "output of `terraform providers schema -json`")
	versions := fs.String("versions", "", "provider versions the schema came from")
	if err := fs.Parse(args); err != nil {
		return flagExit(err)
	}
	raw, err := os.ReadFile(*schema)
	if err != nil {
		return fail(err)
	}
	out, err := gate.CoverageReport(raw, *versions)
	if err != nil {
		return fail(err)
	}
	fmt.Print(out)
	return 0
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "deployvouch:", err)
	return exitError
}

func cmdGate(args []string, stdout io.Writer) int {
	return gateWithScan(args, stdout, gate.Scan)
}

func gateWithScan(args []string, stdout io.Writer, scan scanFunc) int {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	plan := fs.String("plan", "", "the plan as JSON, from terraform show -json tfplan")
	planName := fs.String("plan-name", "", "name the plan in the receipt (default: the --plan path)")
	policy := fs.String("policy", "deployvouch.yaml", "policy file (optional)")
	format := fs.String("format", "text", "text, markdown or json")
	report := fs.String("report", "", "also write the markdown report to this file")
	receipts := fs.String("receipts", ".deployvouch/receipts", `receipt directory, "-" to skip`)
	policyRef := fs.String("policy-ref", os.Getenv("DEPLOYVOUCH_POLICY_REF"), "read the policy from this git ref (the target branch) instead of the working tree")
	approvedBy := fs.String("approved-by", os.Getenv("DEPLOYVOUCH_APPROVED_BY"), "an earlier approval: who approved")
	approvedPlan := fs.String("approved-plan", os.Getenv("DEPLOYVOUCH_APPROVED_PLAN"), "an earlier approval: the digest it was for (the plan sha256, or approval_digest when --sarif is used)")
	approveAs := fs.String("approve-as", "", "approve this exact plan as NAME")
	writeApproval := fs.String("write-approval", "", "with --approve-as, write the approval as a dotenv file")
	outputs := fs.String("outputs", "", "append decision=, plan_sha256= and approval_digest= lines to this file (e.g. $GITHUB_OUTPUT)")
	var sarifs multi
	var dirs multi
	fs.Var(&dirs, "scan", "run Checkov and Trivy on one local infrastructure directory and bind both reports to this decision")
	fs.Var(&sarifs, "sarif", "also judge findings from another scanner's SARIF output (repeatable)")
	var k8s k8sInput
	fs.Var(&k8s.manifests, "manifests", "Kubernetes YAML or JSON to judge instead of a plan: a file, a directory or - (repeatable)")
	fs.Var(&k8s.previous, "previous", "with --manifests, the manifests deployed last time; objects they have and the new ones drop are deleted (repeatable)")
	fs.StringVar(&k8s.live, "live", "", "with --manifests, the cluster's current objects (kubectl get -o json); default: read them with kubectl")
	fs.StringVar(&k8s.namespace, "namespace", "", "with --manifests, the namespace for objects that name none (default: kubectl's current one, or with --live the one its objects share)")
	fs.StringVar(&k8s.context, "context", "", "with --manifests, the kubectl context to read the cluster from")
	fs.BoolVar(&k8s.serverSide, "server-side", false, "with --manifests, the deploy uses server-side apply (kubectl apply --server-side, Argo CD with ServerSideApply)")
	fs.StringVar(&k8s.fieldManager, "field-manager", "", "with --server-side, the field manager the deploy applies as")
	if err := fs.Parse(args); err != nil {
		return flagExit(err)
	}
	if *plan != "" && len(k8s.manifests) > 0 {
		return fail(errors.New("use --plan or --manifests, not both"))
	}
	if len(dirs) > 1 || (len(dirs) == 1 && strings.TrimSpace(dirs[0]) == "") || fs.NArg() != 0 {
		return fail(errors.New("gate accepts named flags and at most one --scan DIR"))
	}
	if *plan == "" && len(k8s.manifests) == 0 {
		return fail(errors.New("gate needs --plan, or --manifests for Kubernetes YAML"))
	}
	switch *format {
	case "text", "markdown", "md", "json":
	default:
		return fail(fmt.Errorf("unknown --format %q (use text, markdown or json)", *format))
	}
	if (*approvedBy == "") != (*approvedPlan == "") {
		return fail(errors.New("--approved-by and --approved-plan go together: who approved, and the digest they approved"))
	}
	if *writeApproval != "" && *approveAs == "" {
		return fail(errors.New("--write-approval needs --approve-as"))
	}
	if len(k8s.manifests) == 0 && (len(k8s.previous) > 0 || k8s.live != "" || k8s.namespace != "" || k8s.context != "" || k8s.serverSide || k8s.fieldManager != "") {
		return fail(errors.New("--previous, --live, --namespace, --context, --server-side and --field-manager go with --manifests"))
	}
	key, err := signingKey()
	if err != nil {
		return fail(err)
	}
	var p *tfjson.Plan
	var sha string
	if *plan != "" {
		p, sha, err = gate.LoadPlan(*plan)
	} else {
		p, sha, err = k8sPlan(k8s)
	}
	if err != nil {
		return fail(err)
	}
	// The default path may be absent, which means the defaults. A path someone chose may not.
	if _, statErr := os.Stat(*policy); *policy != fs.Lookup("policy").DefValue && *policyRef == "" && os.IsNotExist(statErr) {
		return fail(fmt.Errorf("the policy file %s does not exist", *policy))
	}
	var pol gate.Policy
	source := "working tree: " + filepath.ToSlash(*policy)
	if *policyRef != "" {
		pol, err = gate.LoadPolicyAt(*policyRef, *policy)
		source = *policyRef + ":" + filepath.ToSlash(*policy)
	} else {
		pol, err = gate.LoadPolicy(*policy)
	}
	if err != nil {
		return fail(err)
	}
	if *policyRef == "" && reviewPipeline(os.Getenv("GITHUB_EVENT_NAME"), os.Getenv("CI_PIPELINE_SOURCE")) && (len(pol.Waivers) > 0 || len(pol.Overrides()) > 0) {
		fmt.Fprintln(os.Stderr, "deployvouch: warning: the policy comes from this change's own files, so it can waive its own findings. Set --policy-ref to the target branch.")
	}
	for _, name := range []string{*approvedBy, *approveAs} {
		if strings.ContainsFunc(strings.TrimSpace(name), func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return fail(errors.New("the approver name contains a line break or control character"))
		}
	}
	approval := gate.Approval{By: strings.TrimSpace(*approvedBy), PlanSHA: strings.TrimSpace(*approvedPlan)}
	if *approveAs != "" {
		approval = gate.Approval{By: strings.TrimSpace(*approveAs), PlanSHA: sha}
	}
	var external []gate.Finding
	scans := map[string]string{}
	name := *plan
	if name == "" {
		name = "manifests: " + strings.Join(k8s.manifests, ", ")
	}
	if *planName != "" {
		name = *planName
	}
	subj := []receipt.Subject{{Name: filepath.ToSlash(name), Digest: map[string]string{"sha256": sha}}}
	if len(dirs) == 1 {
		reports, err := scan(dirs[0])
		if err != nil {
			return fail(err)
		}
		for _, r := range reports {
			key := "scan:" + r.Tool
			sum := r.Digest()
			scans[key] = sum
			external = append(external, r.Findings...)
			subj = append(subj, receipt.Subject{Name: key, Digest: map[string]string{"sha256": sum}})
		}
	}
	for _, f := range sarifs {
		if _, exists := scans[filepath.ToSlash(f)]; exists {
			return fail(fmt.Errorf("duplicate scanner report name %q", f))
		}
		found, sum, err := gate.LoadSARIF(f, pol)
		if err != nil {
			return fail(err)
		}
		external = append(external, found...)
		scans[filepath.ToSlash(f)] = sum
		subj = append(subj, receipt.Subject{Name: filepath.ToSlash(f), Digest: map[string]string{"sha256": sum}})
	}
	// An approval covers the plan and the scanner results it was given with, so it does not
	// carry over to the same plan with different findings.
	bound := sha
	if len(scans) > 0 {
		sums := make([]string, 0, len(scans))
		for _, v := range scans {
			sums = append(sums, v)
		}
		sort.Strings(sums)
		h := sha256.Sum256([]byte(sha + "\n" + strings.Join(sums, "\n")))
		bound = hex.EncodeToString(h[:])
	}
	if *approveAs != "" {
		approval.PlanSHA = bound
	}
	res := gate.Evaluate(p, bound, pol, approval, external...)
	res.PlanSHA256, res.ApprovalDigest, res.PolicySource = sha, bound, source
	if len(scans) > 0 {
		res.Scans = scans
	}
	if res.ApprovalRejected != "" {
		fmt.Fprintln(os.Stderr, "deployvouch:", res.ApprovalRejected)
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
	// A file the gate can't write is an error, but never hides a deny.
	failed := func(err error) int {
		fail(err)
		if res.Decision == gate.Denied {
			return exitDenied
		}
		return exitError
	}
	if *report != "" {
		if err := writeFile(*report, gate.Markdown(res)); err != nil {
			return failed(err)
		}
	}
	if *outputs != "" {
		f, err := os.OpenFile(*outputs, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return failed(err)
		}
		fmt.Fprintf(f, "decision=%s\nplan_sha256=%s\napproval_digest=%s\n", res.Decision, sha, bound)
		f.Close()
	}
	if *approveAs != "" && res.ApprovedBy == "" {
		switch res.Decision {
		case gate.Denied:
			fmt.Fprintln(os.Stderr, "deployvouch: a blocked plan can't be approved; fix the change, or waive the finding in the policy")
		case gate.Allow:
			fmt.Fprintln(os.Stderr, "deployvouch: nothing to approve, the plan is already allowed")
		}
	}
	if *writeApproval != "" && res.ApprovedBy != "" {
		env := fmt.Sprintf("DEPLOYVOUCH_APPROVED_BY=%s\nDEPLOYVOUCH_APPROVED_PLAN=%s\n", res.ApprovedBy, bound)
		if err := writeFile(*writeApproval, env); err != nil {
			return failed(err)
		}
	}
	if _, err := writeReceipt(*receipts, key, "gate", string(res.Decision), res, subj...); err != nil {
		return failed(err)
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
	checks := fs.String("checks", "deployvouch.checks.yaml", "expected outcomes")
	receipts := fs.String("receipts", ".deployvouch/receipts", `receipt directory, "-" to skip`)
	opts := bindOutput(fs)
	if err := fs.Parse(args); err != nil {
		return flagExit(err)
	}
	command := fs.Args()
	if len(command) == 0 {
		return fail(errors.New("run needs a command after --, e.g. deployvouch run --checks c.yaml -- ./deploy.sh"))
	}
	key, err := signingKey()
	if err != nil {
		return fail(err)
	}
	spec, err := verify.Load(*checks)
	if err != nil {
		return fail(err)
	}
	if err := opts.selectChecks(&spec, true); err != nil {
		return fail(err)
	}
	for _, w := range spec.Warnings {
		fmt.Fprintln(os.Stderr, "deployvouch: warning:", w)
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
		// A job that can't start failed like any other, with a receipt that says so.
		fmt.Fprintln(os.Stderr, "deployvouch: could not start the command:", runErr)
		exit = 127
	}

	// The job's own failure is already the answer, so skip the checks and their retries.
	var rep verify.Report
	if exit == 0 {
		rep = verify.Run(spec, started)
		printChecks(rep)
	} else {
		rep = verify.Report{Started: started.UTC(), Finished: time.Now().UTC(), Project: spec.Project, Environment: spec.Environment, Owner: spec.Owner}
	}
	rep.ExitCode, rep.Command = &exit, command

	outcome, code := "verified", exitOK
	switch {
	case exit != 0:
		outcome, code = "failed", exitJobFailed
		fmt.Fprintf(os.Stderr, "deployvouch: the command failed with exit %d\n", exit)
	case !rep.Passed:
		outcome, code = "silent_failure", exitSilentFailed
		fmt.Fprintln(os.Stderr, "deployvouch: the command exited 0, but its expected outcomes did not happen")
	}
	status, err := writeReceipt(*receipts, key, "run", outcome, rep, subjects(*checks, spec, rep)...)
	if err != nil {
		return fail(err)
	}
	if err := opts.output(*checks, rep, "run", outcome, status); err != nil {
		return fail(err)
	}
	return code
}

func cmdVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	checks := fs.String("checks", "deployvouch.checks.yaml", "expected outcomes")
	since := fs.Duration("since", 0, "the job being checked started this long ago")
	startedAt := fs.String("started-at", os.Getenv("DEPLOYVOUCH_STARTED_AT"), "when the job being checked started (RFC 3339)")
	receipts := fs.String("receipts", ".deployvouch/receipts", `receipt directory, "-" to skip`)
	opts := bindOutput(fs)
	if err := fs.Parse(args); err != nil {
		return flagExit(err)
	}
	if fs.NArg() != 0 {
		return fail(errors.New("unexpected verify arguments"))
	}
	key, err := signingKey()
	if err != nil {
		return fail(err)
	}
	spec, err := verify.Load(*checks)
	if err != nil {
		return fail(err)
	}
	if err := opts.selectChecks(&spec, false); err != nil {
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
	if opts.format != "json" {
		printChecks(rep)
	}
	outcome, code := "verified", exitOK
	if !rep.Passed {
		outcome, code = "silent_failure", exitSilentFailed
	}
	if rep.Replay {
		outcome = "replay_failed"
		if rep.Passed {
			outcome = "replay_passed"
		}
		fmt.Fprintln(os.Stderr, "Historical replay only. No live deployment verified.")
	}
	status, err := writeReceipt(*receipts, key, "verify", outcome, rep, subjects(*checks, spec, rep)...)
	if err != nil {
		return fail(err)
	}
	if err := opts.output(*checks, rep, "verify", outcome, status); err != nil {
		return fail(err)
	}
	return code
}

func cmdReceipt(args []string) int {
	if len(args) < 2 || (args[0] != "verify" && args[0] != "show") {
		return fail(errors.New("usage: deployvouch receipt verify [--public-key KEY] <receipt.json>... | deployvouch receipt show <receipt.json>"))
	}
	if args[0] == "show" {
		env, err := receipt.Read(args[1])
		if err != nil {
			return fail(err)
		}
		st, err := env.Open(nil)
		if err != nil {
			return fail(err)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(st)
		fmt.Fprintln(os.Stderr, "deployvouch: shown without checking the signature; run `deployvouch receipt verify` to check it")
		return exitOK
	}
	fs := flag.NewFlagSet("receipt verify", flag.ContinueOnError)
	pubFlag := fs.String("public-key", os.Getenv("DEPLOYVOUCH_PUBLIC_KEY"), "public key from `deployvouch keygen`")
	if err := fs.Parse(args[1:]); err != nil {
		return flagExit(err)
	}
	if fs.NArg() == 0 {
		return fail(errors.New("receipt verify needs at least one receipt"))
	}
	var pub ed25519.PublicKey
	switch {
	case *pubFlag != "":
		k, err := receipt.ParsePublicKey(*pubFlag)
		if err != nil {
			return fail(err)
		}
		pub = k
	default:
		k, err := signingKey()
		if err != nil {
			return fail(err)
		}
		if k != nil {
			pub = k.Public().(ed25519.PublicKey)
		}
	}
	code := exitOK
	for _, path := range fs.Args() {
		env, err := receipt.Read(path)
		var st *receipt.Statement
		if err == nil {
			st, err = env.Open(pub)
		}
		if err != nil {
			fmt.Printf("FAIL  %s: %v\n", path, err)
			code = exitError
			continue
		}
		p := st.Predicate
		if pub == nil {
			// Without a key nothing was proven, so this must not look like a pass.
			fmt.Printf("UNVERIFIED  %s: %s %s by %s:%s (no public key given, signature not checked)\n", path, p.Kind, p.Outcome, p.Actor.Kind, p.Actor.Name)
			code = exitError
			continue
		}
		fmt.Printf("OK    %s: %s %s by %s:%s (signature valid)\n", path, p.Kind, p.Outcome, p.Actor.Kind, p.Actor.Name)
	}
	return code
}

func cmdKeygen() int {
	priv, pub, err := receipt.GenerateKey()
	if err != nil {
		return fail(err)
	}
	fmt.Printf("DEPLOYVOUCH_SIGNING_KEY=%s\nDEPLOYVOUCH_PUBLIC_KEY=%s\n", priv, pub)
	fmt.Fprintln(os.Stderr, "Keep the signing key in a CI secret that only the checking job can read. The public key is safe to commit.")
	return exitOK
}

// subjects names what a run or verify receipt is about: the checks file and any plan it checked.
func subjects(checks string, spec verify.Spec, rep verify.Report) []receipt.Subject {
	// Bind the receipt to the bytes actually parsed, even if the job
	// regenerated the checks file while it ran.
	out := []receipt.Subject{{Name: filepath.ToSlash(checks), Digest: map[string]string{
		"sha256": hex.EncodeToString(spec.SourceDigest[:]),
	}}}
	for i, result := range rep.Checks {
		if result.PlanDigest != "" {
			plan := spec.Checks[i].TerraformApplied.Plan
			out = append(out, receipt.Subject{Name: filepath.ToSlash(plan), Digest: map[string]string{
				"sha256": result.PlanDigest,
			}})
		}
	}
	return out
}

func printChecks(rep verify.Report) {
	for _, c := range rep.Checks {
		mark := "PASS"
		if !c.Passed {
			mark = "FAIL"
		}
		name := c.Name
		if c.Service != "" {
			name = c.Service + " / " + name
		}
		fmt.Fprintf(os.Stderr, "  [%s] %s: %s (%d ms, attempts %d)\n", mark, name, c.Detail, c.DurationMS, c.Attempts)
		if c.Advice != "" {
			fmt.Fprintln(os.Stderr, "    Next:", c.Advice)
		}
	}
}

func writeFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

// Capture the key once at startup, before configuration expansion or any child
// process. Only commands that use the key need to report a parsing error.
var signingKey = signingKeyFromEnv

func isolateSigningKey() error {
	key, parseErr := signingKeyFromEnv()
	for _, pair := range os.Environ() {
		name, _, _ := strings.Cut(pair, "=")
		if strings.EqualFold(name, "DEPLOYVOUCH_SIGNING_KEY") {
			if err := os.Unsetenv(name); err != nil {
				return errors.New("cannot isolate the signing key")
			}
		}
	}
	signingKey = func() (ed25519.PrivateKey, error) { return key, parseErr }
	return nil
}

func signingKeyFromEnv() (ed25519.PrivateKey, error) {
	k := os.Getenv("DEPLOYVOUCH_SIGNING_KEY")
	if k == "" {
		return nil, nil
	}
	key, err := receipt.ParsePrivateKey(k)
	if err != nil {
		return nil, err
	}
	// Fail before a wrapped command runs if the configured trust key differs.
	if expected := os.Getenv("DEPLOYVOUCH_PUBLIC_KEY"); expected != "" {
		pub, err := receipt.ParsePublicKey(expected)
		if err != nil {
			return nil, err
		}
		if !pub.Equal(key.Public()) {
			return nil, errors.New("the signing key does not match DEPLOYVOUCH_PUBLIC_KEY")
		}
	}
	return key, nil
}

// Read back the actual file. A different valid statement from the same signer
// must not be counted as evidence for this invocation.
func verifySavedReceipt(path string, expected *receipt.Envelope, pub ed25519.PublicKey) error {
	actual, err := receipt.Read(path)
	if err != nil {
		return err
	}
	if actual.Payload != expected.Payload || actual.PayloadType != expected.PayloadType || !slices.Equal(actual.Signatures, expected.Signatures) {
		return errors.New("saved receipt does not match this operation")
	}
	_, err = actual.Open(pub)
	return err
}

func writeReceipt(dir string, key ed25519.PrivateKey, kind, outcome string, detail interface{}, subjects ...receipt.Subject) (string, error) {
	if dir == "-" {
		return "skipped", nil
	}
	st, err := receipt.New(kind, version, outcome, detail, subjects)
	if err != nil {
		return "", err
	}
	env, err := st.Seal(key)
	if err != nil {
		return "", err
	}
	path, err := receipt.Write(dir, st, env)
	if err != nil {
		return "", err
	}
	if key == nil {
		fmt.Fprintln(os.Stderr, "deployvouch: receipt", path, "unsigned")
		return "unsigned", nil
	}
	if err := verifySavedReceipt(path, env, key.Public().(ed25519.PublicKey)); err != nil {
		return "", fmt.Errorf("check stored receipt: %w", err)
	}
	fmt.Fprintln(os.Stderr, "deployvouch: receipt", path, "signed and verified")
	return "valid", nil
}

// oldSettings names variables that still use the project's earlier prefix.
func oldSettings(env []string) []string {
	var out []string
	for _, kv := range env {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "SHIP"+"WITNESS_") {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// reviewPipeline reports whether CI is checking a proposed change, whose own files could waive its findings.
func reviewPipeline(githubEvent, gitlabSource string) bool {
	if strings.HasPrefix(githubEvent, "pull_request") {
		return true
	}
	switch gitlabSource {
	case "merge_request_event", "external_pull_request_event", "parent_pipeline":
		return true
	}
	return false
}
