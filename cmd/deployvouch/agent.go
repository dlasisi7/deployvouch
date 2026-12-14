package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// A Terraform command an agent is about to run.
type tfCall struct {
	bin, dir, sub, plan string
	args                []string
	words               []string            // the words after the subcommand that are not flags
	before              []string            // the commands that run before it in the same line
	kube                bool                // kubectl or helm, not Terraform
	flags               map[string][]string // kubectl and helm flags with their values
}

var tfBins = map[string]bool{"terraform": true, "tofu": true, "terragrunt": true}

// Flags that take their value as the next word when it is not given with =.
var valued = map[string]bool{"-var": true, "-var-file": true, "-target": true, "-replace": true, "-state": true, "-state-out": true,
	"-backup": true, "-lock-timeout": true, "-parallelism": true, "-out": true}

// words splits a shell command into words and the operators between them. It reads quotes and
// backslashes, which is enough to find the commands in it, not to run them.
func words(s string) []string {
	var out []string
	var cur strings.Builder
	in := false
	flush := func() {
		if in {
			out = append(out, cur.String())
			cur.Reset()
			in = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'':
			in = true
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				j = len(s) - i - 1
			}
			cur.WriteString(s[i+1 : i+1+j])
			i += j + 1
		case c == '"':
			in = true
			for i++; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				cur.WriteByte(s[i])
			}
		case c == '&' && (i > 0 && s[i-1] == '>' || i+1 < len(s) && s[i+1] == '>'):
			in = true
			cur.WriteByte(c)
		case c == '\\' && i+1 < len(s):
			in = true
			i++
			if s[i] != '\n' {
				cur.WriteByte(s[i])
			}
		case c == ' ' || c == '\t':
			flush()
		case c == '\n' || c == ';' || c == '|' || c == '&' || c == '(' || c == ')':
			flush()
			out = append(out, ";")
		default:
			in = true
			cur.WriteByte(c)
		}
	}
	flush()
	return out
}

// Words that mean a command can change infrastructure or state.
var risky = regexp.MustCompile(`(?i)\b(apply|destroy|import|taint|untaint|refresh|force-unlock|run-all|apply-all|destroy-all|test|state (rm|mv|push|replace-provider)|workspace delete|delete|uninstall|drain|patch|replace)\b`)

// Terraform, kubectl and Helm names written in any form a shell might still run, such as $'terraform'.
var tfMention = regexp.MustCompile(`(?i)(terraform|tofu|terragrunt|kubectl|(^|[^\w-])helm([^\w-]|$))`)

// Subcommands that only read or prepare, and leave infrastructure and state alone.
var readOnly = map[string]bool{"plan": true, "init": true, "validate": true, "fmt": true, "show": true, "output": true, "providers": true,
	"version": true, "graph": true, "console": true, "get": true, "login": true, "logout": true, "metadata": true, "modules": true,
	"state list": true, "state show": true, "state pull": true, "workspace list": true, "workspace show": true, "workspace select": true,
	"workspace new": true, "hclfmt": true, "render-json": true, "output-module-groups": true, "graph-dependencies": true, "terragrunt-info": true,
	"validate-inputs": true, "info": true, "find": true, "list": true, "render": true, "plan-all": true, "validate-all": true, "output-all": true,
	"hclvalidate": true}

// Subcommands that change something, or run others that may.
var changing = map[string]bool{"apply": true, "destroy": true, "import": true, "taint": true, "untaint": true, "refresh": true,
	"force-unlock": true, "state": true, "workspace": true, "test": true, "run": true, "run-all": true, "stack": true, "apply-all": true,
	"destroy-all": true, "exec": true}

// Verbs that change infrastructure or state when Terragrunt runs them across modules.
var changingVerb = map[string]bool{"apply": true, "destroy": true, "import": true, "taint": true, "untaint": true, "refresh": true,
	"force-unlock": true, "state": true, "test": true, "apply-all": true, "destroy-all": true}

// Terragrunt global flags that take their value as the next word and change where it runs.
var tgValued = map[string]bool{"--terragrunt-working-dir": true, "--working-dir": true, "--terragrunt-config": true, "--config": true}

// Programs that only print or search text. Terraform named in their arguments is only text,
// unless a substitution runs it.
var textOnly = map[string]bool{"echo": true, "printf": true, "cat": true, "grep": true, "egrep": true, "rg": true, "git": true,
	"ls": true, "head": true, "tail": true, "less": true, "wc": true, "jq": true, "diff": true, "which": true,
	"type": true, "man": true, "file": true, "stat": true, "tree": true}

// Plain wrappers that just run the next word.
var wrappers = map[string]bool{"time": true, "nohup": true, "exec": true, "command": true, "env": true, "sudo": true}

// Settings that change which program runs, or what Terraform does with its arguments.
// The same settings named without a value, as `export KUBECONFIG` exports one set earlier.
var steeringName = regexp.MustCompile(`^(PATH|TF_CLI_ARGS\w*|TF_CLI_CONFIG_FILE|TERRAGRUNT_\w+|TG_\w+|KUBECONFIG|KUBECTL_\w+|HELM_\w+)$`)

var steering = regexp.MustCompile(`^(PATH|TF_CLI_ARGS\w*|TF_CLI_CONFIG_FILE|TERRAGRUNT_\w+|TG_\w+|KUBECONFIG|KUBECTL_\w+|HELM_\w+)=`)

// namesTerraform reports whether any word, or any part of a quoted word, is a Terraform program.
func namesTerraform(ws []string) bool {
	for _, w := range ws {
		for _, tok := range strings.Fields(w) {
			if base := strings.ToLower(filepath.Base(tok)); tfBins[base] || kubeBins[base] {
				return true
			}
		}
	}
	return false
}

// tfCalls finds the Terraform commands in a shell command, and the directory each runs in. It
// reads only plain commands. A command it can't read that may still run Terraform is returned as
// unread, so the caller asks a person instead of passing it.
func tfCalls(command, dir string) (calls []tfCall, unread bool) {
	ws := words(command)
	var before []string
	for start := 0; start < len(ws); {
		end := start
		for end < len(ws) && ws[end] != ";" {
			end++
		}
		seg := ws[start:end]
		start = end + 1
		text := strings.Join(seg, " ")
		for len(seg) > 0 && (strings.Contains(seg[0], "=") && !strings.HasPrefix(seg[0], "-") ||
			wrappers[seg[0]] && len(seg) > 1 && !strings.HasPrefix(seg[1], "-")) {
			if strings.ContainsAny(seg[0], "$`") || steering.MatchString(seg[0]) {
				unread = true
			}
			seg = seg[1:]
		}
		if len(seg) == 0 {
			continue
		}
		name := strings.ToLower(filepath.Base(seg[0]))
		if name == "export" || name == "set" || name == "declare" || name == "typeset" || name == "readonly" || name == "local" {
			for _, w := range seg[1:] {
				if steering.MatchString(w) || steeringName.MatchString(w) {
					unread = true
				}
			}
		}
		substitutes := strings.Contains(text, "$(") || strings.Contains(text, "`")
		switch {
		case name == "cd" && len(seg) == 2 && !strings.ContainsAny(seg[1], "$`"):
			if filepath.IsAbs(seg[1]) {
				dir = seg[1]
			} else {
				dir = filepath.Join(dir, seg[1])
			}
			continue
		case kubeBins[name]:
			c := kubeCall(seg, dir, before)
			before = append(before, text+" >")
			if strings.ContainsAny(text, "$`") {
				unread = true
				continue
			}
			calls = append(calls, c)
			continue
		case !tfBins[name]:
			switch {
			case substitutes && tfMention.MatchString(text):
				unread = true
			case textOnly[name]:
			case namesTerraform(seg[1:]), strings.ContainsAny(seg[0], "$`") && risky.MatchString(text),
				tfMention.MatchString(seg[0]) && risky.MatchString(text):
				unread = true
			}
			before = append(before, text)
			continue
		}
		c := tfCall{bin: seg[0], dir: dir, before: append([]string(nil), before...)}
		// Terraform before an apply in the same line can write the plan file it reads.
		before = append(before, text+" >")
		rest := seg[1:]
		// Global flags come first. A flag this reader does not know may take the next word as its
		// value, so the subcommand is then taken to be the riskiest word that could be it.
		unsure := false
		for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
			flagName, v, hasValue := strings.Cut(rest[0], "=")
			rest = rest[1:]
			switch {
			case flagName == "-chdir" || tgValued[flagName]:
				if !hasValue && len(rest) > 0 {
					v, rest = rest[0], rest[1:]
				}
				if filepath.IsAbs(v) {
					c.dir = v
				} else {
					c.dir = filepath.Join(dir, v)
				}
			case !hasValue && strings.HasPrefix(flagName, "--") && len(rest) > 0 && !readOnly[rest[0]] && !changing[rest[0]]:
				rest = rest[1:]
			case !hasValue && strings.HasPrefix(flagName, "--"):
				unsure = true
			}
		}
		if unsure {
			for i, w := range rest {
				if changing[w] {
					rest = rest[i:]
					break
				}
				if strings.HasPrefix(w, "-") {
					break
				}
			}
		}
		if len(rest) == 0 {
			continue
		}
		c.sub, rest = rest[0], rest[1:]
		if (c.sub == "state" || c.sub == "workspace") && len(rest) > 0 {
			c.sub, rest = c.sub+" "+rest[0], rest[1:]
		}
		for i := 0; i < len(rest); i++ {
			w := rest[i]
			switch {
			case strings.ContainsAny(w, "<>"):
				// A redirection; a bare one takes the next word as its file.
				if strings.HasSuffix(w, ">") || strings.HasSuffix(w, "<") {
					i++
				}
			case w == "--":
			case strings.HasPrefix(w, "-"):
				c.args = append(c.args, w)
				if valued[w] && i+1 < len(rest) {
					i++
				}
			default:
				c.words = append(c.words, w)
				if c.plan == "" {
					c.plan = w
				}
			}
		}
		if strings.ContainsAny(c.sub+strings.Join(c.words, " "), "$`") {
			unread = true
			continue
		}
		calls = append(calls, c)
	}
	return calls, unread
}

type verdict struct {
	decision string // "", "ask" or "deny"
	reason   string
}

var rank = map[string]int{"": 0, "ask": 1, "deny": 2}

// checkCall decides one Terraform command. Only an apply of a saved plan can be checked, because
// only then is the change fixed before it runs.
func checkCall(c tfCall) verdict {
	if c.kube {
		return checkKube(c)
	}
	hasArg := func(a string) bool {
		for _, x := range c.args {
			if x == a || strings.HasPrefix(x, a+"=") {
				return true
			}
		}
		return false
	}
	plan := func(destroy bool) string {
		d := ""
		if destroy {
			d = "-destroy "
		}
		return fmt.Sprintf("Save the plan first with `%s plan %s-out=tfplan`, then run `%s apply tfplan`, so DeployVouch can check the exact change before it runs.", c.bin, d, c.bin)
	}
	switch {
	case readOnly[c.sub]:
		return verdict{}
	case c.sub == "run" || c.sub == "run-all" || c.sub == "stack" || c.sub == "exec" || c.sub == "apply-all" || c.sub == "destroy-all":
		verbs := append([]string{c.sub}, c.words...)
		for _, v := range verbs {
			if changingVerb[v] {
				return verdict{"deny", "This runs Terraform across many modules at once, which DeployVouch can't check. Plan and apply each module with a saved plan."}
			}
		}
		for _, v := range c.words {
			if readOnly[v] {
				return verdict{}
			}
		}
		return verdict{"ask", fmt.Sprintf("DeployVouch can't tell what `%s %s` runs, so a person should confirm it.", c.bin, strings.Join(verbs, " "))}
	case c.sub == "test":
		return verdict{"ask", fmt.Sprintf("`%s test` creates real infrastructure from the test files and destroys it afterwards, with no plan for DeployVouch to check. A person should confirm it.", c.bin)}
	case c.sub == "destroy":
		return verdict{"deny", "This destroys everything in the configuration, with no saved plan to check. " + plan(true)}
	case c.sub == "apply" && c.plan == "":
		return verdict{"deny", "This applies without a saved plan, so nobody can check what it will do before it runs. " + plan(hasArg("-destroy"))}
	case c.sub == "apply" && touchedBefore(c):
		return verdict{"deny", "Run the apply on its own, as a separate command after the plan is saved, so the plan DeployVouch checks is the plan that is applied."}
	case c.sub == "apply":
		return gatePlan(c)
	case c.sub == "import" || c.sub == "taint" || c.sub == "untaint" || c.sub == "refresh" || c.sub == "force-unlock" || strings.HasPrefix(c.sub, "state ") || strings.HasPrefix(c.sub, "workspace "):
		return verdict{"ask", fmt.Sprintf("`%s %s` changes Terraform state directly. There is no plan for DeployVouch to check, so a person should confirm it.", c.bin, c.sub)}
	}
	return verdict{"ask", fmt.Sprintf("DeployVouch does not know what `%s %s` does, so a person should confirm it.", c.bin, c.sub)}
}

// Where the gate reads its policy from, set by agent-check's flags.
var agentPolicy, agentPolicyRef string

// Programs that may run before an apply in the same line without being able to change the plan:
// they only set the environment, sign in, or print. Anything else could rewrite the plan file.
var harmlessBefore = map[string]bool{"export": true, "set": true, "unset": true, "true": true, "sleep": true, "pwd": true,
	"date": true, "whoami": true}

// Sign-in commands of the cloud CLIs, which can't write the plan file. Their other commands can.
var signIn = regexp.MustCompile(`^(aws (sso login|sts get-caller-identity|configure list)|gcloud (auth|config) |az (login|account show|account set))`)

// touchedBefore reports whether a command earlier in the same line could change the plan file
// between the check and the apply.
func touchedBefore(c tfCall) bool {
	name := filepath.Base(c.plan)
	for _, text := range c.before {
		first := strings.Fields(text)
		if len(first) == 0 {
			continue
		}
		prog := filepath.Base(first[0])
		if !harmlessBefore[prog] && !textOnly[prog] && !signIn.MatchString(text) || prog == "git" ||
			strings.Contains(text, name) || strings.ContainsAny(text, ">") || strings.Contains(text, "tee") {
			return true
		}
	}
	return false
}

// gatePlan reads the saved plan with Terraform itself and runs the gate on it.
func gatePlan(c tfCall) verdict {
	planFile := c.plan
	if !filepath.IsAbs(planFile) {
		planFile = filepath.Join(c.dir, planFile)
	}
	// Read the plan with the program on the hook's own PATH, not one the agent may have written.
	trusted, err := exec.LookPath(filepath.Base(c.bin))
	if err != nil {
		return verdict{"ask", fmt.Sprintf("DeployVouch could not find %s on its PATH, so it could not read the plan.", filepath.Base(c.bin))}
	}
	if strings.ContainsRune(c.bin, filepath.Separator) {
		named := c.bin
		if !filepath.IsAbs(named) {
			named = filepath.Join(c.dir, named)
		}
		a, errA := filepath.EvalSymlinks(named)
		b, errB := filepath.EvalSymlinks(trusted)
		if errA != nil || errB != nil || a != b {
			return verdict{"ask", fmt.Sprintf("This runs %s, not the %s on the PATH, so DeployVouch can't be sure the plan it reads is the one that is applied. A person should confirm it.", c.bin, filepath.Base(c.bin))}
		}
	}
	cmd := exec.Command(trusted, "show", "-json", "-no-color", planFile)
	cmd.Dir = c.dir
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		for _, line := range strings.Split(msg, "\n") {
			if l := strings.Trim(line, " │╷╵"); strings.HasPrefix(l, "Error:") {
				msg = strings.TrimSpace(strings.TrimPrefix(l, "Error:"))
				break
			}
		}
		if i := strings.IndexByte(msg, '\n'); i > 0 {
			msg = msg[:i]
		}
		return verdict{"ask", fmt.Sprintf("DeployVouch could not read the plan %s (%s), so it could not check it.", c.plan, msg)}
	}
	tmp, err := os.CreateTemp("", "deployvouch-plan-*.json")
	if err != nil {
		return verdict{"ask", "DeployVouch could not check the plan: " + err.Error()}
	}
	defer os.Remove(tmp.Name())
	tmp.Write(out.Bytes())
	tmp.Close()

	return runGate(c.dir, []string{"--plan", tmp.Name(), "--plan-name", c.plan}, "plan")
}

// runGate runs the gate where the change is made and turns its answer into the hook's.
func runGate(dir string, gateArgs []string, what string) verdict {
	// The gate reads the policy and writes receipts relative to the directory it runs in.
	if wd, err := os.Getwd(); err == nil {
		defer os.Chdir(wd)
	}
	if err := os.Chdir(dir); err != nil {
		return verdict{"ask", "DeployVouch could not check the " + what + ": " + err.Error()}
	}
	switch {
	case agentPolicyRef != "":
		gateArgs = append(gateArgs, "--policy-ref", agentPolicyRef)
	case agentPolicy != "":
		gateArgs = append(gateArgs, "--policy", agentPolicy)
	default:
		// The agent can edit files in its working tree. A policy that differs from the last commit
		// could waive its own finding, so a person looks first.
		if v, changed := policyEdited(dir); changed {
			return v
		}
	}
	var report bytes.Buffer
	code := cmdGate(gateArgs, &report)
	text := strings.TrimSpace(report.String())
	switch code {
	case exitOK:
		return verdict{}
	case exitDenied:
		return verdict{"deny", "DeployVouch blocked this " + what + ". Change it and try again.\n\n" + text}
	case exitNeedsReview:
		return verdict{"ask", "DeployVouch says this " + what + " needs a person to approve it.\n\n" + text}
	}
	return verdict{"ask", "DeployVouch could not check the " + what + ", so a person should confirm it."}
}

// policyEdited reports whether deployvouch.yaml where Terraform runs differs from the copy in the
// last commit. Outside a git repository there is nothing to compare with.
func policyEdited(dir string) (verdict, bool) {
	if err := exec.Command("git", "-C", dir, "rev-parse", "--is-inside-work-tree").Run(); err != nil {
		return verdict{}, false
	}
	now, nowErr := os.ReadFile(filepath.Join(dir, "deployvouch.yaml"))
	then, thenErr := exec.Command("git", "-C", dir, "show", "HEAD:./deployvouch.yaml").Output()
	switch {
	case nowErr != nil && thenErr != nil:
		return verdict{}, false
	case nowErr == nil && thenErr == nil && bytes.Equal(now, then):
		return verdict{}, false
	}
	return verdict{"ask", "deployvouch.yaml here is not the same as in the last commit, so the policy that checks this plan may have been edited in this session. A person should confirm it."}, true
}

// cmdAgentCheck checks a shell command an AI agent is about to run. Read from a Claude Code
// PreToolUse hook on stdin, it answers in the hook's JSON. With --command it prints the reason
// and exits like the gate.
func cmdAgentCheck(args []string, stdin io.Reader, stdout io.Writer) int {
	fs := flag.NewFlagSet("agent-check", flag.ContinueOnError)
	command := fs.String("command", "", "the shell command to check, instead of a hook event on stdin")
	dir := fs.String("dir", ".", "with --command, the directory it runs in")
	fs.StringVar(&agentPolicy, "policy", "", "policy file, outside anything the agent can edit (default: deployvouch.yaml where Terraform runs)")
	fs.StringVar(&agentPolicyRef, "policy-ref", "", "read deployvouch.yaml from this git ref, such as origin/main, so an edit in the working tree does not count")
	if err := fs.Parse(args); err != nil {
		return flagExit(err)
	}
	if agentPolicy != "" {
		// The gate runs in the Terraform directory, so a relative path is fixed here first.
		p, err := filepath.Abs(agentPolicy)
		if err != nil {
			return fail(err)
		}
		agentPolicy = p
	}
	if os.Getenv("DEPLOYVOUCH_ACTOR") == "" {
		os.Setenv("DEPLOYVOUCH_ACTOR", "agent:coding-agent")
	}
	hook := *command == ""
	cwd := *dir
	if hook {
		var ev struct {
			Cwd       string `json:"cwd"`
			ToolName  string `json:"tool_name"`
			ToolInput struct {
				Command string `json:"command"`
			} `json:"tool_input"`
		}
		if err := json.NewDecoder(stdin).Decode(&ev); err != nil {
			// An error exit would let the command through, so ask a person instead.
			return writeHookDecision(stdout, verdict{"ask", "DeployVouch could not read the hook event, so it could not check this command."})
		}
		if ev.ToolName != "" && ev.ToolName != "Bash" {
			return exitOK
		}
		*command, cwd = ev.ToolInput.Command, ev.Cwd
	}
	if cwd == "" {
		cwd = "."
	}
	abs, err := filepath.Abs(cwd)
	if err != nil {
		if hook {
			return writeHookDecision(stdout, verdict{"ask", "DeployVouch could not check this command: " + err.Error()})
		}
		return fail(err)
	}
	worst := verdict{}
	var reasons []string
	calls, unread := tfCalls(*command, abs)
	if unread {
		worst.decision = "ask"
		reasons = append(reasons, "This command runs Terraform, kubectl or Helm in a form DeployVouch can't read, such as inside a script, a substitution, a loop or another program, so it could not check it. Run `terraform apply tfplan` or `kubectl apply -f FILE` as a plain command so it can be checked.")
	}
	for _, c := range calls {
		v := checkCall(c)
		if v.decision == "" {
			continue
		}
		reasons = append(reasons, v.reason)
		if rank[v.decision] > rank[worst.decision] {
			worst.decision = v.decision
		}
	}
	worst.reason = strings.Join(reasons, "\n\n")
	if hook {
		if worst.decision == "" {
			return exitOK
		}
		return writeHookDecision(stdout, worst)
	}
	if worst.reason != "" {
		fmt.Fprintln(stdout, worst.reason)
	}
	switch worst.decision {
	case "deny":
		return exitDenied
	case "ask":
		return exitNeedsReview
	}
	return exitOK
}

func writeHookDecision(w io.Writer, v verdict) int {
	out := map[string]interface{}{"hookSpecificOutput": map[string]string{
		"hookEventName":            "PreToolUse",
		"permissionDecision":       v.decision,
		"permissionDecisionReason": v.reason,
	}}
	if err := json.NewEncoder(w).Encode(out); err != nil {
		return fail(errors.New("could not write the hook decision"))
	}
	return exitOK
}
