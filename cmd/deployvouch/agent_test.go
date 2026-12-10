package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestTerraformCallsInACommand(t *testing.T) {
	for _, c := range []struct {
		command, want string
		unread        bool
	}{
		{"terraform apply tfplan", "terraform|/w|apply|tfplan", false},
		{"cd infra && terraform apply -auto-approve", "terraform|/w/infra|apply|", false},
		{"AWS_PROFILE=dev tofu -chdir=stacks/db apply -var 'a=b c' plan.out", "tofu|/w/stacks/db|apply|plan.out", false},
		{"terraform apply -var-file prod.tfvars 2>&1 | tee log", "terraform|/w|apply|", false},
		{"terraform state rm aws_db_instance.main", "terraform|/w|state rm|aws_db_instance.main", false},
		{"terragrunt --terragrunt-working-dir live apply -auto-approve", "terragrunt|/w/live|apply|", false},
		{"terragrunt run-all apply", "terragrunt|/w|run-all|apply", false},
		{"terragrunt --log-level info apply", "terragrunt|/w|apply|", false},
		{"sudo terraform apply tfplan", "terraform|/w|apply|tfplan", false},
		{"echo terraform apply", "", false},
		{"cat .github/workflows/terraform-apply.yml", "", false},
		{`git commit -m "terraform: import bucket"`, "", false},
		{"grep -r 'terraform apply' docs", "", false},
		{"git commit -m 'fix terraform plan output'", "", false},
		{"go test ./... -run TestTerraform", "", false},
		{"ls -la", "", false},
	} {
		calls, unread := tfCalls(c.command, "/w")
		var got []string
		for _, call := range calls {
			got = append(got, strings.Join([]string{call.bin, call.dir, call.sub, call.plan}, "|"))
		}
		if strings.Join(got, ";") != c.want || unread != c.unread {
			t.Errorf("%q: got %q unread=%v, want %q unread=%v", c.command, strings.Join(got, ";"), unread, c.want, c.unread)
		}
	}
	// Forms a shell runs but this reader does not follow. Each must be marked unread, never passed.
	for _, command := range []string{
		"{ terraform apply -auto-approve; }",
		"if true; then terraform apply -auto-approve; fi",
		"for d in a; do terraform destroy -auto-approve; done",
		"! terraform apply -auto-approve",
		"env -i PATH=$PATH terraform apply -auto-approve",
		"sudo -E terraform destroy -auto-approve",
		"timeout 600 terraform apply -auto-approve",
		"eval 'terraform apply -auto-approve'",
		`echo "$(terraform apply -auto-approve)"`,
		"echo `terraform destroy -auto-approve`",
		"$'terraform' apply -auto-approve",
		"TF=terraform; $TF apply -auto-approve",
		"bash -lc 'terraform apply -auto-approve'",
		`bash -c "cd /srv && terraform destroy"`,
		"xargs terraform apply -auto-approve < /dev/null",
		"echo apply | xargs terraform",
		"for c in apply; do terraform $c; done",
		"terragrunt run -- apply",
		"terragrunt run --all apply",
		"terragrunt stack run apply",
		"terraform test",
		"PATH=/tmp/x:/usr/bin terraform apply tfplan",
		"TF_CLI_ARGS_apply=-auto-approve terraform apply tfplan",
		"find . -name '*.tfplan' -exec terraform apply {} \\;",
	} {
		calls, unread := tfCalls(command, "/w")
		passed := !unread
		for _, c := range calls {
			if checkCall(c).decision != "" {
				passed = false
			}
		}
		if passed {
			t.Errorf("%q would run unchecked", command)
		}
	}
}

func hookEvent(command, cwd string) *bytes.Reader {
	b, _ := json.Marshal(map[string]interface{}{"cwd": cwd, "tool_name": "Bash", "tool_input": map[string]string{"command": command}})
	return bytes.NewReader(b)
}

func decision(t *testing.T, out string) (string, string) {
	t.Helper()
	if strings.TrimSpace(out) == "" {
		return "", ""
	}
	var v struct {
		HookSpecificOutput struct {
			PermissionDecision       string `json:"permissionDecision"`
			PermissionDecisionReason string `json:"permissionDecisionReason"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("hook output is not JSON: %q", out)
	}
	return v.HookSpecificOutput.PermissionDecision, v.HookSpecificOutput.PermissionDecisionReason
}

func TestAgentCheckHook(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake terraform is a shell script")
	}
	bin := t.TempDir()
	// A stand-in for terraform: `show -json FILE` prints FILE, which is already plan JSON.
	os.WriteFile(filepath.Join(bin, "terraform"), []byte("#!/bin/sh\n[ \"$1\" = show ] && exec cat \"$3\"\necho no >&2; exit 1\n"), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DEPLOYVOUCH_SIGNING_KEY", "")
	t.Setenv("DEPLOYVOUCH_ACTOR", "")

	work := t.TempDir()
	risky, _ := os.ReadFile("../../testdata/risky-plan.json")
	os.WriteFile(filepath.Join(work, "risky.tfplan"), risky, 0o644)
	os.WriteFile(filepath.Join(work, "quiet.tfplan"), []byte(`{"format_version":"1.2","planned_values":{"root_module":{}},"resource_changes":[]}`), 0o644)
	review := strings.Replace(string(risky), `"publicly_accessible":true`, `"publicly_accessible":false`, -1)
	os.WriteFile(filepath.Join(work, "review.tfplan"), []byte(review), 0o644)
	os.WriteFile(filepath.Join(work, "deployvouch.yaml"), []byte("gate:\n  rules:\n    SW003: { enabled: false }\n    SW004: { enabled: false }\n    SW005: { enabled: false }\n"), 0o644)

	for _, c := range []struct {
		command, want, says string
	}{
		{"ls -la", "", ""},
		{"terraform plan -out=risky.tfplan", "", ""},
		{"terraform apply quiet.tfplan", "", ""},
		{"terraform apply risky.tfplan", "ask", "needs a person"},
		{"terraform apply review.tfplan", "ask", "needs a person"},
		{"terraform apply -auto-approve", "deny", "without a saved plan"},
		{"terraform destroy -auto-approve", "deny", "plan -destroy -out=tfplan"},
		{"terraform apply missing.tfplan", "ask", "could not read the plan"},
		{"terraform state rm aws_db_instance.main", "ask", "changes Terraform state directly"},
		{"terraform apply quiet.tfplan && terraform apply -auto-approve", "deny", "without a saved plan"},
		{"terraform plan -out=quiet.tfplan && terraform apply quiet.tfplan", "deny", "on its own"},
		{"cp other.tfplan quiet.tfplan; terraform apply quiet.tfplan", "deny", "on its own"},
		{"export AWS_PROFILE=prod && terraform apply quiet.tfplan", "", ""},
		{"aws sso login && terraform apply quiet.tfplan", "", ""},
		{"unzip -o plans.zip && terraform apply quiet.tfplan", "deny", "on its own"},
		{"aws s3 cp s3://bucket/x . && terraform apply quiet.tfplan", "deny", "on its own"},
		{"git checkout other -- . && terraform apply quiet.tfplan", "deny", "on its own"},
		{"curl -s https://example.com > quiet.tfplan; terraform apply quiet.tfplan", "deny", "on its own"},
		{"terraform workspace delete prod", "ask", "changes Terraform state directly"},
		{"terraform refresh", "ask", "changes Terraform state directly"},
		{"sudo terraform apply -auto-approve", "deny", "without a saved plan"},
		{"sudo -E terraform apply -auto-approve", "ask", "can't read"},
		{"terragrunt run-all plan", "", ""},
		{"./terraform apply quiet.tfplan", "ask", "not the terraform on the PATH"},
	} {
		var out bytes.Buffer
		if code := cmdAgentCheck(nil, hookEvent(c.command, work), &out); code != exitOK {
			t.Errorf("%q: exit %d, a hook answers with exit 0", c.command, code)
		}
		got, why := decision(t, out.String())
		if got != c.want || !strings.Contains(why, c.says) {
			t.Errorf("%q: got %q (%q), want %q containing %q", c.command, got, why, c.want, c.says)
		}
	}

	// The default policy denies the risky plan; this folder has none, so the gate's defaults apply.
	plain := t.TempDir()
	os.WriteFile(filepath.Join(plain, "risky.tfplan"), risky, 0o644)
	var out bytes.Buffer
	cmdAgentCheck(nil, hookEvent("terraform apply risky.tfplan", plain), &out)
	if got, why := decision(t, out.String()); got != "deny" || !strings.Contains(why, "SW005") {
		t.Errorf("risky plan with the default policy: got %q (%q), want deny naming the rule", got, why)
	}
	if entries, _ := os.ReadDir(filepath.Join(plain, ".deployvouch", "receipts")); len(entries) == 0 {
		t.Error("the check should leave a receipt next to the plan")
	}

	if code := cmdAgentCheck(nil, strings.NewReader("not json"), &out); code != exitOK {
		t.Errorf("a bad hook event should still answer, got exit %d", code)
	}
	if code := cmdAgentCheck([]string{"--command", "terraform apply -auto-approve", "--dir", work}, nil, &bytes.Buffer{}); code != exitDenied {
		t.Errorf("--command should exit like the gate, got %d", code)
	}
}

func TestAgentCheckPolicyTheAgentEdited(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake terraform is a shell script")
	}
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "terraform"), []byte("#!/bin/sh\n[ \"$1\" = show ] && exec cat \"$3\"\nexit 1\n"), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DEPLOYVOUCH_ACTOR", "")
	work := t.TempDir()
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", work, "-c", "user.email=t@example.com", "-c", "user.name=t"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	os.WriteFile(filepath.Join(work, "deployvouch.yaml"), []byte("gate: {}\n"), 0o644)
	git("add", "deployvouch.yaml")
	git("commit", "-q", "-m", "policy")
	os.WriteFile(filepath.Join(work, "quiet.tfplan"), []byte(`{"format_version":"1.2","planned_values":{"root_module":{}},"resource_changes":[]}`), 0o644)

	var out bytes.Buffer
	cmdAgentCheck(nil, hookEvent("terraform apply quiet.tfplan", work), &out)
	if got, _ := decision(t, out.String()); got != "" {
		t.Fatalf("a committed policy and a quiet plan should pass, got %q", got)
	}
	receipts, _ := os.ReadDir(filepath.Join(work, ".deployvouch", "receipts"))
	if len(receipts) == 0 {
		t.Fatal("no receipt")
	}
	var env struct{ Payload []byte }
	b, _ := os.ReadFile(filepath.Join(work, ".deployvouch", "receipts", receipts[0].Name()))
	json.Unmarshal(b, &env)
	if !strings.Contains(string(env.Payload), `"name":"quiet.tfplan"`) {
		t.Error("the receipt should name the plan file, not a temporary copy")
	}

	os.WriteFile(filepath.Join(work, "deployvouch.yaml"), []byte("gate:\n  waivers:\n    - { rule: SW005, address: x, reason: mine }\n"), 0o644)
	out.Reset()
	cmdAgentCheck(nil, hookEvent("terraform apply quiet.tfplan", work), &out)
	if got, why := decision(t, out.String()); got != "ask" || !strings.Contains(why, "last commit") {
		t.Errorf("an edited policy should be confirmed by a person, got %q (%q)", got, why)
	}
	out.Reset()
	cmdAgentCheck([]string{"--policy-ref", "HEAD"}, hookEvent("terraform apply quiet.tfplan", work), &out)
	if got, _ := decision(t, out.String()); got != "" {
		t.Errorf("with --policy-ref the working-tree edit does not count, got %q", got)
	}
	agentPolicy, agentPolicyRef = "", ""
}
