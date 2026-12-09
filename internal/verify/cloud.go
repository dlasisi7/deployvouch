package verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"sort"
	"strings"
	"time"

	tfjson "github.com/hashicorp/terraform-json"
)

// AWSResourceCheck reads one live resource through the AWS Cloud Control API and checks its
// properties. It needs the aws CLI and credentials that can read the resource.
type AWSResourceCheck struct {
	Type    string        `yaml:"type"`
	ID      string        `yaml:"id"`
	Region  string        `yaml:"region"`
	Profile string        `yaml:"profile"`
	Absent  bool          `yaml:"absent"`
	Expect  []Assert      `yaml:"expect"`
	Timeout time.Duration `yaml:"timeout"`
}

var awsCLI = "aws"

func (a *AWSResourceCheck) check() (string, error) {
	timeout := a.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	args := []string{"cloudcontrol", "get-resource", "--type-name", a.Type, "--identifier", a.ID, "--output", "json"}
	if a.Region != "" {
		args = append(args, "--region", a.Region)
	}
	if a.Profile != "" {
		args = append(args, "--profile", a.Profile)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, awsCLI, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() != nil {
		return "", fmt.Errorf("reading %s %s timed out after %s", a.Type, a.ID, timeout)
	}
	if err != nil {
		if strings.Contains(errb.String(), "ResourceNotFoundException") {
			if a.Absent {
				return fmt.Sprintf("%s %s does not exist", a.Type, a.ID), nil
			}
			return "", fmt.Errorf("%s %s does not exist", a.Type, a.ID)
		}
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return "", fmt.Errorf("could not run the aws CLI: %v", err)
		}
		// Anything else (expired credentials, access denied) means nothing was verified.
		return "", fmt.Errorf("could not read %s %s: %s", a.Type, a.ID, firstLine(errb.String()))
	}
	if a.Absent {
		return "", fmt.Errorf("%s %s still exists", a.Type, a.ID)
	}
	var resp struct {
		ResourceDescription struct {
			Properties string
		}
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil || resp.ResourceDescription.Properties == "" {
		return "", fmt.Errorf("unexpected Cloud Control answer for %s %s", a.Type, a.ID)
	}
	if err := checkJSON([]byte(resp.ResourceDescription.Properties), a.Expect); err != nil {
		return "", fmt.Errorf("%s %s: %v", a.Type, a.ID, err)
	}
	if len(a.Expect) == 0 {
		return fmt.Sprintf("%s %s exists", a.Type, a.ID), nil
	}
	return fmt.Sprintf("%s %s exists and meets %d expectation(s)", a.Type, a.ID, len(a.Expect)), nil
}

// TerraformAppliedCheck proves a plan was really applied: every resource the plan said it would
// create or change is in the state with the values the plan promised, and every resource it
// said it would destroy is gone. A job that skipped apply, applied half, or applied a
// different plan fails here even when it exits 0.
type TerraformAppliedCheck struct {
	Plan string `yaml:"plan"`
	// State is the output of `terraform show -json` after the apply. Leave it empty and set Dir
	// to have the check read the state itself.
	State string `yaml:"state"`
	Dir   string `yaml:"dir"`
	// SHA256 pins the plan, normally to the hash the gate approved.
	SHA256 string `yaml:"sha256"`
	// PresenceOnly skips comparing attribute values.
	PresenceOnly bool          `yaml:"presence_only"`
	Timeout      time.Duration `yaml:"timeout"`
	pinned       bool
}

var terraformCLI = "terraform"

// PlanSHA256 hashes a plan file the same way the gate does.
func PlanSHA256(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func (t *TerraformAppliedCheck) check() (string, error) {
	raw, err := os.ReadFile(t.Plan)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	sha := hex.EncodeToString(sum[:])
	want := strings.TrimPrefix(strings.TrimSpace(t.SHA256), "sha256:")
	if t.pinned && want == "" {
		return "", errors.New("sha256 is set in the checks file but is empty, so the plan can't be matched to the approved one")
	}
	if want != "" && !strings.EqualFold(want, sha) {
		return "", fmt.Errorf("%s is not the approved plan (sha256 %s, expected %s)", t.Plan, short(sha), short(want))
	}
	var plan tfjson.Plan
	if err := json.Unmarshal(raw, &plan); err != nil {
		return "", fmt.Errorf("%s is not a Terraform JSON plan: %w", t.Plan, err)
	}
	if plan.PlannedValues == nil {
		return "", fmt.Errorf("%s is not a Terraform plan (no planned_values)", t.Plan)
	}

	stateRaw, err := t.readState()
	if err != nil {
		return "", err
	}
	// State output has no resource_changes; a plan passed as state would compare the plan with itself.
	var probe struct {
		ResourceChanges json.RawMessage `json:"resource_changes"`
	}
	if json.Unmarshal(stateRaw, &probe) == nil && probe.ResourceChanges != nil {
		return "", errors.New("state is a plan, not state: run `terraform show -json` with no plan file, after the apply")
	}
	var state tfjson.State
	if err := json.Unmarshal(stateRaw, &state); err != nil {
		return "", fmt.Errorf("the state is not `terraform show -json` output: %w", err)
	}
	live := map[string]map[string]any{}
	if state.Values != nil {
		collect(state.Values.RootModule, live)
	}

	var problems []string
	var created, updated, destroyed int
	for _, rc := range plan.ResourceChanges {
		if rc == nil || rc.Change == nil || rc.Mode != tfjson.ManagedResourceMode {
			continue
		}
		// A deposed object shares its address with the live one that replaced it.
		if rc.DeposedKey != "" {
			continue
		}
		a := rc.Change.Actions
		switch {
		case a.Delete():
			if _, ok := live[rc.Address]; ok {
				problems = append(problems, rc.Address+" was to be destroyed but is still in the state")
				continue
			}
			destroyed++
		case a.Create(), a.Update(), a.Replace():
			got, ok := live[rc.Address]
			if !ok {
				problems = append(problems, rc.Address+" was to be "+verb(a)+" but is not in the state")
				continue
			}
			// A replacement keeps its address and often its settings, so the proof is a new id.
			if a.Replace() {
				before, _ := rc.Change.Before.(map[string]any)
				if old, ok := before["id"].(string); ok && old != "" && got["id"] == old {
					problems = append(problems, rc.Address+" was to be replaced but the state still holds the old object")
					continue
				}
			}
			if !t.PresenceOnly {
				if diff := differing(rc.Change, got); len(diff) > 0 {
					problems = append(problems, fmt.Sprintf("%s does not have the planned value for %s", rc.Address, strings.Join(diff, ", ")))
					continue
				}
			}
			if a.Update() {
				updated++
			} else {
				created++
			}
		}
	}
	if len(problems) > 0 {
		n := len(problems)
		if n > 8 {
			problems = append(problems[:8], fmt.Sprintf("and %d more", n-8))
		}
		return "", fmt.Errorf("the plan (sha256 %s) was not fully applied, %d problem(s): %s", short(sha), n, strings.Join(problems, "; "))
	}
	if created+updated+destroyed == 0 {
		return fmt.Sprintf("the plan (sha256 %s) had no changes to apply", short(sha)), nil
	}
	return fmt.Sprintf("the plan (sha256 %s) is fully applied: %d created or replaced, %d updated, %d destroyed", short(sha), created, updated, destroyed), nil
}

func (t *TerraformAppliedCheck) readState() ([]byte, error) {
	if t.State != "" {
		return os.ReadFile(t.State)
	}
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, terraformCLI, "-chdir="+t.Dir, "show", "-json")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("reading the state in %s timed out after %s", t.Dir, timeout)
		}
		return nil, fmt.Errorf("could not read the state in %s: %s", t.Dir, firstLine(errb.String()))
	}
	return out.Bytes(), nil
}

func collect(m *tfjson.StateModule, into map[string]map[string]any) {
	if m == nil {
		return
	}
	for _, r := range m.Resources {
		if r != nil && r.Mode == tfjson.ManagedResourceMode {
			into[r.Address] = r.AttributeValues
		}
	}
	for _, c := range m.ChildModules {
		collect(c, into)
	}
}

// differing names the top-level attributes that do not hold what the plan promised. For an
// update only the attributes the plan set out to change are compared: providers carry read-only
// values such as an RDS latest_restorable_time through a plan unchanged, and those move on their
// own. Values are never returned, since they may be secrets.
func differing(c *tfjson.Change, got map[string]any) []string {
	after, ok := c.After.(map[string]any)
	if !ok {
		return nil
	}
	before, _ := c.Before.(map[string]any)
	update := c.Actions.Update()
	unknown, _ := c.AfterUnknown.(map[string]any)
	var out []string
	for k, want := range after {
		if hasUnknown(unknown[k]) {
			continue
		}
		if update && same(before[k], want) {
			continue
		}
		if !same(want, got[k]) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func same(a, b any) bool {
	return reflect.DeepEqual(normalize(a), normalize(b)) || (empty(a) && empty(b))
}

// hasUnknown reports whether any part of an after_unknown value is true. Terraform writes a
// fully known collection there as {} or [false], which must still be compared.
func hasUnknown(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case []any:
		for _, el := range t {
			if hasUnknown(el) {
				return true
			}
		}
	case map[string]any:
		for _, el := range t {
			if hasUnknown(el) {
				return true
			}
		}
	}
	return false
}

// Providers store an unset collection as null in one place and as empty in another.
func empty(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	case string:
		return t == ""
	}
	return false
}

func verb(a tfjson.Actions) string {
	switch {
	case a.Replace():
		return "replaced"
	case a.Update():
		return "updated"
	}
	return "created"
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}
