package verify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestExactJSONEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, doc, expect string
		pass              bool
	}{
		{"adjacent IDs", `{"id":9007199254740992}`, "path: id, equals: 9007199254740993", false},
		{"forbidden ID", `{"id":9007199254740992}`, "path: id, not_equals: 9007199254740993", true},
		{"repeated ID", `{"id":9007199254740993}`, "path: id, not_equals: 9007199254740993", false},
		{"nested", `{"jobs":[{"id":9007199254740992}]}`, "path: jobs, equals: [{id: 9007199254740993}]", false},
		{"unquoted maximum unsigned", `{"id":18446744073709551615}`, "path: id, equals: 18446744073709551615", true},
		{"decimal", `{"id":0.12345678901234567891}`, "path: id, equals: 0.12345678901234567892", false},
		{"mixed representations", `{"id":1.00e1}`, "path: id, equals: 10, min: 10.0, max: 1e1", true},
		{"string", `{"id":"10"}`, "path: id, equals: 10", false},
		{"range floor", `{"id":9007199254740992}`, "path: id, min: 9007199254740993", false},
		{"range ceiling", `{"id":9007199254740993}`, "path: id, max: 9007199254740992", false},
		{"negative", `{"id":-9007199254740993}`, "path: id, min: -9007199254740992", false},
		{"filter", `{"items":[{"id":9007199254740993,"ok":true}]}`, `path: "items[id=9007199254740993].ok", equals: true`, true},
		{"decimal filter", `{"items":[{"id":1.00e0,"ok":true}]}`, `path: "items[id=1].ok", equals: true`, true},
		{"decimal match", `{"id":0.123450e1}`, `path: id, matches: '^1[.]2345$'`, true},
		{"duplicate field", `{"id":1,"id":2}`, "path: id, equals: 2", false},
		{"trailing document", `{"id":1}{"id":2}`, "path: id, equals: 1", false},
		{"malformed suffix", `{"id":1}x`, "path: id, equals: 1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var a Assert
			if err := yaml.Unmarshal([]byte("{"+tc.expect+"}"), &a); err != nil {
				t.Fatal(err)
			}
			err := CheckSample([]byte(tc.doc), []Assert{a})
			if (err == nil) != tc.pass {
				t.Fatalf("pass=%v, got %v", tc.pass, err)
			}
			if tc.name == "adjacent IDs" && (!strings.Contains(err.Error(), "9007199254740993") || !strings.Contains(err.Error(), "9007199254740992")) {
				t.Fatal(err)
			}
		})
	}
}

func TestInvalidBounds(t *testing.T) {
	for _, tc := range []string{"min: .nan", "max: .inf", "min: true", "max: '1'", "min: 1.0e-2048"} {
		var a Assert
		if err := yaml.Unmarshal([]byte(tc), &a); err == nil {
			t.Errorf("accepted %q", tc)
		}
	}
}

func TestExactTerraformEvidence(t *testing.T) {
	dir := t.TempDir()
	put := func(name, doc string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	plan := put("plan.json", `{"format_version":"1.0","planned_values":{"root_module":{}},"resource_changes":[{"address":"example.a","mode":"managed","type":"example","name":"a","change":{"actions":["create"],"after":{"build":9007199254740993}}}]}`)
	state := `{"format_version":"1.0","values":{"root_module":{"resources":[{"address":"example.a","mode":"managed","type":"example","name":"a","values":{"build":9007199254740993}}]}}}`
	c := TerraformAppliedCheck{Plan: plan, State: put("good.json", state)}
	if _, err := c.check(); err != nil {
		t.Fatal(err)
	}
	c.State = put("stale.json", strings.Replace(state, "9007199254740993", "9007199254740992", 1))
	if _, err := c.check(); err == nil {
		t.Fatal("accepted a different build in state")
	}
}

func TestCommandBoundsRequireFiniteDecimal(t *testing.T) {
	for _, tc := range []struct {
		out, expect string
		pass        bool
	}{
		{"NaN", "number_min: 1", false}, {"Inf", "number_min: 1", false}, {"-Inf", "number_max: 3", false},
		{"9007199254740993", "number_max: 9007199254740992", false},
		{"9007199254740992", "number_min: 9007199254740993", false},
		{"1.25e-2", "number_min: 0.0125", true},
		{"0/3", "number_min: 0", false},
	} {
		var c CommandCheck
		if err := yaml.Unmarshal([]byte(tc.expect), &c); err != nil {
			t.Fatal(err)
		}
		c.Run = "echo " + tc.out
		if _, err := c.check(); (err == nil) != tc.pass {
			t.Errorf("%s, %s: %v", tc.out, tc.expect, err)
		}
	}
}
