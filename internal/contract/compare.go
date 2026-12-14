package contract

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Changes never contain either side's values. Paths come from reviewed
// baseline keys and array indexes, not from unrecognized candidate fields.
type Change struct {
	Path     string `json:"path"`
	Reason   string `json:"reason"`
	Expected string `json:"expected"`
	Observed string `json:"observed"`
}

func (c Change) String() string {
	path := c.Path
	if path == "" {
		path = "(root)"
	}
	switch c.Reason {
	case "missing":
		return path + " is missing (expected " + c.Expected + ")"
	case "pin":
		return path + " changed from the pinned value"
	case "empty":
		return path + " is empty. Expected at least one item"
	default:
		return fmt.Sprintf("%s expected %s, got %s", path, c.Expected, c.Observed)
	}
}

type Report struct {
	Passed    bool     `json:"passed"`
	Checked   int      `json:"checked"`
	Changes   []Change `json:"changes"`
	Truncated bool     `json:"truncated,omitempty"`
}

func (r Report) String() string {
	if r.Passed {
		return fmt.Sprintf("JSON contract matched (%d checks)", r.Checked)
	}
	lines := make([]string, 0, len(r.Changes))
	for _, c := range r.Changes {
		lines = append(lines, c.String())
	}
	if r.Truncated {
		lines = append(lines, "more differences omitted")
	}
	return "JSON contract mismatch — " + strings.Join(lines, " · ")
}

// Markdown uses indented code for data-derived paths. Do not add URLs or
// sample values to this report. Review field names before sharing.
func (r Report) Markdown() string {
	var b strings.Builder
	b.WriteString("### DeployVouch · API compatibility\n\n")
	if r.Passed {
		b.WriteString("**Passed.** The candidate matched the sampled response contract.\n")
	} else {
		b.WriteString("**Failed.** Review the following changes before merging.\n\n")
		for _, c := range r.Changes {
			fmt.Fprintf(&b, "    %s\n", c.String())
		}
		if r.Truncated {
			b.WriteString("    More differences omitted.\n")
		}
	}
	b.WriteString("\nCompared required fields, JSON types and any pinned values. Additional fields are allowed.\n")
	return b.String()
}

func (r *Rule) Compare(raw []byte) (Report, error) {
	var out Report
	if err := r.Validate(); err != nil {
		return out, err
	}
	v, err := parse(raw)
	if err != nil {
		return out, err
	}
	out.Changes = []Change{}
	work := 0
	var walk func(*Rule, any, string) error
	add := func(c Change) {
		if len(out.Changes) < 20 {
			out.Changes = append(out.Changes, c)
		} else {
			out.Truncated = true
		}
	}
	walk = func(rule *Rule, actual any, path string) error {
		if out.Truncated {
			return nil
		}
		out.Checked++
		t := kind(actual)
		if t == "null" && rule.Nullable {
			return nil
		}
		if t != rule.Type {
			add(Change{path, "type", rule.Type, t})
			return nil
		}
		if rule.Pin != "" {
			d, err := digest(actual)
			if err != nil {
				return err
			}
			if d != rule.Pin {
				add(Change{path, "pin", "pinned " + t, "different " + t})
			}
		}
		switch x := actual.(type) {
		case map[string]any:
			work += len(rule.Fields)
			if work > 2_000_000 {
				return errors.New("response is too complex to compare")
			}
			for _, k := range names(rule.Fields) {
				if out.Truncated {
					break
				}
				f := rule.Fields[k]
				value, exists := x[k]
				if !exists {
					if !f.Optional {
						add(Change{child(path, k), "missing", f.Type, "missing"})
					}
					continue
				}
				if err := walk(f, value, child(path, k)); err != nil {
					return err
				}
			}
		case []any:
			if len(x) == 0 && !rule.AllowEmpty {
				add(Change{path, "empty", "nonempty array", "empty array"})
			}
			if rule.Items != nil {
				for i, v := range x {
					if out.Truncated {
						break
					}
					if err := walk(rule.Items, v, child(path, strconv.Itoa(i))); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	if err := walk(r, v, ""); err != nil {
		return Report{}, err
	}
	out.Passed = len(out.Changes) == 0
	return out, nil
}

func (r *Rule) Check(raw []byte) (string, error) {
	out, err := r.Compare(raw)
	if err != nil {
		return "", fmt.Errorf("JSON contract could not be checked: %w", err)
	}
	if !out.Passed {
		return "", errors.New(out.String())
	}
	return out.String(), nil
}
