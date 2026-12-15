package verify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Assert is one expectation about a JSON document, such as the output of `aws ... --output json`.
type Assert struct {
	Path      string `yaml:"path"`
	Equals    *any   `yaml:"equals"`
	NotEquals *any   `yaml:"not_equals"`
	Contains  string `yaml:"contains"`
	Matches   string `yaml:"matches"`
	Min       *bound `yaml:"min"`
	Max       *bound `yaml:"max"`
	Exists    *bool  `yaml:"exists"`
	// blank names a condition whose ${VAR} expanded to nothing; it fails rather than being skipped.
	blank string
}

var assertKeys = map[string]bool{"path": true, "equals": true, "not_equals": true, "contains": true, "matches": true, "min": true, "max": true, "exists": true}

// UnmarshalYAML keeps an explicit null, which a plain decode can't tell from a missing key.
func (a *Assert) UnmarshalYAML(n *yaml.Node) error {
	type plain Assert
	if err := n.Decode((*plain)(a)); err != nil {
		return err
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i].Value, n.Content[i+1]
		if !assertKeys[k] {
			return fmt.Errorf("line %d: field %s not found in an expectation", n.Content[i].Line, k)
		}
		if k == "equals" || k == "not_equals" {
			p := a.Equals
			if k == "not_equals" {
				p = a.NotEquals
			}
			if p != nil {
				exact, err := exactLiterals(v, *p)
				if err != nil {
					return err
				}
				*p = exact
			}
		}
		if v.Tag == "!!null" {
			switch k {
			case "equals":
				a.Equals = new(any)
			case "not_equals":
				a.NotEquals = new(any)
			}
		}
	}
	return nil
}

type segment struct {
	key        string
	index      int
	all, any   bool
	filterKey  string
	filterWant string
	isKey      bool
	isIndex    bool
}

var pathPart = regexp.MustCompile(`^(?:\.?([A-Za-z0-9_:/\-]+)|\[(\d+|\*|any|[A-Za-z0-9_]+=[^\]]*)\])`)

// parsePath reads a.b[0].c, a[*].b (every element), a[any].b (at least one) and a[name=web].b.
func parsePath(p string) ([]segment, error) {
	var out []segment
	rest := strings.TrimSpace(p)
	if rest == "" || rest == "." {
		return nil, nil
	}
	for rest != "" {
		m := pathPart.FindStringSubmatch(rest)
		if m == nil {
			return nil, fmt.Errorf("bad path %q near %q", p, rest)
		}
		switch {
		case m[1] != "":
			out = append(out, segment{key: m[1], isKey: true})
		case m[2] == "*":
			out = append(out, segment{all: true})
		case m[2] == "any":
			out = append(out, segment{any: true})
		case strings.Contains(m[2], "="):
			k, v, _ := strings.Cut(m[2], "=")
			out = append(out, segment{filterKey: k, filterWant: v})
		default:
			n, _ := strconv.Atoi(m[2])
			out = append(out, segment{index: n, isIndex: true})
		}
		rest = rest[len(m[0]):]
	}
	return out, nil
}

// resolve returns every value the path reaches. anyMode is set when the path used [any].
func resolve(doc any, segs []segment) (vals []any, anyMode bool) {
	vals = []any{doc}
	for _, s := range segs {
		var next []any
		for _, v := range vals {
			switch {
			case s.isKey:
				if m, ok := v.(map[string]any); ok {
					if child, ok := m[s.key]; ok {
						next = append(next, child)
					}
				}
			case s.isIndex:
				if a, ok := v.([]any); ok && s.index < len(a) {
					next = append(next, a[s.index])
				}
			case s.all, s.any:
				if a, ok := v.([]any); ok {
					next = append(next, a...)
				}
			default:
				if a, ok := v.([]any); ok {
					for _, el := range a {
						if m, ok := el.(map[string]any); ok && scalar(m[s.filterKey]) == s.filterWant {
							next = append(next, el)
						}
					}
				}
			}
		}
		anyMode = anyMode || s.any
		vals = next
	}
	return vals, anyMode
}

func scalar(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return ""
	case json.Number:
		return scalarNumber(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

// normalize compares YAML and JSON by value without losing numeric precision.
func normalize(v any) any {
	switch t := v.(type) {
	case int, int64, uint64, float64, json.Number:
		if n, err := number(t); err == nil {
			return numericKey(n.RatString())
		}
	case []any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = normalize(t[i])
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, el := range t {
			out[k] = normalize(el)
		}
		return out
	}
	return v
}

func (a Assert) validate() error {
	if _, err := parsePath(braced.ReplaceAllString(a.Path, "x")); err != nil {
		return err
	}
	if a.Exists != nil && !*a.Exists && (a.Equals != nil || a.NotEquals != nil || a.Contains != "" || a.Matches != "" || a.Min != nil || a.Max != nil) {
		return fmt.Errorf("the expectation on %q says exists: false, so it can't also check a value", a.Path)
	}
	if a.Matches != "" {
		if _, err := regexp.Compile(a.Matches); err != nil {
			return fmt.Errorf("bad matches for %q: %v", a.Path, err)
		}
	}
	if a.Equals == nil && a.NotEquals == nil && a.Contains == "" && a.Matches == "" && a.Min == nil && a.Max == nil && a.Exists == nil {
		return fmt.Errorf("the expectation on %q sets nothing to check (use equals, not_equals, contains, matches, min, max or exists)", a.Path)
	}
	return nil
}

func (a *Assert) expand() {
	for _, v := range braced.FindAllString(a.Path, -1) {
		if expand(v) == "" {
			a.blank = "path"
		}
	}
	a.Path = expand(a.Path)
	for _, f := range []struct {
		name string
		v    *string
		fn   func(string) string
	}{{"contains", &a.Contains, expand}, {"matches", &a.Matches, func(v string) string { return expandWith(v, regexp.QuoteMeta) }}} {
		if *f.v == "" {
			continue
		}
		if *f.v = f.fn(*f.v); *f.v == "" {
			a.blank = f.name
		}
	}
	for name, p := range map[string]*any{"equals": a.Equals, "not_equals": a.NotEquals} {
		if p == nil {
			continue
		}
		if s, ok := (*p).(string); ok && s != "" {
			if *p = expand(s); *p == "" {
				a.blank = name
			}
		}
	}
}

// check returns an error describing the first value that does not meet the expectation. A path
// that reaches nothing fails, so an empty list can't pass a "[*] is healthy" check by accident.
func (a Assert) check(doc any) error {
	if a.blank != "" {
		return fmt.Errorf("%s: %s is empty after filling in ${...}, so there is nothing to compare with", a.Path, a.blank)
	}
	segs, err := parsePath(a.Path)
	if err != nil {
		return err
	}
	if a.Exists != nil && !*a.Exists {
		if vals, _ := resolve(doc, segs); len(vals) > 0 {
			return fmt.Errorf("%s is present, expected it to be absent", a.Path)
		}
		return nil
	}
	return a.eval(doc, segs)
}

// eval walks the path one segment at a time so each [*] means every element below it and each
// [any] means at least one, even when a path uses both.
func (a Assert) eval(v any, segs []segment) error {
	if len(segs) == 0 {
		return a.one(v)
	}
	nothing := fmt.Errorf("%s matched nothing", a.Path)
	s, rest := segs[0], segs[1:]
	switch {
	case s.isKey:
		m, ok := v.(map[string]any)
		child, has := m[s.key]
		if !ok || !has {
			return nothing
		}
		return a.eval(child, rest)
	case s.isIndex:
		arr, ok := v.([]any)
		if !ok || s.index >= len(arr) {
			return nothing
		}
		return a.eval(arr[s.index], rest)
	}
	arr, ok := v.([]any)
	if !ok {
		return nothing
	}
	if s.filterKey != "" {
		var picked []any
		for _, el := range arr {
			if m, ok := el.(map[string]any); ok && scalar(m[s.filterKey]) == s.filterWant {
				picked = append(picked, el)
			}
		}
		arr = picked
	}
	if len(arr) == 0 {
		return nothing
	}
	var last error
	for _, el := range arr {
		err := a.eval(el, rest)
		if err == nil && s.any {
			return nil
		}
		if err != nil && !s.any {
			return err
		}
		last = err
	}
	if s.any {
		return fmt.Errorf("none of the %d element(s) meets the expectation (last: %v)", len(arr), last)
	}
	return nil
}

func (a Assert) one(v any) error {
	if a.Equals != nil && !reflect.DeepEqual(normalize(v), normalize(*a.Equals)) {
		return fmt.Errorf("%s is %s, expected %s", a.Path, show(v), show(*a.Equals))
	}
	if a.NotEquals != nil && reflect.DeepEqual(normalize(v), normalize(*a.NotEquals)) {
		return fmt.Errorf("%s is %s, which it must not be", a.Path, show(v))
	}
	if a.Contains != "" {
		ok := false
		switch t := v.(type) {
		case string:
			ok = strings.Contains(t, a.Contains)
		case []any:
			for _, el := range t {
				ok = ok || scalar(el) == a.Contains
			}
		}
		if !ok {
			return fmt.Errorf("%s is %s, which does not contain %q", a.Path, show(v), a.Contains)
		}
	}
	if a.Matches != "" {
		re, err := regexp.Compile(a.Matches)
		if err != nil {
			return err
		}
		if !re.MatchString(scalar(v)) {
			return fmt.Errorf("%s is %s, which does not match %s", a.Path, show(v), a.Matches)
		}
	}
	if a.Min != nil || a.Max != nil {
		n, err := number(v)
		if err != nil {
			return fmt.Errorf("%s is %s, not a number", a.Path, show(v))
		}
		if a.Min != nil && n.Cmp(a.Min.value) < 0 {
			return fmt.Errorf("%s is %s, expected at least %s", a.Path, show(v), a.Min.text)
		}
		if a.Max != nil && n.Cmp(a.Max.value) > 0 {
			return fmt.Errorf("%s is %s, expected at most %s", a.Path, show(v), a.Max.text)
		}
	}
	return nil
}

func show(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	if len(b) > 120 {
		return string(b[:117]) + "..."
	}
	return string(b)
}

// CheckSample applies the same JSON assertions to local practice data without
// executing any file, command, HTTP or provider probes.
func CheckSample(raw []byte, assertions []Assert) error {
	if len(assertions) == 0 {
		return errors.New("expected at least one JSON assertion")
	}
	for _, a := range assertions {
		if err := a.validate(); err != nil {
			return err
		}
	}
	return checkJSON(raw, assertions)
}

// checkJSON decodes raw and runs every expectation, reporting all that fail.
func checkJSON(raw []byte, asserts []Assert) error {
	var doc any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&doc); err != nil {
		return fmt.Errorf("the output is not JSON: %v", err)
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("the output is not JSON: unexpected trailing data")
	}
	if err := uniqueKeys(raw, false); err != nil {
		return err
	}
	var errs []string
	for _, a := range asserts {
		if err := a.check(doc); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}
