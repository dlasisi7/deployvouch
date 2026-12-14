// Package contract learns a reusable check from a known-good JSON response.
// The website, local diffs and verification receipts use the same rules.
package contract

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/dlasisi7/deployvouch/internal/jsondoc"
)

const (
	MaxBytes = 1 << 20
	maxRules = 2048
	maxDepth = 48
)

// A field absent on some elements of a sample array is optional. Null is
// distinct from a missing key. An empty sample array proves no item type.
type Rule struct {
	Type       string `yaml:"type"`
	Optional   bool   `yaml:"optional,omitempty"`
	Nullable   bool   `yaml:"nullable,omitempty"`
	Pin        string `yaml:"pin_sha256,omitempty"`
	Fields     Fields `yaml:"fields,omitempty"`
	Items      *Rule  `yaml:"items,omitempty"`
	AllowEmpty bool   `yaml:"allow_empty,omitempty"`
}

func parse(raw []byte) (any, error) {
	if len(raw) > MaxBytes {
		return nil, errors.New("JSON exceeds the 1 MiB limit")
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("expected UTF-8 JSON")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		var syn *json.SyntaxError
		if errors.As(err, &syn) {
			return nil, fmt.Errorf("invalid JSON at byte %d", syn.Offset)
		}
		return nil, errors.New("expected a complete JSON response")
	}
	if d.Decode(new(any)) != io.EOF {
		return nil, errors.New("expected a single JSON response")
	}
	if err := jsondoc.UniqueKeys(raw, false); err != nil {
		return nil, err
	}
	return v, nil
}

func kind(v any) string {
	switch v.(type) {
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case json.Number:
		return "number"
	case string:
		return "string"
	case bool:
		return "boolean"
	default:
		return "null"
	}
}

func names[T any](m map[string]T) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Use JSON Pointer so keys with dots, spaces, slashes or brackets stay distinct.
func child(path, key string) string {
	return path + "/" + strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}
func validKey(key string) bool {
	return len(key) <= 256 && strings.IndexFunc(key, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
	}) < 0
}

func digest(v any) (string, error) {
	// Compare decimal numbers exactly, including integers larger than 2^53.
	var b []byte
	switch x := v.(type) {
	case json.Number:
		s := x.String()
		if len(s) > 1024 {
			return "", errors.New("number is too long to pin")
		}
		if i := strings.IndexAny(s, "eE"); i >= 0 {
			exp, err := strconv.Atoi(s[i+1:])
			if err != nil || exp < -1024 || exp > 1024 {
				return "", errors.New("exponent is too large to pin")
			}
		}
		r, ok := new(big.Rat).SetString(s)
		if !ok {
			return "", errors.New("invalid decimal")
		}
		b = []byte(r.RatString())
	case string, bool:
		b, _ = json.Marshal(v)
	default:
		return "", errors.New("pin a string, number or boolean field outside an array")
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

type learner struct {
	n       int
	work    int
	pins    map[string]bool
	choices []string
}

// Learn keeps field names and types. An explicit pin stores a comparison
// digest, never the literal response. Digests do not protect guessable values.
func Learn(raw []byte, pins []string) (*Rule, []string, error) {
	v, err := parse(raw)
	if err != nil {
		return nil, nil, err
	}
	l := learner{pins: map[string]bool{}}
	for _, p := range pins {
		if !strings.HasPrefix(p, "/") {
			return nil, nil, errors.New("pins use JSON Pointer paths like /order/total")
		}
		l.pins[p] = false
	}
	r := new(Rule)
	if err := l.observe(r, v, "", 0, false); err != nil {
		return nil, nil, err
	}
	for _, p := range names(l.pins) {
		if !l.pins[p] {
			return nil, l.choices, fmt.Errorf("pin %q must point to a string, number or boolean outside an array", p)
		}
	}
	if err := r.Validate(); err != nil {
		return nil, nil, err
	}
	return r, l.choices, nil
}

func (l *learner) observe(r *Rule, v any, path string, depth int, inArray bool) error {
	if depth > maxDepth {
		return errors.New("response exceeds 48 levels of nesting")
	}
	t := kind(v)
	first := r.Type == "" || r.Type == "null"
	if r.Type == "" {
		l.n++
		if l.n > maxRules {
			return errors.New("sample exceeds 2048 contract rules")
		}
		r.Type = t
	} else if r.Type != t {
		switch {
		case t == "null":
			r.Nullable = true
			return nil
		case r.Type == "null":
			r.Type = t
			r.Nullable = true
		default:
			return fmt.Errorf("%s mixes %s and %s in one array. Use a sample with a consistent item type", path, r.Type, t)
		}
	}
	switch x := v.(type) {
	case map[string]any:
		if r.Fields == nil {
			r.Fields = map[string]*Rule{}
		}
		l.work += len(r.Fields)
		if l.work > 2_000_000 {
			return errors.New("sample is too complex to learn")
		}
		if len(x) > maxRules {
			return errors.New("object exceeds 2048 fields")
		}
		for k, f := range r.Fields {
			if _, ok := x[k]; !ok {
				f.Optional = true
			}
		}
		for _, k := range names(x) {
			if !validKey(k) {
				return errors.New("field names must be printable and at most 256 bytes")
			}
			if r.Fields[k] == nil {
				r.Fields[k] = &Rule{Optional: !first}
			}
			if err := l.observe(r.Fields[k], x[k], child(path, k), depth+1, inArray); err != nil {
				return err
			}
		}
	case []any:
		if len(x) == 0 {
			r.AllowEmpty = true
		}
		for i, elem := range x {
			if r.Items == nil {
				r.Items = new(Rule)
			}
			if err := l.observe(r.Items, elem, child(path, strconv.Itoa(i)), depth+1, true); err != nil {
				return err
			}
		}
	case json.Number, string, bool:
		if !inArray && path != "" {
			l.work += len(path)
			if l.work > 2_000_000 {
				return errors.New("sample is too complex to learn")
			}
			l.choices = append(l.choices, path)
			if _, ok := l.pins[path]; ok {
				pin, err := digest(x)
				if err != nil {
					return err
				}
				r.Pin = pin
				l.pins[path] = true
			}
		}
	}
	return nil
}

// Validate also checks hand-edited YAML, before a job or a probe can run.
func (r *Rule) Validate() error {
	n := 0
	var visit func(*Rule, int, bool) error
	visit = func(f *Rule, depth int, field bool) error {
		n++
		if f == nil || depth > maxDepth || n > maxRules {
			return errors.New("invalid or oversized JSON contract")
		}
		if f.Optional && !field {
			return errors.New("optional is only valid for object fields")
		}
		if f.Type != "array" && (f.Items != nil || f.AllowEmpty) {
			return errors.New("items and allow_empty require an array")
		}
		if f.Type != "object" && f.Fields != nil {
			return errors.New("fields require an object")
		}
		if f.Pin != "" {
			if f.Optional || f.Nullable {
				return errors.New("pinned fields must be required and non-null")
			}
			p, err := hex.DecodeString(f.Pin)
			if err != nil || len(p) != sha256.Size || f.Pin != strings.ToLower(f.Pin) || (f.Type != "string" && f.Type != "boolean" && f.Type != "number") {
				return errors.New("invalid pin_sha256 for scalar field")
			}
		}
		switch f.Type {
		case "object":
			for k, c := range f.Fields {
				if !validKey(k) {
					return errors.New("invalid JSON contract field name")
				}
				if err := visit(c, depth+1, true); err != nil {
					return err
				}
			}
		case "array":
			if f.Items != nil {
				return visit(f.Items, depth+1, false)
			}
		case "number", "string", "boolean", "null":
		default:
			return errors.New("unknown JSON contract type")
		}
		return nil
	}
	return visit(r, 0, false)
}
