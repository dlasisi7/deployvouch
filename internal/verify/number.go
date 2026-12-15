package verify

import (
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/dlasisi7/deployvouch/internal/jsondoc"
	"gopkg.in/yaml.v3"
)

// Bounds are decoded directly from the YAML token. A float64 would round
// adjacent build IDs above 2^53 to the same value before comparison.
type bound struct {
	text  string
	value *big.Rat
}

func (b *bound) UnmarshalYAML(n *yaml.Node) error {
	var v any
	if err := n.Decode(&v); err != nil {
		return err
	}
	switch v.(type) {
	case int, int64, uint64:
		b.text = fmt.Sprint(v)
	case float64:
		b.text = strings.ReplaceAll(n.Value, "_", "")
	default:
		return fmt.Errorf("line %d: expected a numeric bound", n.Line)
	}
	r, err := jsondoc.Decimal(b.text)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	b.value = r
	return nil
}

// Keep decimal literals intact in nested equality checks too. YAML has
// already decoded integers (including non-decimal bases), tags and strings.
func exactLiterals(n *yaml.Node, v any) (any, error) {
	if n.Kind == yaml.AliasNode {
		return exactLiterals(n.Alias, v)
	}
	switch t := v.(type) {
	case float64:
		s := strings.ReplaceAll(n.Value, "_", "")
		if _, err := jsondoc.Decimal(s); err != nil {
			return nil, fmt.Errorf("line %d: %w", n.Line, err)
		}
		return json.Number(s), nil
	case []any:
		for i, item := range t {
			val, err := exactLiterals(n.Content[i], item)
			if err != nil {
				return nil, err
			}
			t[i] = val
		}
	case map[string]any:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i].Value
			if item, ok := t[k]; ok {
				val, err := exactLiterals(n.Content[i+1], item)
				if err != nil {
					return nil, err
				}
				t[k] = val
			}
		}
	}
	return v, nil
}

// Keep the comparison key distinct from a user-supplied string.
type numericKey string

func number(v any) (*big.Rat, error) {
	switch v.(type) {
	case json.Number, int, int64, uint64, float64:
		return jsondoc.Decimal(fmt.Sprint(v))
	}
	return nil, fmt.Errorf("expected a number")
}

// Preserve the plain decimal spelling used in path filters and text predicates.
func scalarNumber(v json.Number) string {
	s := v.String()
	if !strings.ContainsAny(s, ".eE") && s != "-0" {
		return s
	}
	r, err := jsondoc.Decimal(s)
	if err != nil {
		return s
	}
	if r.IsInt() {
		return r.Num().String()
	}
	exponent := 0
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		exponent, _ = strconv.Atoi(s[i+1:])
		s = s[:i]
	}
	_, fraction, _ := strings.Cut(s, ".")
	return strings.TrimRight(r.FloatString(len(fraction)-exponent), "0")
}
