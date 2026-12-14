package contract

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"gopkg.in/yaml.v3"
)

// Quote JSON object keys even when YAML would read them as a merge key (<<).
type Fields map[string]*Rule
type fieldName string

func (k fieldName) MarshalYAML() (any, error) {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.DoubleQuotedStyle, Value: string(k)}, nil
}

func (fields Fields) MarshalYAML() (any, error) {
	quoted := make(map[fieldName]*Rule, len(fields))
	for k, r := range fields {
		quoted[fieldName(k)] = r
	}
	return quoted, nil
}

func Read(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil {
		return nil, errors.New("could not read JSON response")
	}
	if len(data) > MaxBytes {
		return nil, errors.New("JSON exceeds the 1 MiB limit")
	}
	return data, nil
}

func ValidURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

// Config builds an ordinary verify file. An empty HTTP address is the
// portable browser export. The CLI supplies the endpoint from the environment.
func Config(r *Rule, source string, httpStatus int) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	check := map[string]any{"name": "Response matches the API contract"}
	// Prevent the checks loader from expanding dollar signs in literal targets.
	literal := strings.ReplaceAll(source, "$", "$$")
	if httpStatus == 0 {
		if source == "" {
			return nil, errors.New("missing path to response file")
		}
		check["name"] = "File matches the JSON contract"
		check["file"] = map[string]any{"path": literal, "contract": r}
	} else {
		if httpStatus < 200 || httpStatus >= 300 {
			return nil, errors.New("expected a successful baseline status")
		}
		if source == "" {
			literal = "${API_URL}"
		} else if !ValidURL(source) || strings.Contains(source, "?") {
			return nil, errors.New("use an HTTP(S) URL without credentials, query or fragment")
		}
		check["http"] = map[string]any{"url": literal, "timeout": "5s", "status": httpStatus, "contract": r}
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(map[string]any{"checks": []any{check}}); err != nil {
		return nil, fmt.Errorf("encoding checks: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
