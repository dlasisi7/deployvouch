// Package jsondoc checks JSON evidence shared by the gate and contract verifier.
package jsondoc

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

// A second copy of a field can replace a failed observation during decoding.
// Inventory structs are also case-insensitive in encoding/json.
func UniqueKeys(raw []byte, fold bool) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 256 {
			return errors.New("evidence nested too deeply")
		}
		token, err := dec.Token()
		if err != nil {
			return err
		}
		switch token {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				name, ok := k.(string)
				if !ok {
					return errors.New("invalid object key")
				}
				if fold {
					name = strings.ToLower(name)
				}
				if seen[name] {
					return errors.New("ambiguous evidence with duplicate JSON fields")
				}
				seen[name] = true
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			_, err = dec.Token()
		case json.Delim('['):
			for dec.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			_, err = dec.Token()
		}
		return err
	}
	return walk(0)
}
