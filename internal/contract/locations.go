package contract

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Location identifies a token in the candidate, never its contents. Lines are
// one-based. Start and End are zero-based UTF-16 offsets for text selection.
type Location struct {
	Line  int `json:"line"`
	Start int `json:"start"`
	End   int `json:"end"`
}

type target struct {
	children map[string]*target
	changes  []int
}

// Locations is optional after Compare. Index only the reported differences,
// in report order. A missing field points to its enclosing object's opening
// brace. Location data stays out of serialized reports and shared PR text.
func (r Report) Locations(raw []byte) []Location {
	out := make([]Location, len(r.Changes))
	if len(out) == 0 || len(raw) > MaxBytes {
		return out
	}
	var root target
	for i, c := range r.Changes {
		if c.Reason == "status" {
			continue
		}
		node := &root
		path := c.Path
		if c.Reason == "missing" {
			if last := strings.LastIndexByte(path, '/'); last >= 0 {
				path = path[:last]
			}
		}
		for _, key := range strings.Split(path, "/")[1:] {
			// Decode ~1 before ~0 so a literal "~1" stays distinct from "/".
			key = strings.ReplaceAll(strings.ReplaceAll(key, "~1", "/"), "~0", "~")
			if node.children == nil {
				node.children = make(map[string]*target)
			}
			if node.children[key] == nil {
				node.children[key] = &target{}
			}
			node = node.children[key]
		}
		node.changes = append(node.changes, i)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var discarded json.RawMessage
	pos, units, line := 0, 0, 1
	// Advance once in document order even when Compare sorted object keys.
	advance := func(end int) {
		for pos < end {
			ch, n := utf8.DecodeRune(raw[pos:end])
			if ch == '\n' || (ch == '\r' && (pos+1 == len(raw) || raw[pos+1] != '\n')) {
				line++
			}
			units++
			if ch > 0xffff {
				units++
			}
			pos += n
		}
	}
	var walk func(*target) error
	walk = func(node *target) error {
		if node == nil {
			return dec.Decode(&discarded)
		}
		start := int(dec.InputOffset())
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if len(node.changes) > 0 {
			end := int(dec.InputOffset())
			for start < end && strings.IndexByte(" \n\r\t,:", raw[start]) >= 0 {
				start++
			}
			advance(start)
			loc := Location{Line: line, Start: units}
			advance(end)
			loc.End = units
			for _, i := range node.changes {
				out[i] = loc
			}
		}
		switch tok {
		case json.Delim('{'):
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				if err := walk(node.children[k.(string)]); err != nil {
					return err
				}
			}
		case json.Delim('['):
			for i := 0; dec.More(); i++ {
				if err := walk(node.children[strconv.Itoa(i)]); err != nil {
					return err
				}
			}
		default:
			return nil
		}
		_, err = dec.Token()
		return err
	}
	if err := walk(&root); err != nil {
		clear(out)
	}
	return out
}
