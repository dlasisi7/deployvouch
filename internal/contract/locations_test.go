package contract

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestCandidateLocations(t *testing.T) {
	sample := `{"list":[{"a/~1": 10,"id":1,"":"ok"}],"total":3}`
	rule, _, err := Learn([]byte(sample), []string{"/total"})
	if err != nil {
		t.Fatal(err)
	}
	raw := "{\r\n" + ` "total": 9007199254740993,
 "note": "🌎 before fields",
 "list": [
   {"id":0,"a/~1":1,"":"ok"},
   {
      "a\u002f~1": "🌐"
   },
   {"": "x","id": 4,"a/~1": false}
 ]
}`
	r, err := rule.Compare([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	spans := r.Locations([]byte(raw))
	chars := utf16.Encode([]rune(raw))
	expected := map[string]struct {
		line  int
		token string
	}{
		"/total":         {2, "9007199254740993"},
		"/list/1/id":     {6, "{"},
		"/list/1/":       {6, "{"},
		"/list/1/a~1~01": {7, `"🌐"`},
		"/list/2/a~1~01": {9, "false"},
	}
	if len(spans) != len(expected) {
		t.Fatalf("unexpected differences: %+v", r)
	}
	for i, loc := range spans {
		path := r.Changes[i].Path
		want, ok := expected[path]
		if !ok || loc.Line != want.line || string(utf16.Decode(chars[loc.Start:loc.End])) != want.token {
			t.Errorf("%s: %+v, want %+v", path, loc, want)
		}
		delete(expected, path)
	}
	shared, _ := json.Marshal(r)
	if strings.Contains(string(shared), "start") || strings.Contains(string(shared), "9007199254740993") || strings.Contains(r.Markdown(), "🌐") {
		t.Error("private data reached shareable output")
	}
}

func TestLocationsAtRootAndAbsentFields(t *testing.T) {
	for _, c := range []struct {
		input, reason string
		start, end    int
	}{
		{"\t [ ]", "empty", 2, 3}, {"\n null", "type", 2, 6}, {"  {}", "missing", 2, 3}, {"false", "status", 0, 0},
	} {
		path := ""
		if c.reason == "missing" {
			path = "/field"
		}
		got := Report{Changes: []Change{{Path: path, Reason: c.reason}}}.Locations([]byte(c.input))
		if len(got) != 1 || got[0].Start != c.start || got[0].End != c.end {
			t.Errorf("%s: %+v", c.reason, got)
		}
	}
}

func TestLocationsBoundedOnLargeArrays(t *testing.T) {
	rule, _, err := Learn([]byte(`[{"id":1}]`), nil)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("[" + strings.Repeat(`{"id":9},`, 10000) + strings.Repeat("{},", 30) + "{}]")
	r, err := rule.Compare(raw)
	if err != nil {
		t.Fatal(err)
	}
	got := r.Locations(raw)
	if !r.Truncated || len(got) != 20 || got[0].Start != 90001 || got[19].Start != 90058 {
		t.Fatalf("unexpected locations: %+v", got)
	}
}
