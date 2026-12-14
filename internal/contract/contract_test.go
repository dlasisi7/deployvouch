package contract

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestContractDiff(t *testing.T) {
	good := `{"order":"a","total":90,"items":[{"id":1,"price":20},{"id":3,"price":70,"label":"dry"}]}`
	cases := []struct {
		input, path, reason string
	}{
		{`{"order":"b","total":9e1,"items":[{"id":9,"price":90}],"v2":true}`, "", ""},
		{`{"order":"b","total":90,"items":[{"id":1,"price":45},{"price":45}]}`, "/items/1/id", "missing"},
		{`{"order":"b","total":90,"items":[{"id":1,"price":"45"}]}`, "/items/0/price", "type"},
		{`{"order":"b","total":90,"items":[{"id":1,"price":45,"label":1}]}`, "/items/0/label", "type"},
		{`{"order":"b","total":100,"items":[{"id":1,"price":45}]}`, "/total", "pin"},
		{`{"order":"b","total":null,"items":[{"id":1,"price":45}]}`, "/total", "type"},
		{`{"order":"b","total":90,"items":[]}`, "/items", "empty"},
		{`{"order":"b","total":90}`, "/items", "missing"},
		{`[1,2]`, "", "type"},
	}
	r, paths, err := Learn([]byte(good), []string{"/total"})
	if err != nil || strings.Join(paths, ",") != "/order,/total" {
		t.Fatal(err, paths)
	}
	for _, c := range cases {
		o, err := r.Compare([]byte(c.input))
		if err != nil || o.Passed != (c.reason == "") || (!o.Passed && (len(o.Changes) != 1 || o.Changes[0].Path != c.path || o.Changes[0].Reason != c.reason)) {
			t.Errorf("%s => %+v %v", c.input, o, err)
		}
	}
}
func TestRejectBadEvidence(t *testing.T) {
	r, _, _ := Learn([]byte(`{}`), nil)
	for _, src := range []string{"", "null true", "{", "{}garbage", `{"a":2,"a":3}`, `{"items":[{"n":1,"\u006e":2}]}`, string([]byte{0x22, 0xff, 0x22}), strings.Repeat(" ", MaxBytes+1) + "{}"} {
		if _, _, err := Learn([]byte(src), nil); err == nil {
			t.Fatal("learn accepted invalid input")
		}
		if _, err := r.Compare([]byte(src)); err == nil {
			t.Fatal("compare accepted invalid input")
		}
	}
	for _, src := range []string{`[1,"a"]`, `{"\u001b[2J":1}`, strings.Repeat("[", 50) + strings.Repeat("]", 50)} {
		if _, _, err := Learn([]byte(src), nil); err == nil {
			t.Fatal("expected error", src)
		}
	}
}
func TestKeysNullableAndPins(t *testing.T) {
	const sample = `{"a.b":{"a/b~c":"private value"},"data":[{"a":null,"b":true},{"a":1}],"ok":false,"big":9007199254740993}`
	for _, p := range []string{"a", "/a.b", "/oops", "/data/0/b", "/data", "/a/b~c"} {
		if _, _, err := Learn([]byte(sample), []string{p}); err == nil {
			t.Fatal(p)
		}
	}
	r, _, err := Learn([]byte(sample), []string{"/a.b/a~1b~0c", "/ok", "/big"})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := r.Compare([]byte(sample)); err != nil || !out.Passed {
		t.Fatal(out, err)
	}
	after := `{"a.b":{"a/b~c":"a different value"},"data":[{"a":null}],"ok":true,"big":9007199254740992}`
	out, err := r.Compare([]byte(after))
	if err != nil || len(out.Changes) != 3 || !strings.Contains(out.String(), "/a.b/a~1b~0c") {
		t.Fatal(out, err)
	}
	cfg, err := Config(r, "", 200)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(cfg, []byte("private value")) || strings.Contains(out.String(), "a different value") || bytes.Contains(cfg, []byte("9007199254740993")) {
		t.Fatal("literal leaked")
	}
	for _, bad := range []string{"https://user:pass@example.test/", "http://example.test/?key=hidden", "https://example.test/api#foo", "file:///private"} {
		if _, err := Config(r, bad, 200); err == nil {
			t.Fatal(bad)
		}
	}
}
func TestOneSampleAndCap(t *testing.T) {
	r, _, err := Learn([]byte(`[{"x":1,"tags":[]},{"x":null,"tags":["hi"]}]`), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`[{"x":1,"tags":[]}]`, `[{"x":null,"tags":["new"]}]`} {
		if o, err := r.Compare([]byte(s)); err != nil || !o.Passed {
			t.Fatal(o, err)
		}
	}
	o, err := r.Compare([]byte("[" + strings.Repeat("{},", 30) + "{}]"))
	if err != nil || o.Passed || !o.Truncated || len(o.Changes) != 20 {
		t.Fatal(o, err)
	}
	for _, bad := range []Rule{{}, {Type: "foo"}, {Type: "array", Optional: true}, {Type: "number", AllowEmpty: true}, {Type: "string", Items: &Rule{Type: "object"}}, {Type: "object", Pin: "fish"}, {Type: "number", Fields: map[string]*Rule{}}, {Type: "object", Fields: map[string]*Rule{"no": nil}}} {
		if bad.Validate() == nil {
			t.Fatalf("accepted %#v", bad)
		}
	}
}
func FuzzContractRoundTrip(f *testing.F) {
	for _, seed := range []string{`{"x":null,"y":[],"z":true}`, `[null,{"a":1},{"b":"b"}]`, `{"<<":"value","true":1,"1":2}`, `[1,"bad"]`, `{"UNSET": {"nested/key": "test"}}`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 8192 || !json.Valid([]byte(s)) {
			return
		}
		r, _, err := Learn([]byte(s), nil)
		if err != nil {
			return
		}
		y, err := yaml.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var loaded Rule
		if err := yaml.Unmarshal(y, &loaded); err != nil {
			t.Fatal(err)
		}
		o, err := loaded.Compare([]byte(s))
		if err != nil || !o.Passed {
			t.Error(fmt.Sprint(o), err)
		}
	})
}
