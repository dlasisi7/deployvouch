package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dlasisi7/deployvouch/internal/contract"
	"github.com/dlasisi7/deployvouch/internal/verify"
)

func TestAPIFromLocalEndpoint(t *testing.T) {
	for _, k := range []string{"DEPLOYVOUCH_SIGNING_KEY", "DEPLOYVOUCH_PUBLIC_KEY", "DEPLOYVOUCH_STARTED_AT"} {
		t.Setenv(k, "")
	}
	dir := t.TempDir()
	var bad atomic.Bool
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Accept") != "application/json" {
			t.Error("expected JSON GET")
		}
		if bad.Load() {
			fmt.Fprint(w, `{"token":"sensitive-candidate","total":100,"items":[{}]}`)
			return
		}
		fmt.Fprint(w, `{"token":"sensitive-baseline","total":90,"items":[{"sku":"abc"}]}`)
	}))
	defer s.Close()
	path := filepath.Join(dir, "checks.yaml")
	args := []string{"--pin", "/total", "--out", path, s.URL}
	if cmdAPI("capture", args, io.Discard) != 0 {
		t.Fatal("capture")
	}
	cfg, err := os.ReadFile(path)
	if err != nil || bytes.Contains(cfg, []byte("sensitive-")) {
		t.Fatal("raw value saved", err)
	}
	run := []string{"--checks", path, "--receipts", dir}
	if doctor([]string{"--checks", path}) != nil || cmdVerify(run) != 0 {
		t.Fatal("baseline")
	}
	bad.Store(true)
	if cmdAPI("capture", args, io.Discard) != 1 {
		t.Fatal("overwrote baseline")
	}
	if cmdVerify(run) != 4 {
		t.Fatal("new value and missing sku were accepted")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "verify-*.json"))
	if len(files) != 2 {
		t.Fatal(files)
	}
	for _, f := range files {
		env, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var decoded struct{ Payload []byte }
		if err := json.Unmarshal(env, &decoded); err != nil || len(decoded.Payload) == 0 || bytes.Contains(decoded.Payload, []byte("sensitive-")) {
			t.Fatal("invalid or unredacted receipt", err)
		}
	}
	rows, err := loadHistory([]string{dir}, nil)
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
}
func TestAPIDiffAndReusableFile(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "before.json")
	b := filepath.Join(dir, "after.json")
	cfg := filepath.Join(dir, "checks.yaml")
	for name, raw := range map[string]string{a: `{"total":90,"user":{"email":"test@example.org"},"n":1}`, b: `{"total":100,"user":{"email":"new@example.org"},"n":2}`} {
		if err := os.WriteFile(name, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if cmdAPI("diff", []string{a, b}, &buf) != 0 || !strings.Contains(buf.String(), "PASS") {
		t.Fatal(buf.String())
	}
	buf.Reset()
	if cmdAPI("diff", []string{"--pin", "/total", a, b}, &buf) != 4 || !strings.Contains(buf.String(), "pinned value (line 1)") || strings.Contains(buf.String(), "100") {
		t.Fatal(buf.String())
	}
	buf.Reset()
	if cmdAPI("diff", []string{"--pin", "/total", "--format", "json", a, b}, &buf) != 4 {
		t.Fatal(buf.String())
	}
	var out contract.Report
	if json.Unmarshal(buf.Bytes(), &out) != nil || out.Passed || len(out.Changes) != 1 || out.Changes[0].Reason != "pin" || strings.Contains(buf.String(), "example.org") {
		t.Fatal(buf.String())
	}
	if cmdAPI("diff", []string{"--pin", "/totla", a, b}, io.Discard) != 1 {
		t.Fatal("unknown pin accepted")
	}
	buf.Reset()
	if cmdAPI("diff", []string{"--pin", "/total", "--format", "markdown", a, b}, &buf) != 4 || !strings.Contains(buf.String(), "    /total changed") || strings.Contains(buf.String(), "example.org") || strings.Contains(buf.String(), "100") || strings.Contains(buf.String(), dir) {
		t.Fatal("unexpected PR report", buf.String())
	}
	if cmdAPI("capture", []string{"--out", cfg, "--pin", "/total", a}, io.Discard) != 0 {
		t.Fatal("capture file")
	}
	spec, err := verify.Load(cfg)
	if err != nil || !verify.Run(spec, time.Time{}).Passed {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(b)
	if err := os.WriteFile(a, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if verify.Run(spec, time.Time{}).Passed {
		t.Fatal("reused file missed change")
	}
	if err := demoAPI(io.Discard); err != nil {
		t.Fatal(err)
	}
}
func TestAPIRejectRedirectsAndFailedResponses(t *testing.T) {
	var hit atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			hit.Add(1)
		case "/redirect":
			http.Redirect(w, r, "/login", 302)
			return
		case "/error":
			w.WriteHeader(500)
		case "/large":
			fmt.Fprint(w, strings.Repeat(" ", contract.MaxBytes+1))
			return
		case "/duplicate":
			fmt.Fprint(w, `{"price":1,"price":2}`)
			return
		}
		fmt.Fprint(w, `{"price":1}`)
	}))
	defer s.Close()
	var cfg bytes.Buffer
	if cmdAPI("capture", []string{"--out", "-", s.URL}, &cfg) != 0 {
		t.Fatal("capture stdout")
	}
	for _, path := range []string{"/error", "/redirect", "/duplicate", "/large"} {
		if cmdAPI("capture", []string{"--out", "-", s.URL + path}, io.Discard) != 1 {
			t.Fatal(path)
		}
		file := filepath.Join(t.TempDir(), "checks.yaml")
		if err := os.WriteFile(file, cfg.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		spec, err := verify.Load(file)
		if err != nil {
			t.Fatal(err)
		}
		spec.Checks[0].HTTP.URL = s.URL + path
		if verify.Run(spec, time.Time{}).Passed {
			t.Fatal("false pass", path)
		}
	}
	if cmdAPI("diff", []string{s.URL, s.URL + "/redirect"}, io.Discard) != 4 || hit.Load() != 0 {
		t.Fatal("followed a redirect")
	}
	for _, url := range []string{s.URL + "?token=private", s.URL + "#fragment", "https://user@example.test/", "-"} {
		if cmdAPI("capture", []string{"--out", "-", url}, io.Discard) != 1 {
			t.Fatal("unsafe capture")
		}
	}
}

func TestIncompleteContractsNeverDegradeToStatusOnly(t *testing.T) {
	for _, rule := range []string{"", "null", "{}", "{type: typo}", "{type: number, pin_sha256: ''}", "{type: array, items: null}", "{type: object, fields: {total: {type: number, pin_sha256: null}}}", "{type: object, fieldz: {}}", "{type: number, pin_sha256: " + strings.Repeat("a", 64) + ", nullable: true}"} {
		path := filepath.Join(t.TempDir(), "checks.yaml")
		raw := "checks:\n  - http:\n      url: http://localhost/sample\n      contract: " + rule + "\n"
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := verify.Load(path); err == nil {
			t.Fatal("incomplete contract accepted", rule)
		}
	}
}
