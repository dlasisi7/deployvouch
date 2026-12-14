package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dlasisi7/deployvouch/internal/receipt"
	"github.com/dlasisi7/deployvouch/internal/verify"
)

func TestUsageWorkerContract(t *testing.T) {
	events := []usageEvent{
		{receiptID: "00000000000000ff", Day: "2026-12-09", Kind: "verify", Outcome: "silent_failure", Channel: "local"},
		{receiptID: "00000000000000ef", Day: "2026-12-10", Kind: "run", Outcome: "verified", Channel: "ci"},
	}
	want, err := os.ReadFile("../../testdata/usage-report.json")
	if err != nil {
		t.Fatal(err)
	}
	// Derive fixture tokens independently so the example contains no opaque keys.
	for _, name := range []string{"client", "run/00000000000000ff", "run/00000000000000ef"} {
		h := hmac.New(sha256.New, []byte("test value"))
		fmt.Fprintf(h, "2026-12/%s", name)
		want = bytes.Replace(want, []byte(`: "`+name+`"`), []byte(fmt.Sprintf(`: "%x"`, h.Sum(nil)[:16])), 1)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, want); err != nil {
		t.Fatal(err)
	}
	stub := usageRoundTrip(func(r *http.Request) (*http.Response, error) {
		payload, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(compact.Bytes(), payload) {
			t.Fatalf("wire contract changed: %s", payload)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"added":2}`))}, nil
	})
	n, err := postUsage(stub, makeBatch([]byte("test value"), "trial", "2026-12", events))
	if err != nil || n != 2 {
		t.Fatal(n, err)
	}
}

func TestUsagePreviewAndOptIn(t *testing.T) {
	for _, name := range []string{"DEPLOYVOUCH_PUBLIC_KEY", "DEPLOYVOUCH_NO_TELEMETRY", "DO_NOT_TRACK"} {
		t.Setenv(name, "")
	}
	dir := t.TempDir()
	key, public, _ := receipt.GenerateKey()
	private, err := receipt.ParsePrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 3, 7, 12, 0, 0, 0, time.UTC)
	rep := verify.Report{Project: "sensitive-project", Environment: "sensitive-env", Owner: "sensitive-owner", Finished: now, Passed: true, Checks: []verify.Outcome{{Passed: true, Detail: "sensitive-detail"}}}
	s, err := receipt.New("verify", "private-version", "verified", rep, []receipt.Subject{{Name: "sensitive-name"}})
	if err != nil {
		t.Fatal(err)
	}
	s.Predicate.CreatedAt = now
	s.Predicate.CI = receipt.CI{Provider: "github", Project: "private-id", TriggeredBy: "sensitive-person"}
	envelope, err := s.Seal(private)
	if err != nil {
		t.Fatal(err)
	}
	file, err := receipt.Write(dir, s, envelope)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	send := func(source, month string, events []usageEvent) (int, error) {
		calls++
		if source != "project" || month != "2026-03" || len(events) != 1 {
			t.Fatal(source, month, events)
		}
		encoded, _ := json.Marshal(makeBatch([]byte("fixture"), source, month, events))
		for _, privateField := range []string{key, public, s.Predicate.ID, "sensitive", "private-", "github", dir, now.Format(time.RFC3339)} {
			if strings.Contains(string(encoded), privateField) {
				t.Fatal("unexpected identifier in report")
			}
		}
		return 1, nil
	}
	var out bytes.Buffer
	if err := usageCommand([]string{"--format", "json", "--public-key", public, dir, file}, &out, now, send); err != nil {
		t.Fatal(err)
	}
	if calls != 0 || strings.Contains(out.String(), "sensitive") {
		t.Fatal("unexpected upload or disclosure")
	}
	var summary usageSummary
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil || summary.Runs != 1 || summary.Channels["ci"] != 1 || summary.Shared {
		t.Fatal(summary, err)
	}
	for _, args := range [][]string{{"--share", dir}, {"--share", "--source", "wrong", dir}, {"--share", "--source", "project", "--public-key", "invalid", file}} {
		if err := usageCommand(args, io.Discard, now, send); err == nil || calls != 0 {
			t.Fatal(args)
		}
	}
	share := []string{"--share", "--source", "project", "--public-key", public, dir}
	for _, name := range []string{"DO_NOT_TRACK", "DEPLOYVOUCH_NO_TELEMETRY"} {
		t.Setenv(name, "1")
		if usageCommand(share, io.Discard, now, send) == nil || calls != 0 {
			t.Fatal(name)
		}
		t.Setenv(name, "")
	}
	if usageCommand(share, io.Discard, now.AddDate(0, 1, 0), send) == nil || calls != 0 {
		t.Fatal("old receipt shared")
	}
	if err := usageCommand(share, io.Discard, now, send); err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
}

func TestUsageSeparatesFailuresAndExcludesReplays(t *testing.T) {
	now := time.Date(2026, 2, 9, 12, 0, 0, 0, time.UTC)
	current := result{Kind: "verify", Outcome: "verified", created: now, receiptID: "1234567890abcdef", channel: "local"}
	failed := result{Kind: "run", Outcome: "failed", created: now.Add(-24 * time.Hour), receiptID: "234567890abcdef1", channel: "agent"}
	mismatch := result{Kind: "verify", Outcome: "silent_failure", created: now, receiptID: "334567890abcdef1", channel: "ci", Checks: []finding{{Passed: false}}}
	replay := current
	replay.Outcome = "replay_passed"
	future := current
	future.created = now.Add(time.Minute)
	s, events, err := summarizeUsage([]result{current, current, failed, mismatch, replay, future, {Kind: "demo"}, {Kind: "gate"}}, "internal", now)
	if err != nil || len(events) != 3 || s.Runs != 3 || s.Excluded != 5 || s.Days != 2 || s.Mismatch != 1 || s.JobFailed != 1 || s.Verified != 1 {
		t.Fatal(s, err)
	}
	mismatch.Checks = nil
	if _, _, err := summarizeUsage([]result{mismatch}, "trial", now); err == nil {
		t.Fatal("unsubstantiated mismatch accepted")
	}
	failed.receiptID = current.receiptID
	if _, _, err := summarizeUsage([]result{failed, current}, "trial", now); err == nil {
		t.Fatal("conflicting receipt counted")
	}
}

func TestUsagePseudonymsRotateAndIgnoreIdentity(t *testing.T) {
	dir := t.TempDir()
	a, err := usageKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := usageKey(dir)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatal(err)
	}
	other, err := usageKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	samples := []usageEvent{{receiptID: "example"}}
	one := makeBatch(a, "trial", "2026-01", samples)
	two := makeBatch(b, "trial", "2026-01", samples)
	if !reflect.DeepEqual(one, two) || one.Events[0].receiptID != "" || one.Events[0].Token == one.Client {
		t.Fatal("unstable or identifying tokens")
	}
	for _, next := range []usageBatch{makeBatch(a, "trial", "2026-02", samples), makeBatch(other, "trial", "2026-01", samples)} {
		if one.Client == next.Client || one.Events[0].Token == next.Events[0].Token {
			t.Fatal("linkable token")
		}
	}
	if _, err := usageKey("relative"); err == nil {
		t.Fatal("wrote a relative file")
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	}
}

type usageRoundTrip func(*http.Request) (*http.Response, error)

func (f usageRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUsageTransportNeverRedirectsAndBatches(t *testing.T) {
	batch := usageBatch{Client: strings.Repeat("a", 32), Source: "trial", Events: make([]usageEvent, 101)}
	calls := 0
	stub := usageRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != usageEndpoint || r.Method != "POST" || r.ContentLength > 20000 || r.ContentLength <= 0 {
			t.Fatal("unexpected request")
		}
		var part usageBatch
		if err := json.NewDecoder(r.Body).Decode(&part); err != nil || len(part.Events) > 100 {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(fmt.Sprintf("{\"added\":%d}", len(part.Events))))}, nil
	})
	if n, err := postUsage(stub, batch); err != nil || n != 101 || calls != 2 {
		t.Fatal(n, calls, err)
	}
	for _, status := range []int{200, 307, 429, 503} {
		calls = 0
		fail := usageRoundTrip(func(r *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: status, Header: http.Header{"Location": {"https://example.invalid/wrong"}}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		})
		if _, err := postUsage(fail, batch); err == nil || calls != 1 {
			t.Fatal(status, calls, err)
		}
	}
}
