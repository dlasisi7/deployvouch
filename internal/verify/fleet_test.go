package verify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFleetRejectsIncompleteAndStale(t *testing.T) {
	dir := t.TempDir()
	f := Fleet{Expected: filepath.Join(dir, "want"), Observed: filepath.Join(dir, "got"), MaxAge: time.Minute}
	digest := "sha256:" + strings.Repeat("1", 64)
	prev := "sha256:" + strings.Repeat("2", 64)
	write := func(path string, obj any) {
		data, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(f.Expected, Manifest{"prod", map[string]Target{"web": {digest, prev, 1}, "api": {prev, prev, 1}}})
	now := time.Now().UTC()
	zero, one := 0, 1
	for _, test := range []string{"success", "missing", "unexpected", "draining", "pending", "missing counts", "unhealthy", "wrong image", "unrelated drift", "wrong env", "future", "stale"} {
		t.Run(test, func(t *testing.T) {
			w := Workload{digest, 1, 1, &zero, &zero}
			got := Snapshot{"prod", now, map[string]Workload{"api": {prev, 1, 1, &zero, &zero}}}
			switch test {
			case "missing":
				delete(got.Services, "api")
			case "unexpected":
				got.Services["other"] = w
			case "draining":
				w.Draining = &one
			case "pending":
				w.Pending = &one
			case "missing counts":
				w.Pending = nil
			case "unhealthy":
				w.Healthy = 0
			case "wrong image":
				w.Image = prev
			case "unrelated drift":
				got.Services["api"] = w
			case "wrong env":
				got.Environment = "staging"
			case "future":
				got.ObservedAt = now.Add(time.Minute)
			case "stale":
				got.ObservedAt = now.Add(-2 * time.Minute)
			}
			got.Services["web"] = w
			write(f.Observed, got)
			i, _, err := f.check("prod", now)
			if test == "success" {
				if err != nil || i.Verified != 2 || i.Changed != 1 {
					t.Fatalf("%+v %v", i, err)
				}
			} else if err == nil {
				t.Fatal("false pass")
			}
		})
	}
}
func TestLatencyBudget(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(10 * time.Millisecond); w.WriteHeader(200) }))
	defer server.Close()
	h := HTTPCheck{URL: server.URL, MaxLatency: time.Millisecond}
	if _, err := h.check(); err == nil || !strings.Contains(err.Error(), "latency budget") {
		t.Fatal(err)
	}
}

func TestNoAmbiguousEvidence(t *testing.T) {
	if err := checkJSON([]byte(`{"sha":"old","sha":"new"}`), nil); err == nil {
		t.Fatal("duplicate fields accepted")
	}
	if err := uniqueKeys([]byte(`{"services":{"a":{"Healthy":0,"healthy":1}}}`), true); err == nil {
		t.Fatal("ambiguous inventory")
	}
	if Run(Spec{}, time.Now()).Passed {
		t.Fatal("empty set passed")
	}
}
