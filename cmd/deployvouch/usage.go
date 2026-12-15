package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/dlasisi7/deployvouch/internal/receipt"
)

// Sharing is deliberately separate from gate, run, verify and demo. A build or
// verification must never wait for this service or depend on its availability.
const usageEndpoint = "https://deployvouch.com/api/cli-usage"

type usageSummary struct {
	Month     string         `json:"month"`
	Source    string         `json:"source"`
	Runs      int            `json:"runs"`
	Days      int            `json:"active_days"`
	Verified  int            `json:"verified"`
	Mismatch  int            `json:"mismatches"`
	JobFailed int            `json:"jobs_failed"`
	Excluded  int            `json:"excluded"`
	Channels  map[string]int `json:"channels"`
	Shared    bool           `json:"shared"`
	Added     int            `json:"added"`
}

// No receipt, project, actor, path, version string, precise timestamp or
// check details can be serialized by the sender.
type usageEvent struct {
	receiptID string
	Token     string `json:"token"`
	Day       string `json:"day"`
	Kind      string `json:"kind"`
	Outcome   string `json:"outcome"`
	Channel   string `json:"channel"`
}
type usageBatch struct {
	Client string       `json:"client"`
	Source string       `json:"source"`
	Events []usageEvent `json:"events"`
}

func summarizeUsage(rows []result, source string, now time.Time) (usageSummary, []usageEvent, error) {
	s := usageSummary{Month: now.UTC().Format("2006-01"), Source: source, Channels: map[string]int{"ci": 0, "agent": 0, "local": 0}}
	days := map[string]bool{}
	seen := map[string]usageEvent{}
	var events []usageEvent
	for _, r := range rows {
		if (r.Kind != "verify" && r.Kind != "run") || r.Outcome == "replay_passed" || r.Outcome == "replay_failed" || r.created.IsZero() || r.created.After(now) || r.created.UTC().Format("2006-01") != s.Month {
			s.Excluded++
			continue
		}
		if _, ok := s.Channels[r.channel]; !ok {
			return s, nil, errors.New("unexpected receipt channel")
		}
		if id, err := hex.DecodeString(r.receiptID); err != nil || len(id) != 8 {
			return s, nil, errors.New("missing or invalid receipt ID")
		}
		day := r.created.UTC().Format("2006-01-02")
		event := usageEvent{Day: day, Kind: r.Kind, Channel: r.channel, Outcome: r.Outcome}
		if prev, ok := seen[r.receiptID]; ok {
			if prev != event {
				return s, nil, errors.New("conflicting receipts with the same ID")
			}
			s.Excluded++
			continue
		}
		seen[r.receiptID] = event
		switch r.Outcome {
		case "verified":
			s.Verified++
		case "silent_failure":
			hit := false
			for _, c := range r.Checks {
				if !c.Passed {
					hit = true
				}
			}
			if !hit {
				return s, nil, errors.New("mismatch without a failed check")
			}
			s.Mismatch++
		case "failed":
			if r.Kind != "run" || len(r.Checks) > 0 {
				return s, nil, errors.New("inconsistent wrapped job failure")
			}
			s.JobFailed++
		default:
			return s, nil, errors.New("unsupported verification outcome")
		}
		// Only the local in-memory collection holds the ID. Pseudonymize before encoding.
		event.receiptID = r.receiptID
		events = append(events, event)
		days[day] = true
		s.Runs++
		s.Channels[r.channel]++
	}
	s.Days = len(days)
	sort.Slice(events, func(i, j int) bool { return events[i].receiptID < events[j].receiptID })
	return s, events, nil
}

func usageCommand(args []string, out io.Writer, now time.Time, send func(string, string, []usageEvent) (int, error)) error {
	fs := flag.NewFlagSet("usage", flag.ContinueOnError)
	source := fs.String("source", "", "project, trial or internal")
	share := fs.Bool("share", false, "send this selection once to deployvouch.com")
	format := fs.String("format", "text", "text or json")
	key := fs.String("public-key", os.Getenv("DEPLOYVOUCH_PUBLIC_KEY"), "require signatures from this key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *format != "text" && *format != "json" {
		return errors.New("expected text or json")
	}
	if *source == "" && !*share {
		*source = "unclassified"
	} else if *source != "trial" && *source != "project" && *source != "internal" {
		return errors.New("choose --source project, trial or internal. Use trial for demos and family testing")
	}
	if *share && (os.Getenv("DO_NOT_TRACK") != "" || os.Getenv("DEPLOYVOUCH_NO_TELEMETRY") != "") {
		return errors.New("sharing disabled by DO_NOT_TRACK or DEPLOYVOUCH_NO_TELEMETRY")
	}
	var pub ed25519.PublicKey
	if *key != "" {
		var err error
		pub, err = receipt.ParsePublicKey(*key)
		if err != nil {
			return err
		}
	}
	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{".deployvouch/receipts"}
	}
	rows, err := loadHistory(paths, pub)
	if err != nil {
		return err
	}
	summary, events, err := summarizeUsage(rows, *source, now)
	if err != nil {
		return err
	}
	if *share {
		if len(events) == 0 {
			return errors.New("no eligible run or verify receipts for this UTC month")
		}
		summary.Added, err = send(*source, summary.Month, events)
		if err != nil {
			return err
		}
		summary.Shared = true
	}
	if *format == "json" {
		return json.NewEncoder(out).Encode(summary)
	}
	fmt.Fprintf(out, "DeployVouch · %s UTC · %s\nRuns %d · Active days %d · Verified %d · Mismatches %d · Command failures %d\n", summary.Month, summary.Source, summary.Runs, summary.Days, summary.Verified, summary.Mismatch, summary.JobFailed)
	fmt.Fprintf(out, "%d local · %d CI · %d agent · %d excluded\n", summary.Channels["local"], summary.Channels["ci"], summary.Channels["agent"], summary.Excluded)
	if *share {
		fmt.Fprintf(out, "Shared once with deployvouch.com. New records accepted %d. No automatic reporting.\n", summary.Added)
	} else {
		fmt.Fprintln(out, "Local only. Sharing is off. Read dv help usage for the fields and sharing options.")
	}
	return nil
}

// Keep a random key outside repositories. Never read signing keys, machine
// identifiers, user names or project data to identify an installation.
func usageKey(root string) ([]byte, error) {
	dir := filepath.Join(root, "deployvouch")
	if !filepath.IsAbs(dir) {
		return nil, errors.New("expected an absolute user configuration directory")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "usage-random-key")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, os.ErrExist) {
		st, err := os.Lstat(path)
		if err != nil || !st.Mode().IsRegular() || st.Size() != 32 {
			return nil, errors.New("invalid local usage key file")
		}
		raw, err := os.ReadFile(path)
		if err != nil || len(raw) != 32 {
			return nil, errors.New("cannot read the local usage key")
		}
		return raw, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return nil, err
	}
	if _, err = f.Write(raw); err != nil {
		return nil, err
	}
	return raw, f.Sync()
}

func makeBatch(key []byte, source, month string, events []usageEvent) usageBatch {
	token := func(s string) string {
		m := hmac.New(sha256.New, key)
		io.WriteString(m, month+"/"+s)
		return hex.EncodeToString(m.Sum(nil)[:16])
	}
	batch := usageBatch{Source: source, Client: token("client"), Events: append([]usageEvent(nil), events...)}
	for i, e := range batch.Events {
		batch.Events[i].Token = token("run/" + e.receiptID)
		batch.Events[i].receiptID = ""
	}
	return batch
}

func shareUsage(source, month string, events []usageEvent) (int, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return 0, err
	}
	key, err := usageKey(dir)
	if err != nil {
		return 0, err
	}
	return postUsage(http.DefaultTransport, makeBatch(key, source, month, events))
}

func postUsage(transport http.RoundTripper, batch usageBatch) (int, error) {
	client := http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	added := 0
	for len(batch.Events) > 0 {
		n := min(100, len(batch.Events))
		part := batch
		part.Events = batch.Events[:n]
		body, err := json.Marshal(part)
		if err != nil {
			return added, err
		}
		req, err := http.NewRequest(http.MethodPost, usageEndpoint, bytes.NewReader(body))
		if err != nil {
			return added, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "DeployVouch-usage/1")
		response, err := client.Do(req)
		if err != nil {
			return added, fmt.Errorf("usage delivery interrupted after %d additions. Retry the same selection", added)
		}
		var ack struct {
			Added *int `json:"added"`
		}
		decodeErr := json.NewDecoder(io.LimitReader(response.Body, 512)).Decode(&ack)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || decodeErr != nil || ack.Added == nil || *ack.Added < 0 || *ack.Added > n {
			return added, fmt.Errorf("usage delivery unconfirmed (HTTP %d) after %d additions. Retry the same selection", response.StatusCode, added)
		}
		added += *ack.Added
		batch.Events = batch.Events[n:]
	}
	return added, nil
}
