package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dlasisi7/deployvouch/internal/receipt"
	"github.com/dlasisi7/deployvouch/internal/verify"
)

func validHash(s string) bool { _, err := hex.DecodeString(s); return len(s) == 64 && err == nil }
func readResult(path string, pub ed25519.PublicKey) (result, error) {
	var empty result
	info, err := os.Lstat(path)
	if err != nil {
		return empty, err
	}
	if !info.Mode().IsRegular() || info.Size() > 32<<20 {
		return empty, errors.New("expected a regular receipt under 32 MiB")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return empty, err
	}
	var e receipt.Envelope
	if err = json.Unmarshal(raw, &e); err != nil {
		return empty, err
	}
	st, err := e.Open(pub)
	if err != nil {
		return empty, err
	}
	p := st.Predicate
	var rep verify.Report
	switch p.Kind {
	case "run", "verify":
		if err = json.Unmarshal(p.Detail, &rep); err != nil {
			return empty, err
		}
		switch p.Outcome {
		case "verified", "replay_passed":
			if !rep.Passed || len(rep.Checks) == 0 || (rep.ExitCode != nil && *rep.ExitCode != 0) {
				return empty, errors.New("inconsistent pass")
			}
			for _, c := range rep.Checks {
				if !c.Passed {
					return empty, errors.New("failed check in passing receipt")
				}
			}
		case "failed", "silent_failure", "replay_failed":
		default:
			return empty, errors.New("unknown result")
		}
		if rep.Replay != strings.HasPrefix(p.Outcome, "replay_") {
			return empty, errors.New("inconsistent replay marker")
		}
	case "gate", "scan":
		if p.Outcome != "allow" && p.Outcome != "review" && p.Outcome != "deny" {
			return empty, errors.New("unknown decision")
		}
	default:
		return empty, errors.New("unsupported receipt kind")
	}
	if rep.Finished.IsZero() {
		rep.Finished = p.CreatedAt
	}
	r := projectReport(rep, p.Kind, p.Outcome)
	r.receiptID, r.created = p.ID, p.CreatedAt
	switch {
	case p.CI.Provider != "" && p.CI.Provider != "local":
		r.channel = "ci"
	case p.Actor.Kind == "agent":
		r.channel = "agent"
	default:
		r.channel = "local"
	}
	r.Commit = revision(p.CI.Commit)
	if len(e.Signatures) == 0 {
		r.Signature = "unsigned"
	} else if pub != nil {
		r.Signature = "valid"
	}
	r.Digest = fmt.Sprintf("%x", sha256.Sum256(raw))
	for _, s := range st.Subject {
		if v := s.Digest["sha256"]; validHash(v) {
			r.Subjects = append(r.Subjects, v)
		}
	}
	return r, nil
}

func loadHistory(paths []string, pub ed25519.PublicKey) ([]result, error) {
	var results []result
	seen := map[string]bool{}
	add := func(path string) error {
		r, err := readResult(path, pub)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if !seen[r.Digest] {
			seen[r.Digest] = true
			results = append(results, r)
		}
		return nil
	}
	for _, p := range paths {
		info, err := os.Lstat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			if err := add(p); err != nil {
				return nil, err
			}
			continue
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			n := entry.Name()
			if strings.HasSuffix(n, ".json") && (strings.HasPrefix(n, "verify-") || strings.HasPrefix(n, "run-") || strings.HasPrefix(n, "gate-") || strings.HasPrefix(n, "scan-")) {
				if err := add(filepath.Join(p, n)); err != nil {
					return nil, err
				}
			}
		}
	}
	return results, nil
}

func transition(a, b result) (string, error) {
	if a.Project != b.Project || a.Environment != b.Environment || a.Kind != b.Kind || a.services() != b.services() || strings.HasPrefix(a.Outcome, "replay_") != strings.HasPrefix(b.Outcome, "replay_") || a.Time.After(b.Time) {
		return "", errors.New("compare matching project, environment, kind and services in chronological order")
	}
	state := "changed"
	switch {
	case a.Outcome == b.Outcome:
		state = "unchanged"
	case b.Outcome == "verified":
		state = "recovered"
	case a.Outcome == "verified":
		state = "regression"
	}
	return fmt.Sprintf("%s / %s · %s · %s → %s (%s) · checks %s → %s", b.Project, b.Environment, b.services(), a.Outcome, b.Outcome, state, a.score(), b.score()), nil
}

func history(command string, args []string) error {
	defaults := map[string]string{"history": "text", "compare": "text", "dashboard": "html", "export": "json", "notify": "slack"}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	format := fs.String("format", defaults[command], "text, json, markdown, csv, html or notification payload (slack, teams)")
	key := fs.String("public-key", os.Getenv("DEPLOYVOUCH_PUBLIC_KEY"), "require signatures from this key")
	project := fs.String("project", "", "filter by project")
	env := fs.String("environment", "", "filter by environment")
	owner := fs.String("owner", "", "filter by owner")
	service := fs.String("service", "", "include reports covering this service")
	if err := fs.Parse(args); err != nil {
		return err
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
	pair := command == "compare" || command == "notify"
	if pair {
		for _, path := range paths {
			info, err := os.Lstat(path)
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return errors.New("provide individual receipts in chronological order")
			}
		}
	}
	if pair && (len(paths) > 2 || len(paths) == 0 || (command == "compare" && len(paths) != 2)) {
		return errors.New("provide before and after receipt files (before optional for notify)")
	}
	if len(paths) == 0 {
		paths = []string{".deployvouch/receipts"}
	}
	all, err := loadHistory(paths, pub)
	if err != nil {
		return err
	}
	var rows []result
	for _, r := range all {
		if *project != "" && r.Project != *project || *env != "" && r.Environment != *env || *owner != "" && r.Owner != *owner {
			continue
		}
		if *service != "" {
			match := false
			for _, c := range r.Checks {
				match = match || c.Service == *service
			}
			if !match {
				continue
			}
		}
		rows = append(rows, r)
	}
	if len(rows) == 0 || pair && len(rows) != len(paths) {
		return errors.New("no matching receipts or incomplete pair")
	}
	if pair {
		last := rows[len(rows)-1]
		msg := fmt.Sprintf("%s / %s · %s · %s · %s checks", last.Project, last.Environment, last.services(), last.Outcome, last.score())
		if len(rows) == 2 {
			msg, err = transition(rows[0], last)
			if err != nil {
				return err
			}
		}
		if command == "notify" {
			msg = "DeployVouch · " + msg + " · latest signature " + last.Signature
			switch *format {
			case "slack":
				return json.NewEncoder(os.Stdout).Encode(map[string]any{"text": msg, "mrkdwn": false})
			case "teams":
				return json.NewEncoder(os.Stdout).Encode(map[string]any{"type": "message", "attachments": []any{map[string]any{"contentType": "application/vnd.microsoft.card.adaptive", "content": map[string]any{"type": "AdaptiveCard", "version": "1.2", "body": []any{map[string]any{"type": "TextBlock", "text": msg, "wrap": true}}}}}})
			default:
				return errors.New("use slack or teams")
			}
		}
		if *format == "text" {
			fmt.Println(msg)
			a, b := rows[0], rows[1]
			if a.Commit != "" && b.Commit != "" {
				fmt.Printf("CI revision %s → %s\n", a.Commit, b.Commit)
			}
			fmt.Printf("Signatures %s → %s\n", a.Signature, b.Signature)
			if len(a.Subjects) == 0 || len(b.Subjects) == 0 || a.Subjects[0] != b.Subjects[0] {
				fmt.Println("Check definitions changed or unavailable. Timing comparison skipped.")
				return nil
			}
			for i, c := range a.Checks {
				if i < len(b.Checks) {
					d := b.Checks[i]
					if c.Kind == d.Kind && c.Service == d.Service {
						fmt.Printf("%s %s #%d · passed %t → %t · %d → %d ms (%+d ms)\n", c.Service, c.Kind, i+1, c.Passed, d.Passed, c.Duration, d.Duration, d.Duration-c.Duration)
					}
				}
			}
			return nil
		}
	} else {
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].Time.Before(rows[j].Time) })
	}
	switch *format {
	case "json":
		return json.NewEncoder(os.Stdout).Encode(rows)
	case "markdown":
		for _, r := range rows {
			fmt.Println(r.markdown())
		}
	case "text":
		for _, r := range rows {
			fmt.Println(r.Time.Format(time.RFC3339), r.Project, r.Environment, r.services(), r.Outcome, r.score(), r.Signature)
		}
	case "html":
		return renderDashboard(rows)
	case "csv":
		w := csv.NewWriter(os.Stdout)
		if err := w.Write([]string{"utc", "project", "environment", "owner", "kind", "outcome", "signature", "ci_commit", "receipt_sha256", "subject_sha256", "service", "probe", "passed", "attempts", "ms"}); err != nil {
			return err
		}
		for _, r := range rows {
			base := []string{r.Time.UTC().Format(time.RFC3339Nano), r.Project, r.Environment, r.Owner, r.Kind, r.Outcome, r.Signature, r.Commit, r.Digest, strings.Join(r.Subjects, " ")}
			if len(r.Checks) == 0 {
				if err := w.Write(append(base, "", "", "", "", "")); err != nil {
					return err
				}
			}
			for _, f := range r.Checks {
				if err := w.Write(append(base, f.Service, f.Kind, strconv.FormatBool(f.Passed), strconv.Itoa(f.Attempts), strconv.FormatInt(f.Duration, 10))); err != nil {
					return err
				}
			}
		}
		w.Flush()
		return w.Error()
	default:
		return errors.New("unknown report format")
	}
	return nil
}
