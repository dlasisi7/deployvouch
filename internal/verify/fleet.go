package verify

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"time"
)

// Fleet compares a trusted release manifest with a separately collected snapshot.
type Fleet struct {
	Expected string        `yaml:"expected"`
	Observed string        `yaml:"observed"`
	MaxAge   time.Duration `yaml:"max_age"`
	Replay   bool          `yaml:"replay"`
}
type Target struct {
	Image    string `json:"image"`
	Previous string `json:"previous"`
	Replicas int    `json:"replicas"`
}
type Workload struct {
	Image    string `json:"image"`
	Running  int    `json:"running"`
	Healthy  int    `json:"healthy"`
	Pending  *int   `json:"pending"`
	Draining *int   `json:"draining"`
}
type Manifest struct {
	Environment string            `json:"environment"`
	Services    map[string]Target `json:"services"`
}
type Snapshot struct {
	Environment string              `json:"environment"`
	ObservedAt  time.Time           `json:"observed_at"`
	Services    map[string]Workload `json:"services"`
}
type Inventory struct {
	ExpectedHash string    `json:"expected_sha256"`
	ObservedHash string    `json:"observed_sha256"`
	ObservedAt   time.Time `json:"observed_at"`
	Verified     int       `json:"verified"`
	Changed      int       `json:"changed"`
	Total        int       `json:"total"`
	Replay       bool      `json:"replay"`
}

var imageDigest = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
var Label = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$")

func readInventory(path string, dst any) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > 8<<20 {
		return "", errors.New("expected a regular inventory file up to 8 MiB")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if err := uniqueKeys(raw, true); err != nil {
		return "", err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return "", err
	}
	if dec.Decode(new(any)) != io.EOF {
		return "", errors.New("unexpected trailing snapshot data")
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}
func (f Fleet) check(env string, now time.Time) (*Inventory, string, error) {
	var want Manifest
	var got Snapshot
	data := &Inventory{Replay: f.Replay}
	var err error
	data.ExpectedHash, err = readInventory(f.Expected, &want)
	if err != nil {
		return data, "", fmt.Errorf("cannot read manifest: %w", err)
	}
	data.ObservedHash, err = readInventory(f.Observed, &got)
	if err != nil {
		return data, "", fmt.Errorf("cannot read snapshot: %w", err)
	}
	data.ObservedAt = got.ObservedAt
	if !Label.MatchString(env) || want.Environment != env || got.Environment != env {
		return data, "", errors.New("wrong target environment")
	}
	age := now.Sub(got.ObservedAt)
	if got.ObservedAt.IsZero() || (!f.Replay && (age < 0 || age > f.MaxAge)) {
		return data, "", errors.New("snapshot time missing, stale or in the future")
	}
	data.Total = len(want.Services)
	if data.Total == 0 || len(got.Services) != data.Total {
		return data, "", errors.New("service inventory incomplete or unexpected services present")
	}
	names := make([]string, 0, data.Total)
	for name := range want.Services {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		t := want.Services[name]
		if !Label.MatchString(name) || !imageDigest.MatchString(t.Image) || !imageDigest.MatchString(t.Previous) || t.Replicas < 1 {
			return data, "", errors.New("invalid service name, image digest or replica target")
		}
		if t.Image != t.Previous {
			data.Changed++
		}
		w, ok := got.Services[name]
		switch {
		case !ok:
			return data, "", fmt.Errorf("%s absent from snapshot", name)
		case !imageDigest.MatchString(w.Image):
			return data, "", fmt.Errorf("%s has no valid running image digest", name)
		case w.Image != t.Image:
			return data, "", fmt.Errorf("%s image %s, expected %s", name, w.Image, t.Image)
		case w.Draining == nil || w.Pending == nil:
			return data, "", fmt.Errorf("%s missing pending or draining counts", name)
		case *w.Draining != 0 || *w.Pending != 0:
			return data, "", fmt.Errorf("%s rollout still in progress (%d draining, %d pending)", name, *w.Draining, *w.Pending)
		case w.Healthy != t.Replicas || w.Running != t.Replicas:
			return data, "", fmt.Errorf("%s has %d healthy and %d running, expected %d", name, w.Healthy, w.Running, t.Replicas)
		}
		data.Verified++
	}
	return data, fmt.Sprintf("%d/%d healthy, %d changed, %d unchanged, no pending or draining tasks", data.Verified, data.Total, data.Changed, data.Total-data.Changed), nil
}
