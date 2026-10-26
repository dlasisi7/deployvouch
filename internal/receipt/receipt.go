// Package receipt records what a gate or run decided, in a form an auditor can check.
package receipt

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const Schema = "shipwitness.receipt/v1"

type Receipt struct {
	Schema      string          `json:"schema"`
	ID          string          `json:"id"`
	Kind        string          `json:"kind"`
	CreatedAt   time.Time       `json:"created_at"`
	ToolVersion string          `json:"tool_version"`
	Actor       Actor           `json:"actor"`
	CI          CI              `json:"ci"`
	Outcome     string          `json:"outcome"`
	Detail      json.RawMessage `json:"detail"`
	Digest      string          `json:"digest"`
	Signature   string          `json:"signature,omitempty"`
}

// Actor says who made the change. Agents identify themselves with SHIPWITNESS_ACTOR,
// e.g. "agent:claude-code" or "human:jdoe".
type Actor struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

func New(kind, version, outcome string, detail interface{}) (*Receipt, error) {
	d, err := json.Marshal(detail)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	ci := DetectCI()
	return &Receipt{
		Schema:      Schema,
		ID:          hex.EncodeToString(id),
		Kind:        kind,
		CreatedAt:   time.Now().UTC().Truncate(time.Second),
		ToolVersion: version,
		Actor:       detectActor(ci),
		CI:          ci,
		Outcome:     outcome,
		Detail:      d,
	}, nil
}

func (r *Receipt) body() ([]byte, error) {
	c := *r
	c.Digest, c.Signature = "", ""
	return json.Marshal(c)
}

// Seal sets the digest, and an HMAC signature when a key is given.
func (r *Receipt) Seal(key []byte) error {
	b, err := r.body()
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	r.Digest = "sha256:" + hex.EncodeToString(sum[:])
	if len(key) > 0 {
		m := hmac.New(sha256.New, key)
		m.Write(b)
		r.Signature = "hmac-sha256:" + hex.EncodeToString(m.Sum(nil))
	}
	return nil
}

var ErrTampered = errors.New("receipt digest does not match its contents")

// Check recomputes the digest, and the signature when a key is given.
func (r *Receipt) Check(key []byte) error {
	want, sig := r.Digest, r.Signature
	if err := r.Seal(key); err != nil {
		return err
	}
	got, gotSig := r.Digest, r.Signature
	r.Digest, r.Signature = want, sig
	if !hmac.Equal([]byte(got), []byte(want)) {
		return ErrTampered
	}
	if len(key) > 0 {
		if sig == "" {
			return errors.New("receipt is not signed")
		}
		if !hmac.Equal([]byte(gotSig), []byte(sig)) {
			return errors.New("receipt signature does not match (wrong key, or the receipt was edited)")
		}
	}
	return nil
}

func (r *Receipt) Write(dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, fmt.Sprintf("%s-%s-%s.json", r.Kind, r.CreatedAt.Format("20060102T150405Z"), r.ID))
	return path, os.WriteFile(path, append(b, '\n'), 0o644)
}

func Read(path string) (*Receipt, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r Receipt
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if r.Schema != Schema {
		return nil, fmt.Errorf("%s: unknown schema %q", path, r.Schema)
	}
	return &r, nil
}
