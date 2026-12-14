// Package receipt records what a gate or run decided, in a form an auditor can check.
//
// A receipt is an in-toto Statement (https://in-toto.io/Statement/v1) inside a DSSE envelope,
// signed with Ed25519, so standard supply-chain tooling can read and verify it.
package receipt

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	StatementType = "https://in-toto.io/Statement/v1"
	PredicateType = "https://github.com/dlasisi7/deployvouch/receipt/v2"
	// Receipts written before the project was renamed still verify.
	oldPredicateType = "https://github.com/dlasisi7/ship" + "witness/receipt/v2"
	PayloadType      = "application/vnd.in-toto+json"
)

// Subject is the thing the receipt is about: the plan, the commit, the checks file.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type Statement struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Predicate `json:"predicate"`
}

type Predicate struct {
	ID          string          `json:"id"`
	Kind        string          `json:"kind"`
	CreatedAt   time.Time       `json:"created_at"`
	ToolVersion string          `json:"tool_version"`
	Actor       Actor           `json:"actor"`
	CI          CI              `json:"ci"`
	Outcome     string          `json:"outcome"`
	Detail      json.RawMessage `json:"detail"`
}

// Actor says who made the change. Agents identify themselves with DEPLOYVOUCH_ACTOR,
// e.g. "agent:deploy-bot" or "human:jdoe".
type Actor struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

func New(kind, version, outcome string, detail interface{}, subjects []Subject) (*Statement, error) {
	d, err := json.Marshal(detail)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	ci := DetectCI()
	if ci.Commit != "" {
		name := "git"
		server := strings.TrimSuffix(os.Getenv("GITHUB_SERVER_URL"), "/")
		if ci.Provider == "gitlab" {
			server = strings.TrimSuffix(os.Getenv("CI_SERVER_URL"), "/")
		}
		if ci.Project != "" && server != "" {
			name = "git+" + server + "/" + ci.Project
		}
		subjects = append(subjects, Subject{Name: name, Digest: map[string]string{"gitCommit": ci.Commit}})
	}
	if len(subjects) == 0 {
		return nil, errors.New("a receipt needs a subject")
	}
	return &Statement{
		Type:          StatementType,
		Subject:       subjects,
		PredicateType: PredicateType,
		Predicate: Predicate{
			ID:          hex.EncodeToString(id),
			Kind:        kind,
			CreatedAt:   time.Now().UTC().Truncate(time.Second),
			ToolVersion: version,
			Actor:       detectActor(ci),
			CI:          ci,
			Outcome:     outcome,
			Detail:      d,
		},
	}, nil
}

// FileSubject names a file by its SHA-256.
func FileSubject(path string) (Subject, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Subject{}, err
	}
	sum := sha256.Sum256(raw)
	return Subject{Name: filepath.ToSlash(path), Digest: map[string]string{"sha256": hex.EncodeToString(sum[:])}}, nil
}

// pae is the DSSE pre-authentication encoding, the bytes that are actually signed.
func pae(payloadType string, payload []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload))
}

// GenerateKey returns a new signing key and its public key, both base64.
func GenerateKey() (private, public string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv.Seed()), base64.StdEncoding.EncodeToString(pub), nil
}

// ParsePrivateKey reads the value of DEPLOYVOUCH_SIGNING_KEY: a base64 Ed25519 seed.
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("the signing key is not a key from `deployvouch keygen` (base64, 32 bytes)")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("the public key is not a key from `deployvouch keygen` (base64, 32 bytes)")
	}
	return ed25519.PublicKey(pub), nil
}

func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Seal wraps the statement in an envelope, signed when a key is given.
func (s *Statement) Seal(key ed25519.PrivateKey) (*Envelope, error) {
	payload, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	env := &Envelope{PayloadType: PayloadType, Payload: base64.StdEncoding.EncodeToString(payload), Signatures: []Signature{}}
	if key != nil {
		sig := ed25519.Sign(key, pae(PayloadType, payload))
		env.Signatures = append(env.Signatures, Signature{
			KeyID: KeyID(key.Public().(ed25519.PublicKey)),
			Sig:   base64.StdEncoding.EncodeToString(sig),
		})
	}
	return env, nil
}

var ErrUnsigned = errors.New("receipt is not signed")
var ErrSignature = errors.New("receipt signature does not match (wrong key, or the receipt was edited)")

// Open decodes the statement. With a public key it also requires a valid signature by that key;
// without one the contents are returned unverified.
func (e *Envelope) Open(pub ed25519.PublicKey) (*Statement, error) {
	if e.PayloadType != PayloadType {
		return nil, fmt.Errorf("unknown payload type %q", e.PayloadType)
	}
	payload, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil {
		return nil, fmt.Errorf("payload is not base64: %w", err)
	}
	if pub != nil {
		if len(e.Signatures) == 0 {
			return nil, ErrUnsigned
		}
		ok := false
		for _, s := range e.Signatures {
			sig, err := base64.StdEncoding.DecodeString(s.Sig)
			ok = ok || (err == nil && ed25519.Verify(pub, pae(e.PayloadType, payload), sig))
		}
		if !ok {
			return nil, ErrSignature
		}
	}
	var s Statement
	if err := json.Unmarshal(payload, &s); err != nil {
		return nil, err
	}
	if s.Type != StatementType || (s.PredicateType != PredicateType && s.PredicateType != oldPredicateType) {
		return nil, fmt.Errorf("not a DeployVouch receipt (%s, %s)", s.Type, s.PredicateType)
	}
	return &s, nil
}

func Write(dir string, s *Statement, env *Envelope) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return "", err
	}
	p := s.Predicate
	path := filepath.Join(dir, fmt.Sprintf("%s-%s-%s.json", p.Kind, p.CreatedAt.Format("20060102T150405Z"), p.ID))
	return path, os.WriteFile(path, append(b, '\n'), 0o644)
}

func Read(path string) (*Envelope, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var e Envelope
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if e.Payload == "" {
		return nil, fmt.Errorf("%s: not a receipt (no payload). Receipts from v0.1 used a different format", path)
	}
	return &e, nil
}
