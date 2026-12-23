package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"sync"
	"time"
)

const KeyringVersion = 1

type KeyStatus string

const (
	KeyActive  KeyStatus = "active"
	KeyRotated KeyStatus = "rotated"
	KeyRevoked KeyStatus = "revoked"
	KeyExpired KeyStatus = "expired"
)

type PublicKeyRecord struct {
	KeyID       string    `json:"key_id"`
	AgentID     string    `json:"agent_id"`
	PublicKey   string    `json:"public_key"`
	ActivatedAt time.Time `json:"activated_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	RevokedAt   time.Time `json:"revoked_at,omitempty"`
	Status      KeyStatus `json:"status"`
}

type File struct {
	Version    int               `json:"version"`
	Generation uint64            `json:"generation,omitempty"`
	Keys       []PublicKeyRecord `json:"keys"`
}

type Keyring struct {
	mu         sync.RWMutex
	byID       map[string]validatedRecord
	generation uint64
	digest     string
}

type validatedRecord struct {
	PublicKeyRecord
	key ed25519.PublicKey
}

func Load(path string) (*Keyring, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var file File
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return nil, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, errors.New("Agent keyring must contain exactly one JSON value")
	}
	return New(file)
}

func New(file File) (*Keyring, error) {
	if file.Version != KeyringVersion {
		return nil, fmt.Errorf("unsupported Agent public keyring version %d", file.Version)
	}
	ring := &Keyring{byID: make(map[string]validatedRecord, len(file.Keys)), generation: file.Generation}
	for _, record := range file.Keys {
		if record.KeyID == "" || record.AgentID == "" || record.ActivatedAt.IsZero() || record.ExpiresAt.IsZero() || !record.ExpiresAt.After(record.ActivatedAt) {
			return nil, errors.New("Agent key record has invalid identity or validity interval")
		}
		if record.Status != KeyActive && record.Status != KeyRotated && record.Status != KeyRevoked && record.Status != KeyExpired {
			return nil, fmt.Errorf("invalid Agent key status %q", record.Status)
		}
		decoded, err := base64.RawStdEncoding.DecodeString(record.PublicKey)
		if err != nil || len(decoded) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("key %s has invalid Ed25519 public key", record.KeyID)
		}
		if existing, exists := ring.byID[record.KeyID]; exists {
			return nil, fmt.Errorf("duplicate key ID %s for agents %s and %s", record.KeyID, existing.AgentID, record.AgentID)
		}
		ring.byID[record.KeyID] = validatedRecord{PublicKeyRecord: record, key: ed25519.PublicKey(append([]byte(nil), decoded...))}
	}
	ring.digest = digestFile(file)
	return ring, nil
}

func (r *Keyring) PublicKey(agentID, keyID string, at time.Time) (ed25519.PublicKey, error) {
	if r == nil {
		return nil, errors.New("Agent public keyring is not configured")
	}
	r.mu.RLock()
	record, ok := r.byID[keyID]
	r.mu.RUnlock()
	if !ok {
		return nil, errors.New("unknown Agent key")
	}
	if record.AgentID != agentID {
		return nil, errors.New("Agent/key identity mismatch")
	}
	if record.Status == KeyExpired {
		return nil, fmt.Errorf("Agent key status is %s", record.Status)
	}
	if record.Status == KeyRevoked && (record.RevokedAt.IsZero() || !at.Before(record.RevokedAt)) {
		return nil, errors.New("Agent key is revoked for this message timestamp")
	}
	if at.Before(record.ActivatedAt) {
		return nil, errors.New("Agent key is not active yet")
	}
	if !at.Before(record.ExpiresAt) {
		return nil, errors.New("Agent key has expired")
	}
	return append(ed25519.PublicKey(nil), record.key...), nil
}

func (r *Keyring) CurrentlyAuthorized(agentID, keyID string, now time.Time) error {
	_, err := r.PublicKey(agentID, keyID, now)
	return err
}

func (r *Keyring) Metadata() (uint64, string) {
	if r == nil {
		return 0, ""
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.generation, r.digest
}

func (r *Keyring) Replace(candidate *Keyring) error {
	if r == nil || candidate == nil {
		return errors.New("nil Agent keyring")
	}
	r.mu.RLock()
	currentGeneration := r.generation
	currentDigest := r.digest
	current := cloneRecords(r.byID)
	r.mu.RUnlock()
	candidate.mu.RLock()
	if candidate.generation < currentGeneration {
		candidate.mu.RUnlock()
		return errors.New("Agent keyring generation downgrade rejected")
	}
	if candidate.generation == currentGeneration && candidate.digest != currentDigest {
		candidate.mu.RUnlock()
		return errors.New("Agent keyring generation equivocation rejected")
	}
	for keyID, old := range current {
		if next, ok := candidate.byID[keyID]; ok {
			if old.AgentID != next.AgentID || old.PublicKey != next.PublicKey {
				candidate.mu.RUnlock()
				return fmt.Errorf("Agent key identity mutation rejected for %s", keyID)
			}
			if (old.Status == KeyRevoked || old.Status == KeyExpired) && (next.Status == KeyActive || next.Status == KeyRotated) {
				candidate.mu.RUnlock()
				return fmt.Errorf("Agent key status downgrade rejected for %s", keyID)
			}
		} else if old.Status == KeyRevoked || old.Status == KeyExpired {
			candidate.mu.RUnlock()
			return fmt.Errorf("Agent terminal key tombstone removal rejected for %s", keyID)
		}
	}
	next := cloneRecords(candidate.byID)
	generation, digest := candidate.generation, candidate.digest
	candidate.mu.RUnlock()
	r.mu.Lock()
	r.byID, r.generation, r.digest = next, generation, digest
	r.mu.Unlock()
	return nil
}

func (r *Keyring) RevokedAgentsCompared(candidate *Keyring, now time.Time) []string {
	if r == nil || candidate == nil {
		return nil
	}
	r.mu.RLock()
	old := cloneRecords(r.byID)
	r.mu.RUnlock()
	candidate.mu.RLock()
	next := cloneRecords(candidate.byID)
	candidate.mu.RUnlock()
	oldAllowed, nextAllowed := map[string]bool{}, map[string]bool{}
	for _, record := range old {
		if recordAllowedAt(record, now) {
			oldAllowed[record.AgentID] = true
		}
	}
	for _, record := range next {
		if recordAllowedAt(record, now) {
			nextAllowed[record.AgentID] = true
		}
	}
	agents := map[string]bool{}
	for agentID := range oldAllowed {
		if !nextAllowed[agentID] {
			agents[agentID] = true
		}
	}
	result := make([]string, 0, len(agents))
	for id := range agents {
		result = append(result, id)
	}
	sort.Strings(result)
	return result
}

func (r *Keyring) AuthorizedAgents(now time.Time) []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	agents := map[string]bool{}
	for _, record := range r.byID {
		if recordAllowedAt(record, now) {
			agents[record.AgentID] = true
		}
	}
	result := make([]string, 0, len(agents))
	for id := range agents {
		result = append(result, id)
	}
	sort.Strings(result)
	return result
}

func (r *Keyring) Records() []PublicKeyRecord {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]PublicKeyRecord, 0, len(r.byID))
	for _, record := range r.byID {
		result = append(result, record.PublicKeyRecord)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].KeyID < result[j].KeyID })
	return result
}

func cloneRecords(input map[string]validatedRecord) map[string]validatedRecord {
	out := make(map[string]validatedRecord, len(input))
	for key, value := range input {
		value.key = append(ed25519.PublicKey(nil), value.key...)
		out[key] = value
	}
	return out
}

func recordAllowedAt(record validatedRecord, at time.Time) bool {
	if record.KeyID == "" || at.Before(record.ActivatedAt) || !at.Before(record.ExpiresAt) || record.Status == KeyExpired {
		return false
	}
	return record.Status != KeyRevoked || !record.RevokedAt.IsZero() && at.Before(record.RevokedAt)
}

func digestFile(file File) string {
	file.Keys = append([]PublicKeyRecord(nil), file.Keys...)
	sort.Slice(file.Keys, func(i, j int) bool { return file.Keys[i].KeyID < file.Keys[j].KeyID })
	b, _ := json.Marshal(file)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
