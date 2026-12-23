package keyenvelope

import (
	"bytes"
	"crypto/ecdh"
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
	ReceiverID  string    `json:"receiver_id"`
	PublicKey   string    `json:"public_key"`
	ActivatedAt time.Time `json:"activated_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	RevokedAt   time.Time `json:"revoked_at,omitempty"`
	Status      KeyStatus `json:"status"`
}

type PublicFile struct {
	Version    int               `json:"version"`
	Generation uint64            `json:"generation,omitempty"`
	Keys       []PublicKeyRecord `json:"keys"`
}

type PrivateKeyRecord struct {
	PublicKeyRecord
	PrivateKey string `json:"private_key"`
}

type PrivateFile struct {
	Version    int                `json:"version"`
	Generation uint64             `json:"generation,omitempty"`
	Keys       []PrivateKeyRecord `json:"keys"`
}

type validatedPublic struct {
	PublicKeyRecord
	key []byte
}

type validatedPrivate struct {
	PublicKeyRecord
	key []byte
}

type PublicKeyring struct {
	mu         sync.RWMutex
	generation uint64
	byID       map[string]validatedPublic
	digest     string
}
type PrivateKeyring struct {
	mu         sync.RWMutex
	generation uint64
	byID       map[string]validatedPrivate
	digest     string
}

func LoadPublic(path string) (*PublicKeyring, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var file PublicFile
	if err := decodeStrict(b, &file); err != nil {
		return nil, err
	}
	return NewPublic(file)
}

func LoadPrivate(path string) (*PrivateKeyring, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var file PrivateFile
	if err := decodeStrict(b, &file); err != nil {
		return nil, err
	}
	return NewPrivate(file)
}

func NewPublic(file PublicFile) (*PublicKeyring, error) {
	if file.Version != KeyringVersion {
		return nil, fmt.Errorf("unsupported Receiver public keyring version %d", file.Version)
	}
	ring := &PublicKeyring{generation: file.Generation, byID: make(map[string]validatedPublic, len(file.Keys))}
	for _, record := range file.Keys {
		key, err := validatePublicRecord(record)
		if err != nil {
			return nil, err
		}
		if _, exists := ring.byID[record.KeyID]; exists {
			return nil, fmt.Errorf("duplicate Receiver key ID %s", record.KeyID)
		}
		ring.byID[record.KeyID] = validatedPublic{PublicKeyRecord: record, key: key}
	}
	ring.digest = publicDigest(file)
	return ring, nil
}

func NewPrivate(file PrivateFile) (*PrivateKeyring, error) {
	if file.Version != KeyringVersion {
		return nil, fmt.Errorf("unsupported Receiver private keyring version %d", file.Version)
	}
	curve := ecdh.X25519()
	ring := &PrivateKeyring{generation: file.Generation, byID: make(map[string]validatedPrivate, len(file.Keys))}
	for _, record := range file.Keys {
		pub, err := validatePublicRecord(record.PublicKeyRecord)
		if err != nil {
			return nil, err
		}
		privateBytes, err := base64.RawStdEncoding.DecodeString(record.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("Receiver key %s has invalid private key", record.KeyID)
		}
		private, err := curve.NewPrivateKey(privateBytes)
		if err != nil || string(private.PublicKey().Bytes()) != string(pub) {
			return nil, fmt.Errorf("Receiver key %s private/public mismatch", record.KeyID)
		}
		if _, exists := ring.byID[record.KeyID]; exists {
			return nil, fmt.Errorf("duplicate Receiver key ID %s", record.KeyID)
		}
		ring.byID[record.KeyID] = validatedPrivate{PublicKeyRecord: record.PublicKeyRecord, key: append([]byte(nil), privateBytes...)}
	}
	ring.digest = privateDigest(file)
	return ring, nil
}

func (r *PublicKeyring) PublicKey(receiverID, keyID string, at time.Time) ([]byte, error) {
	if r == nil {
		return nil, errors.New("Receiver public keyring is not configured")
	}
	r.mu.RLock()
	record, ok := r.byID[keyID]
	r.mu.RUnlock()
	if !ok {
		return nil, errors.New("unknown Receiver key")
	}
	if err := recordAllowed(record.PublicKeyRecord, receiverID, at); err != nil {
		return nil, err
	}
	return append([]byte(nil), record.key...), nil
}
func (r *PrivateKeyring) PrivateKey(receiverID, keyID string, at time.Time) ([]byte, error) {
	if r == nil {
		return nil, errors.New("Receiver private keyring is not configured")
	}
	r.mu.RLock()
	record, ok := r.byID[keyID]
	r.mu.RUnlock()
	if !ok {
		return nil, errors.New("unknown Receiver key")
	}
	if err := recordAllowed(record.PublicKeyRecord, receiverID, at); err != nil {
		return nil, err
	}
	return append([]byte(nil), record.key...), nil
}
func (r *PublicKeyring) Metadata() (uint64, string) {
	if r == nil {
		return 0, ""
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.generation, r.digest
}
func (r *PrivateKeyring) Metadata() (uint64, string) {
	if r == nil {
		return 0, ""
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.generation, r.digest
}

func (r *PublicKeyring) Replace(candidate *PublicKeyring) error {
	if r == nil || candidate == nil {
		return errors.New("nil Receiver keyring")
	}
	if err := validatePublicSuccessor(r, candidate); err != nil {
		return err
	}
	candidate.mu.RLock()
	byID := clonePublic(candidate.byID)
	generation, digest := candidate.generation, candidate.digest
	candidate.mu.RUnlock()
	r.mu.Lock()
	r.byID, r.generation, r.digest = byID, generation, digest
	r.mu.Unlock()
	return nil
}
func (r *PrivateKeyring) Replace(candidate *PrivateKeyring) error {
	if r == nil || candidate == nil {
		return errors.New("nil Receiver keyring")
	}
	if err := validatePrivateSuccessor(r, candidate); err != nil {
		return err
	}
	candidate.mu.RLock()
	byID := make(map[string]validatedPrivate, len(candidate.byID))
	for k, v := range candidate.byID {
		v.key = append([]byte(nil), v.key...)
		byID[k] = v
	}
	generation, digest := candidate.generation, candidate.digest
	candidate.mu.RUnlock()
	r.mu.Lock()
	r.byID, r.generation, r.digest = byID, generation, digest
	r.mu.Unlock()
	return nil
}

func validatePublicSuccessor(current, candidate *PublicKeyring) error {
	current.mu.RLock()
	defer current.mu.RUnlock()
	candidate.mu.RLock()
	defer candidate.mu.RUnlock()
	if candidate.generation < current.generation {
		return errors.New("Receiver keyring generation downgrade rejected")
	}
	if candidate.generation == current.generation && candidate.digest != current.digest {
		return errors.New("Receiver keyring generation equivocation rejected")
	}
	for id, old := range current.byID {
		if next, ok := candidate.byID[id]; ok {
			if old.ReceiverID != next.ReceiverID || old.PublicKey != next.PublicKey {
				return fmt.Errorf("Receiver key identity mutation rejected for %s", id)
			}
			if (old.Status == KeyRevoked || old.Status == KeyExpired) && (next.Status == KeyActive || next.Status == KeyRotated) {
				return fmt.Errorf("Receiver key status downgrade rejected for %s", id)
			}
		} else if old.Status == KeyRevoked || old.Status == KeyExpired {
			return fmt.Errorf("Receiver terminal key tombstone removal rejected for %s", id)
		}
	}
	return nil
}

func validatePrivateSuccessor(current, candidate *PrivateKeyring) error {
	current.mu.RLock()
	defer current.mu.RUnlock()
	candidate.mu.RLock()
	defer candidate.mu.RUnlock()
	if candidate.generation < current.generation {
		return errors.New("Receiver keyring generation downgrade rejected")
	}
	if candidate.generation == current.generation && candidate.digest != current.digest {
		return errors.New("Receiver keyring generation equivocation rejected")
	}
	for id, old := range current.byID {
		if next, ok := candidate.byID[id]; ok {
			if old.ReceiverID != next.ReceiverID || old.PublicKey != next.PublicKey || !bytes.Equal(old.key, next.key) {
				return fmt.Errorf("Receiver private key identity mutation rejected for %s", id)
			}
			if (old.Status == KeyRevoked || old.Status == KeyExpired) && (next.Status == KeyActive || next.Status == KeyRotated) {
				return fmt.Errorf("Receiver key status downgrade rejected for %s", id)
			}
		} else if old.Status == KeyRevoked || old.Status == KeyExpired {
			return fmt.Errorf("Receiver terminal key tombstone removal rejected for %s", id)
		}
	}
	return nil
}

func validatePublicRecord(record PublicKeyRecord) ([]byte, error) {
	if record.KeyID == "" || record.ReceiverID == "" || record.ActivatedAt.IsZero() || record.ExpiresAt.IsZero() || !record.ExpiresAt.After(record.ActivatedAt) {
		return nil, errors.New("Receiver key record has invalid identity or validity interval")
	}
	if record.Status != KeyActive && record.Status != KeyRotated && record.Status != KeyRevoked && record.Status != KeyExpired {
		return nil, fmt.Errorf("invalid Receiver key status %q", record.Status)
	}
	decoded, err := base64.RawStdEncoding.DecodeString(record.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("Receiver key %s has invalid public key", record.KeyID)
	}
	if _, err := ecdh.X25519().NewPublicKey(decoded); err != nil {
		return nil, fmt.Errorf("Receiver key %s has invalid X25519 public key", record.KeyID)
	}
	return decoded, nil
}
func recordAllowed(record PublicKeyRecord, receiverID string, at time.Time) error {
	if record.ReceiverID != receiverID {
		return errors.New("Receiver/key identity mismatch")
	}
	if at.Before(record.ActivatedAt) || !at.Before(record.ExpiresAt) {
		return errors.New("Receiver key outside validity interval")
	}
	if record.Status == KeyExpired {
		return errors.New("Receiver key expired")
	}
	if record.Status == KeyRevoked && (record.RevokedAt.IsZero() || !at.Before(record.RevokedAt)) {
		return errors.New("Receiver key revoked")
	}
	return nil
}
func clonePublic(input map[string]validatedPublic) map[string]validatedPublic {
	out := make(map[string]validatedPublic, len(input))
	for k, v := range input {
		v.key = append([]byte(nil), v.key...)
		out[k] = v
	}
	return out
}
func publicDigest(file PublicFile) string {
	file.Keys = append([]PublicKeyRecord(nil), file.Keys...)
	sort.Slice(file.Keys, func(i, j int) bool { return file.Keys[i].KeyID < file.Keys[j].KeyID })
	b, _ := json.Marshal(file)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func privateDigest(file PrivateFile) string {
	file.Keys = append([]PrivateKeyRecord(nil), file.Keys...)
	sort.Slice(file.Keys, func(i, j int) bool { return file.Keys[i].KeyID < file.Keys[j].KeyID })
	b, _ := json.Marshal(file)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
func decodeStrict(b []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return errors.New("keyring must contain exactly one JSON value")
	}
	return nil
}
