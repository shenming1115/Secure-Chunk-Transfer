package capability

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
)

const (
	Version                = 1
	Header                 = "X-Secure-Assignment-Capability"
	AgentIDHeader          = "X-Transfer-Agent-ID"
	AgentKeyIDHeader       = "X-Transfer-Agent-Key-ID"
	OperationFetch         = "fetch"
	OperationDeliver       = "deliver"
	OperationStore         = "store"
	OperationPublishResult = "publish-result"
	MaxLifetime            = 5 * time.Minute
)

type Claims struct {
	Version        int       `json:"version"`
	IssuerID       string    `json:"issuer_id"`
	SigningKeyID   string    `json:"signing_key_id"`
	AgentID        string    `json:"agent_id"`
	AgentKeyID     string    `json:"agent_key_id"`
	SessionID      string    `json:"session_id"`
	ManifestDigest string    `json:"manifest_digest"`
	StorageProfile string    `json:"storage_profile"`
	GroupID        int       `json:"group_id,omitempty"`
	ChunkIndex     int       `json:"chunk_index"`
	ShardIndex     int       `json:"shard_index,omitempty"`
	ShardRole      string    `json:"shard_role,omitempty"`
	AssignmentID   string    `json:"assignment_id"`
	Attempt        int       `json:"attempt"`
	Operations     []string  `json:"operations"`
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	TokenID        string    `json:"token_id"`
}

type Token struct {
	Claims    Claims `json:"claims"`
	Signature string `json:"signature"`
}

type Context struct {
	AgentID, AgentKeyID, SessionID, ManifestDigest, StorageProfile string
	GroupID, ChunkIndex, ShardIndex, Attempt                       int
	ShardRole, AssignmentID                                        string
}

type Issuer struct {
	IssuerID, KeyID string
	PrivateKey      ed25519.PrivateKey
	TTL             time.Duration
}

func (i *Issuer) Issue(ctx Context, operations []string, now time.Time) (string, error) {
	if i == nil || i.IssuerID == "" || i.KeyID == "" || len(i.PrivateKey) != ed25519.PrivateKeySize || i.TTL <= 0 || i.TTL > MaxLifetime {
		return "", errors.New("capability issuer is incomplete")
	}
	if err := validateContext(ctx); err != nil {
		return "", err
	}
	ops, err := normalizeOperations(operations)
	if err != nil {
		return "", err
	}
	tokenID, err := transfercrypto.NewRequestID()
	if err != nil {
		return "", err
	}
	claims := Claims{Version: Version, IssuerID: i.IssuerID, SigningKeyID: i.KeyID, AgentID: ctx.AgentID, AgentKeyID: ctx.AgentKeyID, SessionID: ctx.SessionID, ManifestDigest: ctx.ManifestDigest, StorageProfile: ctx.StorageProfile, GroupID: ctx.GroupID, ChunkIndex: ctx.ChunkIndex, ShardIndex: ctx.ShardIndex, ShardRole: ctx.ShardRole, AssignmentID: ctx.AssignmentID, Attempt: ctx.Attempt, Operations: ops, IssuedAt: now.UTC(), ExpiresAt: now.UTC().Add(i.TTL), TokenID: tokenID}
	token := Token{Claims: claims, Signature: sign(i.PrivateKey, claims)}
	b, _ := json.Marshal(token)
	return base64.RawURLEncoding.EncodeToString(b), nil
}

type Verifier struct {
	Issuers    *identity.Keyring
	Agents     *identity.Keyring
	MaxEntries int
	mu         sync.Mutex
	used       map[string]time.Time
}

func NewVerifier(issuers, agents *identity.Keyring, maxEntries int) *Verifier {
	if maxEntries <= 0 {
		maxEntries = 100000
	}
	return &Verifier{Issuers: issuers, Agents: agents, MaxEntries: maxEntries, used: make(map[string]time.Time)}
}

func (v *Verifier) Validate(encoded string, expected Context, operation string, now time.Time, consume bool) (Claims, error) {
	return v.ValidateAt(encoded, expected, operation, now, now, consume)
}

// ValidateAt permits a signed, bounded historic result to be judged at its
// authenticated completion time while replay-cache cleanup still uses now.
func (v *Verifier) ValidateAt(encoded string, expected Context, operation string, eventAt, now time.Time, consume bool) (Claims, error) {
	if v == nil || v.Issuers == nil {
		return Claims{}, errors.New("capability verifier is not configured")
	}
	token, err := Decode(encoded)
	if err != nil {
		return Claims{}, err
	}
	claims := token.Claims
	if claims.Version != Version {
		return Claims{}, errors.New("capability version downgrade rejected")
	}
	if !claims.ExpiresAt.After(claims.IssuedAt) || claims.ExpiresAt.Sub(claims.IssuedAt) > MaxLifetime {
		return Claims{}, errors.New("capability lifetime exceeds the bounded policy")
	}
	if err := validateContext(expected); err != nil {
		return Claims{}, err
	}
	if eventAt.Before(claims.IssuedAt.Add(-time.Minute)) || !eventAt.Before(claims.ExpiresAt) {
		return Claims{}, errors.New("capability expired or not active")
	}
	if claims.AgentID != expected.AgentID || claims.AgentKeyID != expected.AgentKeyID || claims.SessionID != expected.SessionID || claims.ManifestDigest != expected.ManifestDigest || claims.StorageProfile != expected.StorageProfile || claims.GroupID != expected.GroupID || claims.ChunkIndex != expected.ChunkIndex || claims.ShardIndex != expected.ShardIndex || claims.ShardRole != expected.ShardRole || claims.AssignmentID != expected.AssignmentID || claims.Attempt != expected.Attempt {
		return Claims{}, errors.New("capability scope mismatch")
	}
	if !hasOperation(claims.Operations, operation) {
		return Claims{}, errors.New("capability operation is not permitted")
	}
	key, err := v.Issuers.PublicKey(claims.IssuerID, claims.SigningKeyID, claims.IssuedAt)
	if err != nil {
		return Claims{}, err
	}
	if !verify(key, claims, token.Signature) {
		return Claims{}, errors.New("invalid capability signature")
	}
	if v.Agents != nil {
		if _, err := v.Agents.PublicKey(claims.AgentID, claims.AgentKeyID, eventAt); err != nil {
			return Claims{}, fmt.Errorf("capability Agent is not currently authorized: %w", err)
		}
	}
	if consume {
		if err := v.consume(claims.TokenID, operation, claims.ExpiresAt, now); err != nil {
			return Claims{}, err
		}
	}
	return claims, nil
}

func Decode(encoded string) (Token, error) {
	b, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return Token{}, errors.New("invalid capability encoding")
	}
	var token Token
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&token); err != nil {
		return Token{}, errors.New("invalid capability JSON")
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return Token{}, errors.New("capability must contain one JSON value")
	}
	if token.Signature == "" || token.Claims.TokenID == "" {
		return Token{}, errors.New("incomplete capability")
	}
	return token, nil
}

func (v *Verifier) consume(tokenID, operation string, expiresAt, now time.Time) error {
	key := tokenID + "\x00" + operation
	v.mu.Lock()
	defer v.mu.Unlock()
	for k, expiry := range v.used {
		if !now.Before(expiry) {
			delete(v.used, k)
		}
	}
	if _, ok := v.used[key]; ok {
		return errors.New("capability replayed after operation completion")
	}
	if len(v.used) >= v.MaxEntries {
		return errors.New("capability replay cache is full")
	}
	v.used[key] = expiresAt
	return nil
}
func sign(key ed25519.PrivateKey, claims Claims) string {
	copyValue := claims
	copyValue.Operations = append([]string(nil), claims.Operations...)
	sort.Strings(copyValue.Operations)
	b, _ := json.Marshal(copyValue)
	message := append([]byte("secure-transfer/assignment-capability/v1\n"), b...)
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, message))
}
func verify(key ed25519.PublicKey, claims Claims, signature string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(signature)
	return err == nil && ed25519.Verify(key, append([]byte("secure-transfer/assignment-capability/v1\n"), mustClaimsJSON(claims)...), decoded)
}
func mustClaimsJSON(claims Claims) []byte {
	claims.Operations = append([]string(nil), claims.Operations...)
	sort.Strings(claims.Operations)
	b, _ := json.Marshal(claims)
	return b
}
func normalizeOperations(input []string) ([]string, error) {
	allowed := map[string]bool{OperationFetch: true, OperationDeliver: true, OperationStore: true, OperationPublishResult: true}
	seen := map[string]bool{}
	for _, op := range input {
		if !allowed[op] {
			return nil, fmt.Errorf("unknown capability operation %q", op)
		}
		seen[op] = true
	}
	if len(seen) == 0 {
		return nil, errors.New("capability needs an operation")
	}
	out := make([]string, 0, len(seen))
	for op := range seen {
		out = append(out, op)
	}
	sort.Strings(out)
	return out, nil
}
func hasOperation(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
func validateContext(ctx Context) error {
	if ctx.AgentID == "" || ctx.AgentKeyID == "" || ctx.SessionID == "" || ctx.ManifestDigest == "" || ctx.AssignmentID == "" || ctx.Attempt <= 0 || ctx.ChunkIndex < 0 {
		return errors.New("capability context is incomplete")
	}
	return nil
}

func GenerateSigningKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}
