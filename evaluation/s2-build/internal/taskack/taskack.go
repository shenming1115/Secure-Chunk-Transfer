// Package taskack provides independently authenticated acknowledgements that an
// exact Agent task has stopped executing. An acknowledgement is not evidence of
// Receiver completion and must never be applied as a fresh chunk result.
package taskack

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
)

const (
	Subject         = "transfer.control.done"
	Capability      = "task-dedup-done-v1"
	domain          = "secure-transfer/task-done-v1\x00"
	MaxAge          = 2 * time.Minute
	MaxEncodedBytes = 1 << 20
)

type DoneAck struct {
	TaskDigest   string               `json:"task_digest"`
	ResultDigest string               `json:"result_digest"`
	AgentID      string               `json:"agent_id"`
	AgentKeyID   string               `json:"agent_key_id,omitempty"`
	RequestID    string               `json:"request_id"`
	ConfirmedAt  time.Time            `json:"confirmed_at"`
	Result       protocol.ChunkResult `json:"result"`
	MAC          string               `json:"mac,omitempty"`
	Signature    string               `json:"signature,omitempty"`
}

// DigestTask binds every field of the typed, signed task, including its original
// capability, assignment signature, chunk metadata, URLs and avoidance hints.
func DigestTask(task protocol.ChunkTask) string {
	encoded, _ := json.Marshal(task)
	sum := sha256.Sum256(append([]byte(domain), encoded...))
	return hex.EncodeToString(sum[:])
}

// New creates a fresh acknowledgement while preserving the original result's
// timestamps, receipts, provenance, request ID, signatures and capability token.
// secret is the independently configured per-Agent heartbeat key, never the
// transfer secret. Ed-only identities need not also configure a heartbeat MAC.
func New(task protocol.ChunkTask, result protocol.ChunkResult, agentID, keyID string, private ed25519.PrivateKey, secret []byte) (DoneAck, error) {
	if len(private) != 0 && len(private) != ed25519.PrivateKeySize {
		return DoneAck{}, errors.New("invalid task-done signing key")
	}
	if len(private) == 0 && len(secret) == 0 {
		return DoneAck{}, errors.New("task-done requires an Agent identity or heartbeat key")
	}
	if len(private) != 0 && keyID == "" {
		return DoneAck{}, errors.New("task-done Agent signing key ID is required")
	}
	if err := checkResult(task, result, agentID); err != nil {
		return DoneAck{}, err
	}
	encodedResult, err := json.Marshal(result)
	if err != nil {
		return DoneAck{}, err
	}
	// Copy the result so an external caller cannot mutate signed nested receipt
	// or provenance objects after this function returns.
	var original protocol.ChunkResult
	if err := json.Unmarshal(encodedResult, &original); err != nil {
		return DoneAck{}, err
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return DoneAck{}, err
	}
	sum := sha256.Sum256(encodedResult)
	ack := DoneAck{TaskDigest: DigestTask(task), ResultDigest: hex.EncodeToString(sum[:]), AgentID: agentID, AgentKeyID: keyID, RequestID: base64.RawURLEncoding.EncodeToString(nonce), ConfirmedAt: time.Now().UTC(), Result: original}
	canonical, err := signedBytes(ack)
	if err != nil {
		return DoneAck{}, err
	}
	if len(secret) != 0 {
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write(canonical)
		ack.MAC = hex.EncodeToString(mac.Sum(nil))
	}
	if len(private) != 0 {
		ack.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(private, canonical))
	}
	if encoded, err := json.Marshal(ack); err != nil || len(encoded) > MaxEncodedBytes {
		return DoneAck{}, errors.New("task-done acknowledgement is too large")
	}
	return ack, nil
}

// Verify checks structure, independent authentication, freshness, and exact task
// and original-result bindings. The caller must resolve a currently authorized
// Agent public key and consume RequestID in its replay verifier only after this
// succeeds. A valid ack may clear only the matching old control reservation.
func Verify(ack DoneAck, task protocol.ChunkTask, secret []byte, public ed25519.PublicKey, now time.Time) error {
	if ack.AgentID == "" || len(ack.AgentID) > 256 || len(ack.AgentKeyID) > 256 || len(ack.TaskDigest) != 64 || len(ack.ResultDigest) != 64 || len(ack.RequestID) != 43 || len(ack.MAC) > 64 || len(ack.Signature) > 86 {
		return errors.New("task-done identity or digest fields are invalid")
	}
	if encoded, err := json.Marshal(ack); err != nil || len(encoded) > MaxEncodedBytes {
		return errors.New("task-done acknowledgement is too large")
	}
	nonce, err := base64.RawURLEncoding.Strict().DecodeString(ack.RequestID)
	if err != nil || len(nonce) != 32 || ack.ConfirmedAt.IsZero() || ack.ConfirmedAt.Before(now.Add(-MaxAge)) || ack.ConfirmedAt.After(now.Add(MaxAge)) {
		return errors.New("task-done nonce or confirmation time is invalid")
	}
	canonical, err := signedBytes(ack)
	if err != nil {
		return err
	}
	if len(public) != 0 {
		if len(public) != ed25519.PublicKeySize || ack.AgentKeyID == "" {
			return errors.New("task-done Agent public key is invalid")
		}
		signature, err := base64.RawStdEncoding.Strict().DecodeString(ack.Signature)
		if err != nil || !ed25519.Verify(public, canonical, signature) {
			return errors.New("task-done Agent signature is invalid")
		}
	} else if len(secret) == 0 {
		return errors.New("task-done authentication is not configured")
	}
	if len(secret) != 0 {
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write(canonical)
		actual, err := hex.DecodeString(ack.MAC)
		if err != nil || !hmac.Equal(actual, mac.Sum(nil)) {
			return errors.New("task-done heartbeat MAC is invalid")
		}
	}
	if ack.TaskDigest != DigestTask(task) {
		return errors.New("task-done does not match the exact signed task")
	}
	encodedResult, err := json.Marshal(ack.Result)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(encodedResult)
	if ack.ResultDigest != hex.EncodeToString(sum[:]) {
		return errors.New("task-done original result digest is invalid")
	}
	return checkResult(task, ack.Result, ack.AgentID)
}

func checkResult(task protocol.ChunkTask, result protocol.ChunkResult, agentID string) error {
	if agentID == "" || task.FileID == "" || task.SessionID == "" || task.Attempt <= 0 || task.Chunk.Index < 0 || (task.AgentHint != "" && task.AgentHint != agentID) || result.AgentID != agentID || result.FileID != task.FileID || result.SessionID != task.SessionID || result.ManifestID != task.ManifestID || result.ManifestDigest != task.ManifestDigest || result.ChunkIndex != task.Chunk.Index || result.Attempt != task.Attempt || result.CapabilityToken != task.CapabilityToken {
		return errors.New("task-done result identity does not match the task")
	}
	switch result.Status {
	case protocol.ResultAccepted, protocol.ResultCompleted, protocol.ResultRejected, protocol.ResultFailed:
	default:
		return fmt.Errorf("task-done result is not terminal: %q", result.Status)
	}
	if result.StartedAt.IsZero() || result.CompletedAt.IsZero() || result.CompletedAt.Before(result.StartedAt) {
		return errors.New("task-done original execution timestamps are invalid")
	}
	return nil
}

func signedBytes(ack DoneAck) ([]byte, error) {
	ack.MAC, ack.Signature = "", ""
	encoded, err := json.Marshal(ack)
	if err != nil {
		return nil, err
	}
	if len(encoded) > MaxEncodedBytes {
		return nil, errors.New("task-done acknowledgement is too large")
	}
	return append([]byte(domain), encoded...), nil
}
