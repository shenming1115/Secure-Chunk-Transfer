package preflight

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/taskack"
	"github.com/nats-io/nats.go"
)

const ProbeCapability = "preflight-routing-v1"
const ProvenanceV2Capability = "evidence-provenance-v2"

// EvidenceV0Capability declares the worker's actual legacy task evidence mode.
// Missing declarations from older binaries remain unconfirmed in preflight.
const EvidenceV0Capability = "task-evidence-protocol-v0"
const provenanceV2Capability = ProvenanceV2Capability
const probeLifetime = 2 * time.Minute

type ProbeRequest struct {
	Kind             string    `json:"kind"`
	Version          int       `json:"version"`
	BatchID          string    `json:"batch_id"`
	PlanDigest       string    `json:"plan_digest"`
	AgentID          string    `json:"agent_id"`
	CoordinatorID    string    `json:"coordinator_id,omitempty"`
	CoordinatorKeyID string    `json:"coordinator_key_id,omitempty"`
	Route            string    `json:"route"`
	Nonce            string    `json:"nonce"`
	IssuedAt         time.Time `json:"issued_at"`
	MAC              string    `json:"mac,omitempty"`
	Signature        string    `json:"signature,omitempty"`
}
type ProbeResponse struct {
	Kind          string    `json:"kind"`
	Version       int       `json:"version"`
	RequestDigest string    `json:"request_digest"`
	Nonce         string    `json:"nonce"`
	AgentID       string    `json:"agent_id"`
	AgentKeyID    string    `json:"agent_key_id,omitempty"`
	Route         string    `json:"route"`
	ConfirmedAt   time.Time `json:"confirmed_at"`
	MAC           string    `json:"mac,omitempty"`
	Signature     string    `json:"signature,omitempty"`
}

func canonical(domain string, v any) []byte {
	b, _ := json.Marshal(v)
	return append([]byte("secure-transfer/preflight/"+domain+"/v1\x00"), b...)
}
func macBytes(secret, b []byte) string {
	h := hmac.New(sha256.New, secret)
	_, _ = h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}
func validMAC(secret, b []byte, signature string) bool {
	if len(secret) == 0 {
		return false
	}
	decoded, err := hex.DecodeString(signature)
	expected, _ := hex.DecodeString(macBytes(secret, b))
	return err == nil && hmac.Equal(decoded, expected)
}
func signBytes(key ed25519.PrivateKey, b []byte) string {
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, b))
}
func verifyBytes(key ed25519.PublicKey, b []byte, s string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return len(key) == ed25519.PublicKeySize && err == nil && ed25519.Verify(key, b, decoded)
}
func nonce() (string, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b), err
}
func validNonce(s string) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32
}
func fresh(t, now time.Time) bool {
	return !t.IsZero() && !t.Before(now.Add(-probeLifetime)) && !t.After(now.Add(time.Second))
}
func requestValue(r ProbeRequest) ProbeRequest    { r.MAC = ""; r.Signature = ""; return r }
func responseValue(r ProbeResponse) ProbeResponse { r.MAC = ""; r.Signature = ""; return r }
func digestRequest(r ProbeRequest) string {
	sum := sha256.Sum256(canonical("request-digest", r))
	return hex.EncodeToString(sum[:])
}

func newProbe(batchID, digest, agentID, coordinatorID, keyID string, key ed25519.PrivateKey, secret []byte) (ProbeRequest, error) {
	if len(key) != 0 && len(key) != ed25519.PrivateKeySize {
		return ProbeRequest{}, errors.New("invalid probe signing key")
	}
	if len(key) == 0 && len(secret) == 0 {
		return ProbeRequest{}, errors.New("probe authorization unavailable")
	}
	n, err := nonce()
	if err != nil {
		return ProbeRequest{}, err
	}
	r := ProbeRequest{Kind: "preflight-request-v1", Version: Version, BatchID: batchID, PlanDigest: digest, AgentID: agentID, CoordinatorID: coordinatorID, CoordinatorKeyID: keyID, Route: protocol.TargetedTaskSubject(agentID), Nonce: n, IssuedAt: time.Now().UTC()}
	b := canonical("agent-request", requestValue(r))
	if len(secret) > 0 {
		r.MAC = macBytes(secret, b)
	}
	if len(key) > 0 {
		r.Signature = signBytes(key, b)
	}
	return r, nil
}

type AgentProbeOptions struct {
	AgentID, AgentKeyID, CoordinatorKeyringPath string
	PrivateKey                                  ed25519.PrivateKey
	HeartbeatKey                                []byte
}

// AgentProbeHandler recognizes the separate message kind before any worker,
// fault injection, deduplication, upload or trust-related task accounting. It
// never accepts an unconfigured authority and never uses the transfer secret.
type AgentProbeHandler struct {
	o               AgentProbeOptions
	replay          *identity.ReplayVerifier
	mu              sync.Mutex
	coordinatorKeys *identity.Keyring
}

func NewAgentProbeHandler(o AgentProbeOptions) *AgentProbeHandler {
	ring, _ := identity.Load(o.CoordinatorKeyringPath)
	return &AgentProbeHandler{o: o, replay: identity.NewReplayVerifier(probeLifetime, 4096), coordinatorKeys: ring}
}
func (h *AgentProbeHandler) Enabled() bool {
	return h != nil && (h.o.CoordinatorKeyringPath == "" && len(h.o.HeartbeatKey) > 0 || len(h.o.PrivateKey) == ed25519.PrivateKeySize && h.coordinatorKeys != nil)
}

func (h *AgentProbeHandler) currentCoordinatorKey(id, keyID string, now time.Time) (ed25519.PublicKey, error) {
	candidate, err := identity.Load(h.o.CoordinatorKeyringPath)
	if err != nil || candidate == nil {
		return nil, errors.New("probe current authority unavailable")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.coordinatorKeys == nil || h.coordinatorKeys.Replace(candidate) != nil {
		return nil, errors.New("probe current authority replacement rejected")
	}
	return h.coordinatorKeys.PublicKey(id, keyID, now)
}
func (h *AgentProbeHandler) Handle(nc *nats.Conn, msg *nats.Msg) bool {
	var kind struct {
		Kind string `json:"kind"`
	}
	if json.Unmarshal(msg.Data, &kind) != nil || kind.Kind != "preflight-request-v1" {
		return false
	}
	if len(msg.Data) > 65536 {
		return true
	}
	// Even rejected recognized probes cannot fall through to the data worker.
	var request ProbeRequest
	if !h.Enabled() || decodeStrict(msg.Data, &request) != nil {
		return true
	}
	now := time.Now().UTC()
	if request.Version != Version || request.AgentID != h.o.AgentID || request.Route != protocol.TargetedTaskSubject(h.o.AgentID) || msg.Subject != request.Route || len(request.BatchID) == 0 || len(request.BatchID) > 256 || len(request.PlanDigest) != 64 || !validNonce(request.Nonce) || !fresh(request.IssuedAt, now) {
		return true
	}
	b := canonical("agent-request", requestValue(request))
	keyID := "heartbeat-hmac"
	if h.o.CoordinatorKeyringPath != "" {
		pub, err := h.currentCoordinatorKey(request.CoordinatorID, request.CoordinatorKeyID, now)
		if err != nil || !verifyBytes(pub, b, request.Signature) {
			return true
		}
		keyID = request.CoordinatorKeyID
	} else if !validMAC(h.o.HeartbeatKey, b, request.MAC) {
		return true
	}
	if h.replay.ValidateTimestampAndNonce(request.AgentID, keyID, request.Nonce, request.PlanDigest, request.IssuedAt, now) != nil {
		return true
	}
	for _, route := range []string{protocol.SubjectChunkResults, taskack.Subject} {
		response := ProbeResponse{Kind: "preflight-response-v1", Version: Version, RequestDigest: digestRequest(request), Nonce: request.Nonce, AgentID: h.o.AgentID, AgentKeyID: h.o.AgentKeyID, Route: route, ConfirmedAt: time.Now().UTC()}
		b := canonical("agent-response", responseValue(response))
		if len(h.o.HeartbeatKey) > 0 {
			response.MAC = macBytes(h.o.HeartbeatKey, b)
		}
		if len(h.o.PrivateKey) == ed25519.PrivateKeySize {
			response.Signature = signBytes(h.o.PrivateKey, b)
		}
		data, _ := json.Marshal(response)
		_ = nc.Publish(route, data)
	}
	return true
}
func verifyResponse(r ProbeResponse, request ProbeRequest, route string, key ed25519.PublicKey, secret []byte, now time.Time) error {
	if r.Kind != "preflight-response-v1" || r.Version != Version || r.RequestDigest != digestRequest(request) || r.Nonce != request.Nonce || r.AgentID != request.AgentID || r.Route != route || !fresh(r.ConfirmedAt, now) || r.ConfirmedAt.Before(request.IssuedAt.Add(-time.Second)) || !validNonce(r.Nonce) || len(r.AgentKeyID) > 256 {
		return errors.New("probe response binding invalid")
	}
	b := canonical("agent-response", responseValue(r))
	if len(key) > 0 {
		if !verifyBytes(key, b, r.Signature) {
			return errors.New("probe response signature invalid")
		}
	} else if !validMAC(secret, b, r.MAC) {
		return errors.New("probe response MAC invalid")
	}
	return nil
}
func decodeStrict(data []byte, value any) error {
	if len(data) > 1<<20 {
		return errors.New("preflight message too large")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(value); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("preflight trailing JSON")
	}
	return nil
}

// IsProbeMessage lets ordinary consumers discard both control-plane kinds
// before task, result, fault-injection or security accounting.
func IsProbeMessage(data []byte) bool {
	var v struct {
		Kind string `json:"kind"`
	}
	return json.Unmarshal(data, &v) == nil && (v.Kind == "preflight-request-v1" || v.Kind == "preflight-response-v1")
}
