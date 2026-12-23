package taskack

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/protocol"
)

func ackFixture(t *testing.T) (protocol.ChunkTask, protocol.ChunkResult, ed25519.PublicKey, ed25519.PrivateKey, []byte) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	task := protocol.ChunkTask{FileID: "file", FileVersion: "1", SessionID: "session", ManifestID: "manifest", ManifestDigest: "full-manifest-digest", Attempt: 3, SenderURL: "http://sender", ReceiverURL: "http://receiver", AgentHint: "agent", AssignmentSignature: "original-assignment", CapabilityToken: "original-capability", Chunk: protocol.Chunk{Index: 2, Size: 5, Nonce: "original-nonce"}}
	started := time.Now().UTC().Add(-time.Hour)
	result := protocol.ChunkResult{FileID: task.FileID, SessionID: task.SessionID, ManifestID: task.ManifestID, ManifestDigest: task.ManifestDigest, AgentID: "agent", AgentKeyID: "key", ChunkIndex: 2, Attempt: 3, Status: protocol.ResultCompleted, StartedAt: started, CompletedAt: started.Add(time.Second), DurationMS: 1000, CapabilityToken: task.CapabilityToken, RequestID: "old-result-request", AgentSignature: "original-result-signature", Receipt: &protocol.Receipt{Signature: "original-receiver-signature", Nonce: "original-receiver-nonce", ContentProof: &protocol.AgentDeliveryClaim{RequestID: "original-proof-request", Signature: "original-proof-signature"}}}
	return task, result, public, private, []byte("independent-heartbeat-secret")
}

func TestHeartbeatCapabilityIsAuthenticatedAndLegacyRemainsValid(t *testing.T) {
	_, _, public, private, secret := ackFixture(t)
	legacy := protocol.AgentHeartbeat{AgentID: "agent", Timestamp: time.Now(), Capabilities: []string{"chunk-transfer"}}
	legacy.Signature = transfercrypto.SignHeartbeat(secret, legacy)
	legacy.AgentSignature = transfercrypto.SignAgentHeartbeat(private, legacy)
	if !transfercrypto.VerifyHeartbeat(secret, legacy) || !transfercrypto.VerifyAgentHeartbeatSignature(public, legacy) {
		t.Fatal("legacy heartbeat changed its signed canonical fields")
	}
	advertised := legacy
	advertised.Capabilities = append([]string(nil), legacy.Capabilities...)
	advertised.Capabilities = append(advertised.Capabilities, Capability)
	if transfercrypto.VerifyHeartbeat(secret, advertised) || transfercrypto.VerifyAgentHeartbeatSignature(public, advertised) {
		t.Fatal("unsigned capability advertisement was accepted")
	}
	advertised.Signature = transfercrypto.SignHeartbeat(secret, advertised)
	advertised.AgentSignature = transfercrypto.SignAgentHeartbeat(private, advertised)
	if !transfercrypto.VerifyHeartbeat(secret, advertised) || !transfercrypto.VerifyAgentHeartbeatSignature(public, advertised) {
		t.Fatal("authenticated capability advertisement was rejected")
	}
}

func TestFreshAckPreservesEntireOriginalResult(t *testing.T) {
	task, result, public, private, secret := ackFixture(t)
	original, _ := json.Marshal(result)
	first, err := New(task, result, "agent", "key", private, secret)
	if err != nil {
		t.Fatal(err)
	}
	second, err := New(task, result, "agent", "key", private, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(first, task, secret, public, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := Verify(second, task, secret, public, time.Now()); err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(first.Result)
	if string(encoded) != string(original) || first.RequestID == second.RequestID || first.ResultDigest != second.ResultDigest {
		t.Fatal("fresh transport acknowledgement changed historical evidence or reused a nonce")
	}
	result.Receipt.ContentProof.Signature = "mutated caller proof"
	if err := Verify(first, task, secret, public, time.Now()); err != nil {
		t.Fatalf("caller mutation changed signed ack: %v", err)
	}
	replay := identity.NewReplayVerifier(MaxAge, 100)
	if err := replay.ValidateTimestampAndNonce(first.AgentID, first.AgentKeyID, first.RequestID, first.TaskDigest, first.ConfirmedAt, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := replay.ValidateTimestampAndNonce(first.AgentID, first.AgentKeyID, first.RequestID, first.TaskDigest, first.ConfirmedAt, time.Now()); err != identity.ErrReplay {
		t.Fatal("the caller replay guard did not reject a repeated nonce")
	}
}

func TestAckRejectsTamperingWrongTaskAndStaleConfirmation(t *testing.T) {
	task, result, public, private, secret := ackFixture(t)
	ack, err := New(task, result, "agent", "key", private, secret)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(ack)
	for name, change := range map[string]func(*DoneAck){
		"task digest":        func(a *DoneAck) { a.TaskDigest = "wrong" },
		"result digest":      func(a *DoneAck) { a.ResultDigest = "wrong" },
		"old receipt":        func(a *DoneAck) { a.Result.Receipt.Signature = "changed" },
		"old capability":     func(a *DoneAck) { a.Result.CapabilityToken = "changed" },
		"old completed time": func(a *DoneAck) { a.Result.CompletedAt = time.Now() },
		"agent identity":     func(a *DoneAck) { a.AgentID = "other" },
		"nonce":              func(a *DoneAck) { a.RequestID = "short" },
		"stale":              func(a *DoneAck) { a.ConfirmedAt = time.Now().Add(-MaxAge - time.Second) },
		"future":             func(a *DoneAck) { a.ConfirmedAt = time.Now().Add(MaxAge + time.Second) },
		"signature":          func(a *DoneAck) { a.Signature = "invalid" },
		"MAC":                func(a *DoneAck) { a.MAC = "invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			var changed DoneAck
			_ = json.Unmarshal(encoded, &changed)
			change(&changed)
			if err := Verify(changed, task, secret, public, time.Now()); err == nil {
				t.Fatal("modified acknowledgement accepted")
			}
		})
	}
	for _, change := range []func(*protocol.ChunkTask){func(t *protocol.ChunkTask) { t.CapabilityToken = "new-capability" }, func(t *protocol.ChunkTask) { t.Chunk.Nonce = "new-nonce" }, func(t *protocol.ChunkTask) { t.Attempt++ }, func(t *protocol.ChunkTask) { t.ReceiverURL = "http://different-receiver" }} {
		changed := task
		change(&changed)
		if err := Verify(ack, changed, secret, public, time.Now()); err == nil {
			t.Fatal("different signed task accepted")
		}
	}
	wrongPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	if Verify(ack, task, secret, wrongPublic, time.Now()) == nil || Verify(ack, task, []byte("wrong-key"), public, time.Now()) == nil {
		t.Fatal("incorrect independent key accepted")
	}
}

func TestAckRequiresExplicitIndependentAuthentication(t *testing.T) {
	task, result, public, private, secret := ackFixture(t)
	if _, err := New(task, result, "agent", "", nil, nil); err == nil {
		t.Fatal("unsigned ack created")
	}
	edOnly, err := New(task, result, "agent", "key", private, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(edOnly, task, nil, public, time.Now()); err != nil {
		t.Fatal(err)
	}
	if Verify(edOnly, task, nil, nil, time.Now()) == nil {
		t.Fatal("Ed identity silently downgraded to unsigned")
	}
	legacy, err := New(task, result, "agent", "", nil, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(legacy, task, secret, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if Verify(legacy, task, secret, public, time.Now()) == nil {
		t.Fatal("legacy MAC substituted for required Ed signature")
	}
	result.Status = "in_progress"
	if _, err := New(task, result, "agent", "key", private, secret); err == nil {
		t.Fatal("active task acknowledged as stopped")
	}
}
