package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	transfermetrics "github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/reload"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

func testAgentRing(t *testing.T, now time.Time) (*identity.Keyring, ed25519.PrivateKey) {
	t.Helper()
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	ring, err := identity.New(identity.File{Version: 1, Keys: []identity.PublicKeyRecord{{KeyID: "key", AgentID: "agent", PublicKey: base64.RawStdEncoding.EncodeToString(public), ActivatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Status: identity.KeyActive}}})
	if err != nil {
		t.Fatal(err)
	}
	return ring, private
}

func TestLiveRevocationReloadReleasesInflightLeaseWithoutRestart(t *testing.T) {
	now := time.Now().UTC()
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	record := identity.PublicKeyRecord{KeyID: "key", AgentID: "agent", PublicKey: base64.RawStdEncoding.EncodeToString(public), ActivatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Status: identity.KeyActive}
	ring, err := identity.New(identity.File{Version: identity.KeyringVersion, Generation: 1, Keys: []identity.PublicKeyRecord{record}})
	if err != nil {
		t.Fatal(err)
	}
	state := scheduler.NewStateWithOptions(1, 3, time.Minute)
	state.RegisterHeartbeat(protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "agent", AgentKeyID: "key", Timestamp: now, Status: "healthy", Capacity: 1}, now)
	if _, ok := state.MarkPublishedTo(0, "agent", now); !ok {
		t.Fatal("failed to create in-flight lease")
	}
	record.Status = identity.KeyRevoked
	record.RevokedAt = now.Add(-time.Second)
	file := identity.File{Version: identity.KeyringVersion, Generation: 2, Keys: []identity.PublicKeyRecord{record}}
	b, _ := json.Marshal(file)
	path := t.TempDir() + "/agents.json"
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	recorder, err := transfermetrics.NewRecorderWithKey(t.TempDir()+"/audit.jsonl", []byte("audit-secret"))
	if err != nil {
		t.Fatal(err)
	}
	defer recorder.Close()
	applyAgentKeyringReload(reload.FileChange{Path: path, Digest: "candidate-digest", ObservedAt: now.Add(time.Second)}, ring, state, recorder)
	if !state.Agents["agent"].Revoked || state.Agents["agent"].Registered || state.Chunks[0].State != scheduler.StatePending || state.Chunks[0].AssignedAgent != "" {
		t.Fatalf("live revocation was not immediately enforced: %+v %+v", state.Agents["agent"], state.Chunks[0])
	}
	historic := protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "agent", AgentKeyID: "key", RequestID: "historic", Timestamp: now.Add(-2 * time.Second), Capacity: 1}
	historic.AgentSignature = transfercrypto.SignAgentHeartbeat(private, historic)
	if err := verifyAgentHeartbeatIdentity(ring, identity.NewReplayVerifier(time.Minute, 10), historic, true, now.Add(2*time.Second)); err != nil {
		t.Fatalf("historic pre-revocation signature was incorrectly invalidated: %v", err)
	}
	newMessage := historic
	newMessage.Timestamp = now.Add(2 * time.Second)
	newMessage.RequestID = "after-revocation"
	newMessage.AgentSignature = transfercrypto.SignAgentHeartbeat(private, newMessage)
	if err := verifyAgentHeartbeatIdentity(ring, identity.NewReplayVerifier(time.Minute, 10), newMessage, true, now.Add(2*time.Second)); err == nil {
		t.Fatal("post-revocation signature accepted")
	}
}

func TestStrictAgentIdentityValidTamperedReplayAndUnsigned(t *testing.T) {
	now := time.Now().UTC()
	ring, private := testAgentRing(t, now)
	replay := identity.NewReplayVerifier(time.Minute, 100)
	h := protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "agent", AgentKeyID: "key", RequestID: "heartbeat", Timestamp: now, Capacity: 1}
	h.AgentSignature = transfercrypto.SignAgentHeartbeat(private, h)
	if err := verifyAgentHeartbeatIdentity(ring, replay, h, true, now); err != nil {
		t.Fatal(err)
	}
	if err := verifyAgentHeartbeatIdentity(ring, replay, h, true, now); err != identity.ErrReplay {
		t.Fatal("heartbeat replay accepted")
	}
	tampered := h
	tampered.RequestID = "new"
	tampered.Capacity++
	if err := verifyAgentHeartbeatIdentity(ring, replay, tampered, true, now); err == nil {
		t.Fatal("tampered heartbeat accepted")
	}
	if err := verifyAgentHeartbeatIdentity(ring, replay, protocol.AgentHeartbeat{AgentID: "agent", Timestamp: now}, true, now); err == nil {
		t.Fatal("unsigned strict heartbeat accepted")
	}
	wrongAgent := h
	wrongAgent.AgentID = "other-agent"
	wrongAgent.RequestID = "wrong-agent"
	if err := verifyAgentHeartbeatIdentity(ring, replay, wrongAgent, true, now); err == nil {
		t.Fatal("cross-Agent heartbeat replay accepted")
	}
	wrongKey := h
	wrongKey.AgentKeyID = "unknown-key"
	wrongKey.RequestID = "wrong-key"
	if err := verifyAgentHeartbeatIdentity(ring, replay, wrongKey, true, now); err == nil {
		t.Fatal("unknown Agent key accepted")
	}
	m := &manifest.Manifest{ManifestID: "manifest", FileID: "file", SessionID: "session"}
	result := protocol.ChunkResult{ProtocolVersion: 2, AgentID: "agent", AgentKeyID: "key", RequestID: "result", CompletedAt: now, SessionID: m.SessionID, FileID: m.FileID, ManifestID: m.ManifestID, ManifestDigest: manifest.IdentityDigest(m)}
	result.AgentSignature = transfercrypto.SignAgentResult(private, result)
	if err := verifyAgentResultIdentity(ring, replay, result, m, true, now); err != nil {
		t.Fatal(err)
	}
	result.SessionID = "other"
	if err := verifyAgentResultIdentity(ring, replay, result, m, true, now); err == nil {
		t.Fatal("cross-session replay accepted")
	}
}

func TestConcurrentSignedHeartbeatVerification(t *testing.T) {
	now := time.Now().UTC()
	ring, private := testAgentRing(t, now)
	replay := identity.NewReplayVerifier(time.Minute, 200)
	errorsFound := make(chan error, 100)
	var workers sync.WaitGroup
	for i := 0; i < 100; i++ {
		workers.Add(1)
		go func(index int) {
			defer workers.Done()
			heartbeat := protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "agent", AgentKeyID: "key", RequestID: fmt.Sprintf("heartbeat-%d", index), Timestamp: now, Capacity: 2, AvailableSlots: 1}
			heartbeat.AgentSignature = transfercrypto.SignAgentHeartbeat(private, heartbeat)
			if err := verifyAgentHeartbeatIdentity(ring, replay, heartbeat, true, now); err != nil {
				errorsFound <- err
			}
		}(i)
	}
	workers.Wait()
	close(errorsFound)
	for err := range errorsFound {
		t.Fatalf("concurrent signed heartbeat verification failed: %v", err)
	}
}
