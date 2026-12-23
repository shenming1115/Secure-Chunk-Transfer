package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/capability"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/sender"
)

func TestStrictCapabilityEndToEndFetchDeliverAndResult(t *testing.T) {
	now := time.Now().UTC()
	secret := []byte("strict-capability-secret")
	source := t.TempDir() + "/source"
	if err := os.WriteFile(source, []byte("capability protected transfer"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := manifest.GenerateV3(context.Background(), source, 64, "capability-session", "1", "key", secret, manifest.GenerateOptions{VerificationMode: manifest.VerificationFullList})
	if err != nil {
		t.Fatal(err)
	}
	agentPublic, agentPrivate, _ := ed25519.GenerateKey(rand.Reader)
	issuerPublic, issuerPrivate, _ := ed25519.GenerateKey(rand.Reader)
	record := func(agent, key string, public ed25519.PublicKey) identity.PublicKeyRecord {
		return identity.PublicKeyRecord{KeyID: key, AgentID: agent, PublicKey: base64.RawStdEncoding.EncodeToString(public), ActivatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Status: identity.KeyActive}
	}
	agentRing, _ := identity.New(identity.File{Version: identity.KeyringVersion, Generation: 1, Keys: []identity.PublicKeyRecord{record("agent", "agent-key", agentPublic)}})
	issuerRing, _ := identity.New(identity.File{Version: identity.KeyringVersion, Generation: 1, Keys: []identity.PublicKeyRecord{record("coordinator", "issuer-key", issuerPublic)}})
	issuer := &capability.Issuer{IssuerID: "coordinator", KeyID: "issuer-key", PrivateKey: issuerPrivate, TTL: time.Minute}
	newVerifier := func() *capability.Verifier { return capability.NewVerifier(issuerRing, agentRing, 100) }
	ss, err := sender.NewSecureServerWithOptions(source, m, nil, sender.ServerOptions{CapabilityVerifier: newVerifier(), RequireCapabilities: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	sh := httptest.NewServer(ss.Handler())
	defer sh.Close()
	rs, err := receiver.NewStoreWithOptions(t.TempDir()+"/out", secret, receiver.StoreOptions{AgentPublicKeyring: agentRing, RequireAgentSignatures: true, CapabilityVerifier: newVerifier(), RequireCapabilities: true}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	rh := httptest.NewServer(rs.Handler())
	defer rh.Close()
	task := protocol.ChunkTask{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ManifestID: m.ManifestID, ManifestDigest: manifest.IdentityDigest(m), Attempt: 1, SenderURL: sh.URL, ReceiverURL: rh.URL, AgentHint: "agent", Chunk: m.Chunks[0]}
	task.AssignmentSignature = transfercrypto.SignAssignment(secret, transfercrypto.AssignmentAuthFields{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ChunkIndex: 0, Attempt: 1, AssignedAgent: "agent"})
	assignmentID := fmt.Sprintf("task:%s:%s:%d:%d", m.FileID, m.SessionID, 0, 1)
	task.CapabilityToken, err = issuer.Issue(capability.Context{AgentID: "agent", AgentKeyID: "agent-key", SessionID: m.SessionID, ManifestDigest: manifest.IdentityDigest(m), StorageProfile: manifest.StorageProfileReplicated, ChunkIndex: 0, AssignmentID: assignmentID, Attempt: 1}, []string{capability.OperationFetch, capability.OperationDeliver, capability.OperationPublishResult}, now)
	if err != nil {
		t.Fatal(err)
	}
	worker := NewWorker("agent", nil)
	worker.SetAgentIdentity("agent-key", agentPrivate)
	result := worker.ProcessTask(context.Background(), task)
	if result.Status != protocol.ResultCompleted {
		t.Fatalf("strict capability transfer failed: %+v", result)
	}
	expected := capability.Context{AgentID: "agent", AgentKeyID: "agent-key", SessionID: m.SessionID, ManifestDigest: manifest.IdentityDigest(m), StorageProfile: manifest.StorageProfileReplicated, ChunkIndex: 0, AssignmentID: assignmentID, Attempt: 1}
	resultVerifier := newVerifier()
	if _, err := resultVerifier.ValidateAt(result.CapabilityToken, expected, capability.OperationPublishResult, result.CompletedAt, time.Now().UTC(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := resultVerifier.ValidateAt(result.CapabilityToken, expected, capability.OperationPublishResult, result.CompletedAt, time.Now().UTC(), true); err == nil {
		t.Fatal("completed result capability replay accepted")
	}
}
