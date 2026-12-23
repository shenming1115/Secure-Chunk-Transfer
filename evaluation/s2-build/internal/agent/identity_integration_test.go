package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/sender"
)

func TestStrictSignedAgentDeliveryClaim(t *testing.T) {
	secret := []byte("strict-agent-secret")
	source := t.TempDir() + "/source"
	_ = os.WriteFile(source, []byte("signed delivery"), 0o600)
	m, err := manifest.GenerateV3(context.Background(), source, 64, "strict-session", "1", "key", secret, manifest.GenerateOptions{VerificationMode: manifest.VerificationFullList})
	if err != nil {
		t.Fatal(err)
	}
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC()
	ring, _ := identity.New(identity.File{Version: 1, Keys: []identity.PublicKeyRecord{{KeyID: "agent-key", AgentID: "agent", PublicKey: base64.RawStdEncoding.EncodeToString(public), ActivatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Status: identity.KeyActive}}})
	ss, _ := sender.NewSecureServer(source, m, nil)
	defer ss.Close()
	sh := httptest.NewServer(ss.Handler())
	defer sh.Close()
	rs, err := receiver.NewStoreWithOptions(t.TempDir()+"/out", secret, receiver.StoreOptions{AgentPublicKeyring: ring, RequireAgentSignatures: true}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	rh := httptest.NewServer(rs.Handler())
	defer rh.Close()
	task := protocol.ChunkTask{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ManifestID: m.ManifestID, ManifestDigest: manifest.IdentityDigest(m), Attempt: 1, SenderURL: sh.URL, ReceiverURL: rh.URL, AgentHint: "agent", Chunk: m.Chunks[0]}
	task.AssignmentSignature = transfercrypto.SignAssignment(secret, transfercrypto.AssignmentAuthFields{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ChunkIndex: 0, Attempt: 1, AssignedAgent: "agent"})
	unsigned := NewWorker("agent", nil).ProcessTask(context.Background(), task)
	if unsigned.Status != protocol.ResultRejected || unsigned.ReceiverReason != string(protocol.RejectAgentIdentity) {
		t.Fatalf("unsigned strict delivery accepted: %+v", unsigned)
	}
	signed := NewWorker("agent", nil)
	signed.SetAgentIdentity("agent-key", private)
	result := signed.ProcessTask(context.Background(), task)
	if result.Status != protocol.ResultCompleted || !transfercrypto.VerifyAgentResultSignature(public, result) {
		t.Fatalf("signed Agent flow failed: %+v", result)
	}
}
