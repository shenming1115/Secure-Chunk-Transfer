package agent

import (
	"context"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/sender"
)

func TestEncryptedMerkleTransferAndDurableRestart(t *testing.T) {
	secret := []byte("integration-auth-secret-that-is-not-logged")
	key, _ := transfercrypto.GenerateDataKey()
	plain := []byte("plaintext that must never pass through the replica agent")
	source := t.TempDir() + "/source.bin"
	output := t.TempDir() + "/output.bin"
	ledger := output + ".ledger"
	if err := os.WriteFile(source, plain, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := manifest.GenerateV3(context.Background(), source, 1024, "session-a", "1", "key-a", secret, manifest.GenerateOptions{VerificationMode: manifest.VerificationMerkleRoot, DataKey: key})
	if err != nil {
		t.Fatal(err)
	}
	senderStore, err := sender.NewSecureServer(source, m, key)
	if err != nil {
		t.Fatal(err)
	}
	defer senderStore.Close()
	senderHTTP := httptest.NewServer(senderStore.Handler())
	defer senderHTTP.Close()
	receiverStore, err := receiver.NewStoreWithOptions(output, secret, receiver.StoreOptions{LedgerPath: ledger, DataKey: key, Retention: time.Hour}, m)
	if err != nil {
		t.Fatal(err)
	}
	receiverHTTP := httptest.NewServer(receiverStore.Handler())
	task := protocol.ChunkTask{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, Attempt: 1, SenderURL: senderHTTP.URL, ReceiverURL: receiverHTTP.URL, AgentHint: "agent-a", Chunk: m.Chunks[0]}
	task.AssignmentSignature = transfercrypto.SignAssignment(secret, transfercrypto.AssignmentAuthFields{FileID: task.FileID, FileVersion: task.FileVersion, SessionID: task.SessionID, ChunkIndex: 0, Attempt: 1, AssignedAgent: "agent-a"})
	result := NewWorker("agent-a", nil).ProcessTask(context.Background(), task)
	if result.Status != protocol.ResultCompleted {
		t.Fatalf("transfer failed: %+v", result)
	}
	receiverHTTP.Close()
	if err := receiverStore.Close(); err != nil {
		t.Fatal(err)
	}
	restored, err := receiver.NewStoreWithOptions(output, secret, receiver.StoreOptions{LedgerPath: ledger, DataKey: key, Retention: time.Hour}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	status, ok := restored.SessionStatus(m.SessionID)
	if !ok || !status.FinalFileVerified || len(status.VerifiedChunks) != 1 || status.ManifestDigest != manifest.IdentityDigest(m) {
		t.Fatalf("invalid restored status: %+v", status)
	}
	got, _ := os.ReadFile(output)
	if string(got) != string(plain) {
		t.Fatal("receiver output is not plaintext-identical")
	}
}

func TestEncryptedTransferWrongReceiverKeyRejected(t *testing.T) {
	secret := []byte("integration-auth-secret")
	key, _ := transfercrypto.GenerateDataKey()
	wrong, _ := transfercrypto.GenerateDataKey()
	source := t.TempDir() + "/source.bin"
	_ = os.WriteFile(source, []byte("classified"), 0o600)
	m, _ := manifest.GenerateV3(context.Background(), source, 64, "session-b", "1", "key-a", secret, manifest.GenerateOptions{VerificationMode: manifest.VerificationFullList, DataKey: key})
	ss, _ := sender.NewSecureServer(source, m, key)
	defer ss.Close()
	sh := httptest.NewServer(ss.Handler())
	defer sh.Close()
	rs, _ := receiver.NewStoreWithOptions(t.TempDir()+"/out", secret, receiver.StoreOptions{DataKey: wrong}, m)
	defer rs.Close()
	rh := httptest.NewServer(rs.Handler())
	defer rh.Close()
	task := protocol.ChunkTask{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, Attempt: 1, SenderURL: sh.URL, ReceiverURL: rh.URL, AgentHint: "agent-a", Chunk: m.Chunks[0]}
	task.AssignmentSignature = transfercrypto.SignAssignment(secret, transfercrypto.AssignmentAuthFields{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ChunkIndex: 0, Attempt: 1, AssignedAgent: "agent-a"})
	result := NewWorker("agent-a", nil).ProcessTask(context.Background(), task)
	if result.Status != protocol.ResultRejected || result.ReceiverReason != string(protocol.RejectAEADFailure) {
		t.Fatalf("wrong key not rejected through trust path: %+v", result)
	}
}
