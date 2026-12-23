package agent

import (
	"context"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/sender"
)

func TestEncryptedErasureRootOnlyRecoveryAndResume(t *testing.T) {
	secret := []byte("erasure-integration-secret")
	key, _ := transfercrypto.GenerateDataKey()
	plaintext := []byte("final partial erasure group content")
	source := t.TempDir() + "/source.bin"
	output := t.TempDir() + "/output.bin"
	ledger := output + ".ledger"
	if err := os.WriteFile(source, plaintext, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := manifest.GenerateErasureV4(context.Background(), source, 16, "erasure-session", "1", "key", secret, key, manifest.VerificationMerkleRoot, erasure.Profile{DataShards: 4, ParityShards: 2})
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := t.TempDir() + "/manifest.json"
	if err := manifest.Save(manifestPath, m); err != nil {
		t.Fatal(err)
	}
	if _, err := manifest.Load(manifestPath); err != nil {
		t.Fatalf("v4 manifest load: %v", err)
	}
	ss, err := sender.NewSecureServer(source, m, key)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	sh := httptest.NewServer(ss.Handler())
	defer sh.Close()
	rs, err := receiver.NewStoreWithOptions(output, secret, receiver.StoreOptions{LedgerPath: ledger, DataKey: key, Retention: time.Hour}, m)
	if err != nil {
		t.Fatal(err)
	}
	rh := httptest.NewServer(rs.Handler())
	worker := NewWorker("agent", nil)
	selected := []int{0, 1, 2, 4}
	for position, index := range selected {
		task := protocol.ChunkTask{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ManifestID: m.ManifestID, ManifestDigest: manifest.IdentityDigest(m), Attempt: 1, SenderURL: sh.URL, ReceiverURL: rh.URL, AgentHint: "agent", Chunk: m.Chunks[index]}
		task.AssignmentSignature = transfercrypto.SignAssignment(secret, transfercrypto.AssignmentAuthFields{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ChunkIndex: index, Attempt: 1, AssignedAgent: "agent"})
		result := worker.ProcessTask(context.Background(), task)
		if result.Status != protocol.ResultCompleted {
			t.Fatalf("position=%d chunk=%d result=%+v", position, index, result)
		}
	}
	status, _ := rs.SessionStatus(m.SessionID)
	if !status.FinalFileVerified || status.Lifecycle != "completed" || len(status.VerifiedChunks) != 4 || len(status.SatisfiedChunks) != 6 || len(status.ErasureGroups) != 1 || !status.ErasureGroups[0].Reconstructed || status.ErasureGroups[0].VerifiedShards != 4 {
		t.Fatalf("unexpected erasure status: %+v", status)
	}
	rh.Close()
	if err := rs.Close(); err != nil {
		t.Fatal(err)
	}
	restored, err := receiver.NewStoreWithOptions(output, secret, receiver.StoreOptions{LedgerPath: ledger, DataKey: key, Retention: time.Hour}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	restoredStatus, _ := restored.SessionStatus(m.SessionID)
	if !restoredStatus.FinalFileVerified || restoredStatus.Lifecycle != "completed" || len(restoredStatus.VerifiedChunks) != 4 || len(restoredStatus.SatisfiedChunks) != 6 || len(restoredStatus.ErasureGroups) != 1 || !restoredStatus.ErasureGroups[0].Reconstructed || restoredStatus.ErasureGroups[0].VerifiedShards != 4 {
		t.Fatalf("resume lost verified shards: %+v", restoredStatus)
	}
	got, _ := os.ReadFile(output)
	if string(got) != string(plaintext) {
		t.Fatal("erasure reconstructed output mismatch")
	}
}

func TestErasureManifestCoexistsWithFullListAndRootOnly(t *testing.T) {
	source := t.TempDir() + "/source"
	_ = os.WriteFile(source, []byte("coexistence"), 0o600)
	key, _ := transfercrypto.GenerateDataKey()
	for _, mode := range []string{manifest.VerificationFullList, manifest.VerificationMerkleRoot} {
		m, err := manifest.GenerateErasureV4(context.Background(), source, 4, "s-"+mode, "1", "key", []byte("secret"), key, mode, erasure.Profile{DataShards: 2, ParityShards: 1})
		if err != nil {
			t.Fatal(err)
		}
		if mode == manifest.VerificationMerkleRoot && m.Chunks[0].PayloadHash != "" {
			t.Fatal("root-only erasure disclosed shard hash list")
		}
		if mode == manifest.VerificationFullList && m.Chunks[0].PayloadHash == "" {
			t.Fatal("full-list erasure omitted shard hash")
		}
	}
}
