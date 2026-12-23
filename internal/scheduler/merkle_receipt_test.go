package scheduler

import (
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
)

func TestRootOnlyReceiptUsesTrustedReceiverSignatureWithoutManifestHashList(t *testing.T) {
	secret := []byte("receipt-secret")
	payloadHash := transfercrypto.BLAKE3Hex([]byte("ciphertext"))
	m := &manifest.Manifest{FormatVersion: 3, VerificationMode: manifest.VerificationMerkleRoot, FileID: "file", FileVersion: "1", SessionID: "session", FinalFileHash: transfercrypto.BLAKE3Hex(nil), Chunks: []protocol.Chunk{{Index: 0, Nonce: "nonce"}}}
	receipt := &protocol.Receipt{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ChunkIndex: 0, Attempt: 1, AgentID: "agent", Status: string(protocol.ResultAccepted), Nonce: "nonce", BLAKE3Hash: payloadHash}
	receipt.Signature = transfercrypto.SignReceipt(secret, transfercrypto.ReceiptAuthFields{FileID: receipt.FileID, FileVersion: receipt.FileVersion, SessionID: receipt.SessionID, Index: 0, Attempt: 1, AgentID: "agent", Status: receipt.Status, Nonce: receipt.Nonce, Hash: receipt.BLAKE3Hash})
	result := protocol.ChunkResult{FileID: m.FileID, SessionID: m.SessionID, ChunkIndex: 0, Attempt: 1, AgentID: "agent", Status: protocol.ResultCompleted, Receipt: receipt}
	if err := VerifyReceiptForResult(result, m, secret); err != nil {
		t.Fatalf("valid root-only receipt rejected: %v", err)
	}
	receipt.BLAKE3Hash = "not-a-digest"
	if err := VerifyReceiptForResult(result, m, secret); err == nil {
		t.Fatal("malformed root-only digest accepted")
	}
}

func TestCryptoV3RejectionsEnterSecurityTrustPath(t *testing.T) {
	for _, reason := range []protocol.RejectionReason{protocol.RejectAEADFailure, protocol.RejectMerkleProof, protocol.RejectManifestMismatch} {
		t.Run(string(reason), func(t *testing.T) {
			m := testSchedulerManifest()
			state := NewState(1)
			now := time.Now()
			state.RegisterAgent("agent", "ready", now)
			state.MarkPublishedTo(0, "agent", now)
			result := protocol.ChunkResult{FileID: m.FileID, SessionID: m.SessionID, ChunkIndex: 0, Attempt: 1, AgentID: "agent", Status: protocol.ResultRejected, Receipt: signedReceipt(m, 0, 1, "agent", protocol.ResultRejected, string(reason))}
			if err := state.ApplyVerifiedResult(result, m, []byte(schedulerTestSecret), now); err != nil {
				t.Fatal(err)
			}
			stats := state.Agents["agent"]
			if stats.SecurityObservations != 1 || stats.OperationalObservations != 0 {
				t.Fatalf("wrong evidence classification: %+v", stats)
			}
		})
	}
}
