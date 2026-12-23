package scheduler

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"testing"
	"time"
)

func TestAuthenticatedReceiverStorageFailureDoesNotPenalizeAgent(t *testing.T) {
	for _, policy := range []Policy{PolicyVerificationDrivenFixed, PolicyDualTrustAdaptive, PolicyVerificationOnly, PolicyPerformanceOnly} {
		t.Run(string(policy), func(t *testing.T) {
			m := testSchedulerManifest()
			s := NewStateWithOptions(m.TotalChunks, 3, time.Second)
			s.Policy = policy
			now := time.Unix(100, 0)
			s.MarkPublishedTo(0, "agent-a", now)
			stats := s.Agents["agent-a"]
			security, operational := stats.SecurityTrust, stats.OperationalReliability
			r := protocol.ChunkResult{FileID: m.FileID, SessionID: m.SessionID, ChunkIndex: 0, Attempt: 1, AgentID: "agent-a", Status: protocol.ResultRejected, ReceiverStatus: string(protocol.ResultRejected), Receipt: signedReceipt(m, 0, 1, "agent-a", protocol.ResultRejected, string(protocol.RejectWriteFailed)), DurationMS: 1000}
			if err := s.ApplyVerifiedResult(r, m, []byte(schedulerTestSecret), now.Add(time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if stats.SecurityTrust != security || stats.OperationalReliability != operational || stats.ReliabilityPenalty != 0 || stats.SecurityObservations != 0 || stats.OperationalObservations != 0 || stats.ForecastObservations != 0 || stats.EWMALatencyMS != 0 || stats.Rejected != 0 || len(s.Chunks[0].AvoidAgents) != 0 {
				t.Fatalf("Receiver storage penalized Agent: %+v", stats)
			}
			if s.Chunks[0].State != StatePending || stats.ActiveAssignments != 0 {
				t.Fatal("storage failure did not safely release/requeue")
			}
		})
	}
}

func TestForgedStorageReasonCannotBypassReceiptVerification(t *testing.T) {
	m := testSchedulerManifest()
	s := adaptiveState(m.TotalChunks)
	now := time.Now()
	s.RegisterAgent("agent-a", "ready", now)
	s.MarkPublishedTo(0, "agent-a", now)
	r := protocol.ChunkResult{FileID: m.FileID, SessionID: m.SessionID, ChunkIndex: 0, Attempt: 1, AgentID: "agent-a", Status: protocol.ResultRejected, Receipt: signedReceipt(m, 0, 1, "agent-a", protocol.ResultRejected, string(protocol.RejectWriteFailed))}
	r.Receipt.Signature = "forged"
	if err := s.ApplyVerifiedResult(r, m, []byte(schedulerTestSecret), now); err == nil {
		t.Fatal("forged storage receipt accepted")
	}
	if s.Agents["agent-a"].InvalidReceipts != 1 || s.Agents["agent-a"].SecurityTrust >= 1 {
		t.Fatal("forged storage claim bypassed existing invalid-receipt policy")
	}
}

func TestProvenanceReceiverStorageFailureNeedsReceiverAuthentication(t *testing.T) {
	now := time.Now()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	rpub, rpriv, _ := ed25519.GenerateKey(rand.Reader)
	newRing := func(id, keyID string, key ed25519.PublicKey) *identity.Keyring {
		ring, err := identity.New(identity.File{Version: identity.KeyringVersion, Keys: []identity.PublicKeyRecord{{AgentID: id, KeyID: keyID, PublicKey: base64.RawStdEncoding.EncodeToString(key), ActivatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Status: identity.KeyActive}}})
		if err != nil {
			t.Fatal(err)
		}
		return ring
	}
	for _, valid := range []bool{true, false} {
		t.Run(map[bool]string{true: "authenticated", false: "forged_receiver"}[valid], func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.PolicyVersion = "dual-trust-v5-provenance2"
			cfg.RequireProvenance = true
			cfg.EnableAuthenticatedRepeatGate = true
			cfg.EvidenceDestination = "receiver"
			m := testSchedulerManifest()
			m.FormatVersion = 2
			s := NewStateWithConfig(m.TotalChunks, 3, time.Second, cfg)
			if err := s.SetPolicy(PolicyDualTrustProvenanceV2); err != nil {
				t.Fatal(err)
			}
			s.EvidenceKeyring = newRing("agent-a", "agent-key", pub)
			s.ReceiverEvidenceKeyring = newRing("receiver", "receiver-key", rpub)
			s.RegisterAgent("agent-a", "ready", now)
			s.MarkPublishedTo(0, "agent-a", now)
			receipt := signedReceipt(m, 0, 1, "agent-a", protocol.ResultRejected, string(protocol.RejectWriteFailed))
			receipt.ProtocolVersion = 4
			receipt.DestinationID = "receiver"
			receipt.ReceiverKeyID = "receiver-key"
			receipt.Signature = transfercrypto.SignReceipt([]byte(schedulerTestSecret), transfercrypto.ReceiptAuthFields{Version: 4, DestinationID: receipt.DestinationID, ReceiverKeyID: receipt.ReceiverKeyID, FileID: receipt.FileID, SessionID: receipt.SessionID, Index: receipt.ChunkIndex, Attempt: receipt.Attempt, AgentID: receipt.AgentID, Status: receipt.Status, Reason: receipt.Reason, Nonce: receipt.Nonce, Hash: receipt.BLAKE3Hash})
			receipt.ReceiverSignature = transfercrypto.SignReceiverReceipt(rpriv, *receipt)
			if !valid {
				receipt.ReceiverSignature = "forged"
			}
			r := protocol.ChunkResult{ProtocolVersion: 2, ManifestID: m.ManifestID, ManifestDigest: manifest.IdentityDigest(m), FileID: m.FileID, SessionID: m.SessionID, ChunkIndex: 0, Attempt: 1, AgentID: "agent-a", AgentKeyID: "agent-key", RequestID: "storage-result", CompletedAt: now, Status: protocol.ResultRejected, Receipt: receipt, DurationMS: 1000}
			r.AgentSignature = transfercrypto.SignAgentResult(priv, r)
			err := s.ApplyVerifiedResult(r, m, []byte(schedulerTestSecret), now)
			if valid && (err != nil || s.LastResultProvenance.Classification != "receiver_storage_failure" || s.Chunks[0].State != StatePending) {
				t.Fatalf("storage result: err=%v provenance=%+v state=%s", err, s.LastResultProvenance, s.Chunks[0].State)
			}
			if !valid && (err == nil || s.Chunks[0].State != StateInProgress) {
				t.Fatal("unverified Receiver storage claim accepted")
			}
			stats := s.Agents["agent-a"]
			if stats.SecurityTrust != 1 || stats.OperationalReliability != 1 || stats.SecurityObservations != 0 || stats.OperationalObservations != 0 || stats.ForecastObservations != 0 {
				t.Fatal("storage/unknown Receiver claim penalized Agent")
			}
		})
	}
}
