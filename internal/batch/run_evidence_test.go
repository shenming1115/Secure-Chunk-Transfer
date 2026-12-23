package batch

import (
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

func TestResultEvidenceRequiresVerifiedReceiverReceipt(t *testing.T) {
	f := newFixture(t, map[string]string{"one": "abcdefgh"})
	m, err := LoadFile(f.state, f.plan.Entries[0], f.secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		status  protocol.ChunkResultStatus
		forged  bool
		missing bool
		verdict string
		reason  string
	}{
		{"completed", protocol.ResultCompleted, false, false, "verified_completed", "none"},
		{"rejected", protocol.ResultRejected, false, false, "authenticated_rejected", "hash_mismatch"},
		{"forged_rejection", protocol.ResultRejected, true, false, "invalid", "none"},
		{"missing_receipt", protocol.ResultRejected, false, true, "missing", "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC()
			s := scheduler.NewStateWithConfig(m.TotalChunks, 3, time.Second, scheduler.DefaultConfig())
			if _, ok := s.MarkPublishedTo(0, "agent", now); !ok {
				t.Fatal("publication failed")
			}
			r := protocol.ChunkResult{FileID: m.FileID, SessionID: m.SessionID, ChunkIndex: 0, Attempt: 1, AgentID: "agent", Status: tc.status, Reason: "hash_mismatch"}
			receiptStatus := string(protocol.ResultAccepted)
			receiptReason := ""
			if tc.status == protocol.ResultRejected {
				receiptStatus = string(protocol.ResultRejected)
				receiptReason = string(protocol.RejectHashMismatch)
			}
			fields := transfercrypto.ReceiptAuthFields{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, Index: 0, Attempt: 1, AgentID: "agent", Status: receiptStatus, Reason: receiptReason, Nonce: m.Chunks[0].Nonce, Hash: m.Chunks[0].BLAKE3Hash}
			r.Receipt = &protocol.Receipt{FileID: fields.FileID, FileVersion: fields.FileVersion, SessionID: fields.SessionID, ChunkIndex: fields.Index, Attempt: fields.Attempt, AgentID: fields.AgentID, Status: fields.Status, Reason: fields.Reason, Nonce: fields.Nonce, BLAKE3Hash: fields.Hash, Signature: transfercrypto.SignReceipt(f.secret, fields)}
			if tc.forged {
				r.Receipt.Signature = "forged"
			}
			if tc.missing {
				r.Receipt = nil
			}
			applyErr := s.ApplyVerifiedResult(r, m, f.secret, now)
			ch := s.Chunks[0]
			verified := applyErr == nil && ch.State == scheduler.StateCompleted && ch.ReceiptVerified
			verdict, reason := resultReceiptVerdict(r, applyErr, verified)
			if verdict != tc.verdict || reason != tc.reason {
				t.Fatalf("evidence claimed unverified result: %s %s, apply error %v", verdict, reason, applyErr)
			}
		})
	}
}

func TestResultEvidenceRetainsOnlyBoundedProtocolCodes(t *testing.T) {
	if observedResultStatus(protocol.ChunkResultStatus("arbitrary-untrusted-text")) != "unknown" || observedReasonCode("arbitrary-untrusted-text") != "other" {
		t.Fatal("untrusted freeform result reached evidence")
	}
	if observedReasonCode(string(protocol.RejectWriteFailed)) != "write_failed" {
		t.Fatal("authenticated storage failure lost distinct code")
	}
	verdict, reason := resultReceiptVerdict(protocol.ChunkResult{Status: protocol.ResultRejected, Receipt: &protocol.Receipt{Reason: "hash_mismatch"}}, scheduler.ErrDuplicateResult, false)
	if verdict != "unknown" || reason != "none" {
		t.Fatal("duplicate claimed a newly verified rejection")
	}
}
