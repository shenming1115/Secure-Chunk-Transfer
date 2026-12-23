package scheduler

import (
	"errors"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/evidence"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"time"
)

const ProvenanceBuildRevision = "cp2-provenance1-20260924"

// ResultProvenance contains only verified attribution and bounded classifications,
// never payload IDs, capabilities, signatures, keys or arbitrary error strings.
type ResultProvenance struct {
	Classification       string `json:"classification"`
	AgentID              string `json:"agent_id,omitempty"`
	ResultAuthenticated  bool   `json:"result_authenticated"`
	AssignmentBound      bool   `json:"assignment_bound"`
	ContentAuthenticated bool   `json:"content_authenticated"`
}

func (s *State) applyProvenanceResult(r protocol.ChunkResult, m *manifest.Manifest, secret []byte, now time.Time) error {
	s.securityEvidenceAuthorized = false
	defer func() { s.securityEvidenceAuthorized = false }()
	s.LastResultProvenance = &ResultProvenance{Classification: "unknown"}
	reject := func(reason string) error {
		s.UnattributedResults++
		s.LastResultProvenance.Classification = reason
		s.LastResultProvenance.AgentID = ""
		return errors.New(reason)
	}
	// Authenticate before creating per-Agent or per-message retained state.
	if s.Policy == PolicyDualTrustProvenanceV2 {
		if err := s.ValidateEvidencePath(m, true); err != nil {
			return reject("unsupported_evidence_configuration")
		}
	}
	if m == nil || (s.Policy == PolicyDualTrustProvenance && m.FormatVersion >= 3) || m.FormatVersion > 4 {
		return reject("unsupported_provenance_manifest")
	}
	if s.EvidenceKeyring == nil || r.ProtocolVersion < 2 || len(r.AgentID) > 128 || r.RequestID == "" || len(r.RequestID) > 128 || r.CompletedAt.Before(now.Add(-2*time.Minute)) || r.CompletedAt.After(now.Add(30*time.Second)) {
		return reject("unknown_result_identity")
	}
	key, err := s.EvidenceKeyring.PublicKey(r.AgentID, r.AgentKeyID, now)
	if err != nil || !transfercrypto.VerifyAgentResultSignature(key, r) {
		return reject("unknown_result_signature")
	}
	s.LastResultProvenance.ResultAuthenticated = true
	c := s.Chunks[r.ChunkIndex]
	if m == nil || r.FileID != m.FileID || r.SessionID != m.SessionID || r.ManifestID != m.ManifestID || r.ManifestDigest != manifest.IdentityDigest(m) || c == nil || c.State != StateInProgress || c.Attempt != r.Attempt || c.AssignedAgent == "" || c.AssignedAgent != r.AgentID {
		return reject("unknown_active_assignment")
	}
	s.LastResultProvenance.AssignmentBound = true
	s.LastResultProvenance.AgentID = r.AgentID
	if r.Status == protocol.ResultFailed {
		s.LastResultProvenance.Classification = "authenticated_operational"
		r.Error = "authenticated_transport_failure"
		return s.applyLegacyResult(r, m, secret, now)
	}
	if r.Status != protocol.ResultCompleted && r.Status != protocol.ResultRejected {
		return reject("unknown_result_status")
	}
	if err := VerifyReceiptForResult(r, m, secret); err != nil {
		return reject("unknown_invalid_receipt")
	}
	receipt := r.Receipt
	sourceOK := receipt.ProtocolVersion == 3 && receipt.SourceAuthenticated && evidence.VerifyContentProof(s.EvidenceKeyring, receipt.ContentProof, m, r.AgentID, r.ChunkIndex, r.Attempt, receipt.ObservedPayloadHash, now) == nil
	expected := m.Chunks[r.ChunkIndex].PayloadHash
	if expected == "" {
		expected = m.Chunks[r.ChunkIndex].BLAKE3Hash
	}
	if s.Policy == PolicyDualTrustProvenanceV2 {
		if receipt.ProtocolVersion != 4 || receipt.DestinationID != s.Config.EvidenceDestination || s.ReceiverEvidenceKeyring == nil {
			return reject("unknown_receiver_identity")
		}
		receiverKey, keyErr := s.ReceiverEvidenceKeyring.PublicKey(receipt.DestinationID, receipt.ReceiverKeyID, now)
		if keyErr != nil || !transfercrypto.VerifyReceiverReceipt(receiverKey, *receipt) {
			return reject("unknown_receiver_signature")
		}
		var proofErr error
		expected, proofErr = evidence.VerifyBoundContent(s.EvidenceKeyring, receipt.ContentProof, m, r.AgentID, r.ChunkIndex, r.Attempt, receipt.ObservedPayloadHash, s.Config.EvidenceDestination, now)
		sourceOK = proofErr == nil && receipt.SourceAuthenticated
		if sourceOK && receipt.BLAKE3Hash != expected {
			return reject("unknown_receipt_content_binding")
		}
	}
	s.LastResultProvenance.ContentAuthenticated = sourceOK
	switch {
	case r.Status == protocol.ResultRejected && receipt.Reason == string(protocol.RejectWriteFailed):
		s.LastResultProvenance.Classification = "receiver_storage_failure"
		// The authenticated Receiver owns this storage failure. No Agent
		// content attribution is needed and no trust evidence is recorded.
		return s.applyLegacyResult(r, m, secret, now)
	case sourceOK && r.Status == protocol.ResultCompleted && receipt.ObservedPayloadHash == expected:
		s.LastResultProvenance.Classification = "authenticated_success"
		s.securityEvidenceAuthorized = true
	case sourceOK && r.Status == protocol.ResultRejected && receipt.Reason == string(protocol.RejectHashMismatch) && receipt.ObservedPayloadHash != expected:
		s.LastResultProvenance.Classification = "authenticated_integrity_failure"
		s.securityEvidenceAuthorized = true
	case r.Status == protocol.ResultCompleted:
		return reject("unknown_completion_source")
	default:
		s.LastResultProvenance.Classification = "unknown_rejection_source"
		s.LastResultProvenance.AgentID = ""
		s.UnattributedResults++
		// Reporting identity does not establish the rejected upload's source.
		stats := s.Agents[r.AgentID]
		if stats != nil && stats.ActiveAssignments > 0 {
			stats.ActiveAssignments--
		}
		c.LastReason = "unknown_rejection_source"
		s.retryOrFail(c, stats, now, "unknown_rejection_source")
		return nil
	}
	r.Error = ""
	return s.applyLegacyResult(r, m, secret, now)
}
