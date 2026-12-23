package batch

import (
	"errors"

	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

// These observations retain bounded protocol codes. Agent supplied text is not
// trusted evidence and must not place errors, credentials or paths into the UI.
func observedResultStatus(status protocol.ChunkResultStatus) string {
	switch status {
	case protocol.ResultAccepted, protocol.ResultCompleted, protocol.ResultRejected, protocol.ResultFailed:
		return string(status)
	default:
		return "unknown"
	}
}

func observedReasonCode(reason string) string {
	switch protocol.RejectionReason(reason) {
	case protocol.RejectInvalidHMAC, protocol.RejectUnknownSession, protocol.RejectReplayNonce,
		protocol.RejectHashMismatch, protocol.RejectWrongIndex, protocol.RejectWrongOffset,
		protocol.RejectWrongSize, protocol.RejectWrongFileVersion, protocol.RejectMalformed,
		protocol.RejectWriteFailed, protocol.RejectFinalHashMismatch, protocol.RejectAEADFailure,
		protocol.RejectMerkleProof, protocol.RejectManifestMismatch, protocol.RejectSessionExpired,
		protocol.RejectAgentIdentity, protocol.RejectCapability, protocol.RejectErasureReconstruction:
		return reason
	default:
		if reason == "" {
			return "none"
		}
		return "other"
	}
}

// ApplyVerifiedResult verifies the matching Receiver receipt on completed and
// rejected results. In provenance mode a verified rejection can still have an
// unknown source; the verdict does not attribute that upload to the Agent.
func resultReceiptVerdict(r protocol.ChunkResult, applyErr error, verifiedTransition bool) (string, string) {
	if r.Receipt == nil {
		return "missing", "none"
	}
	if errors.Is(applyErr, scheduler.ErrDuplicateResult) || errors.Is(applyErr, scheduler.ErrStaleResult) {
		return "unknown", "none"
	}
	if applyErr != nil {
		return "invalid", "none"
	}
	if r.Status == protocol.ResultCompleted && verifiedTransition {
		return "verified_completed", "none"
	}
	if r.Status == protocol.ResultRejected {
		return "authenticated_rejected", observedReasonCode(r.Receipt.Reason)
	}
	return "unknown", "none"
}

// Each value is elapsed time for the named operation, including any CPU, lock
// wait, encoding and storage work. It is not a measurement of disk time alone.
type runStorageTiming struct {
	ControlPulse         int64 `json:"control_pulse"`
	ControlReserve       int64 `json:"control_reserve"`
	PrepublishCheckpoint int64 `json:"prepublish_checkpoint"`
	ResultCheckpoint     int64 `json:"result_checkpoint"`
	HeartbeatCheckpoint  int64 `json:"heartbeat_checkpoint"`
	DoneAckRelease       int64 `json:"done_ack_release"`
	AuditEvent           int64 `json:"audit_event"`
}
