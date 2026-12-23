package batch

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/qos"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

func isPreflightResponse(data []byte) bool {
	var envelope struct {
		Kind string `json:"kind"`
	}
	return json.Unmarshal(data, &envelope) == nil && envelope.Kind == "preflight-response-v1"
}

func compatibleEvidenceMode(capabilities []string, requireV2 bool) bool {
	hasV2, hasV0 := false, false
	for _, c := range capabilities {
		if c == "evidence-provenance-v2" {
			hasV2 = true
		}
		if c == "task-evidence-protocol-v0" {
			hasV0 = true
		}
	}
	// Missing older capability labels remain unknown and preserve their existing
	// runtime behavior. An explicit opposite mode is a configuration exclusion.
	return !(requireV2 && hasV0 || !requireV2 && hasV2)
}

type suppressedDecision struct {
	reason string
	at     time.Time
}
type decisionRecorder struct{ recent map[string]suppressedDecision }

// Coalesce repeated waits to one authenticated observation per file/reason
// every five seconds. The audit remains append-only; the browser holds 200.
func (d *decisionRecorder) suppressed(r *metrics.Recorder, f *fileRun, index int, now time.Time, reason string, trace scheduler.CausalDecisionTrace) error {
	if d.recent == nil {
		d.recent = map[string]suppressedDecision{}
	}
	if prior, ok := d.recent[f.Entry.TaskID]; ok && prior.reason == reason && now.Sub(prior.at) < 5*time.Second {
		return nil
	}
	if len(d.recent) >= 1024 {
		for k, v := range d.recent {
			if now.Sub(v.at) >= 5*time.Second {
				delete(d.recent, k)
			}
		}
		if len(d.recent) >= 1024 {
			return nil
		}
	}
	d.recent[f.Entry.TaskID] = suppressedDecision{reason, now}
	if trace.Timestamp.IsZero() {
		trace = scheduler.CausalDecisionTrace{CaptureVersion: 1, Timestamp: now, ChunkIndex: index, PolicyVersion: f.State.Config.PolicyVersion, ConfigDigest: f.State.Config.Digest(), SelectionCriterion: "admission", Reason: reason, Candidates: []scheduler.CandidateDecision{}}
	}
	return r.Emit(metrics.Event{Type: "scheduler_suppressed", Timestamp: now, SessionID: f.Manifest.SessionID, FileID: f.Manifest.FileID, ChunkIndex: index, Reason: reason, Metrics: map[string]any{"task_id": f.Entry.TaskID, "decision_reason": reason, "causal_trace": trace}})
}

// Feedback uses local permit-to-result duration. Only verified completion can
// increase a window; a bounded set of authenticated operational errors may
// reduce it. Protocol/configuration/storage/security failures stay separate.
func networkFailureKind(r protocol.ChunkResult, applyErr error, authenticated bool) qos.FailureKind {
	if r.ReceiverReason == string(protocol.RejectWriteFailed) || (r.Receipt != nil && r.Receipt.Reason == string(protocol.RejectWriteFailed)) {
		return qos.FailureStorage
	}
	if r.Status == protocol.ResultRejected || r.ReceiverReason != "" || applyErr != nil {
		return qos.FailureSecurity
	}
	// Only the caller's receipt-verified current assignment transition can mark
	// Sample.Verified. A verified legacy Receiver receipt need not have an Agent
	// result signature; unsigned failed messages still cannot attribute loss.
	if r.Status == protocol.ResultCompleted {
		return ""
	}
	if !authenticated || r.Status != protocol.ResultFailed {
		return qos.FailureUnavailable
	}
	errorText := strings.ToLower(r.Error)
	for _, marker := range []string{"missing receipt", "protocol", "provenance", "metadata", "representation", "invalid", "certificate", "tls", "unauthorized", "forbidden", "permission", "key"} {
		if strings.Contains(errorText, marker) {
			return qos.FailureUnavailable
		}
	}
	for _, marker := range []string{"timeout", "deadline exceeded", "connection refused", "connection reset", "unexpected eof", "network failure", "temporary network", "broken pipe"} {
		if strings.Contains(errorText, marker) {
			return qos.FailureTransport
		}
	}
	return qos.FailureUnavailable
}

func acceptedCapacityHeartbeat(id string, secure, controlled, required bool, keys map[string][]byte, seen map[string]time.Time) (time.Time, bool) {
	at, accepted := seen[id]
	return at, accepted && (secure || controlled || required && len(keys[id]) > 0)
}
