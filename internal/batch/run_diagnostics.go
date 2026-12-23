package batch

import (
	"time"

	"github.com/capstone/secure-transfer/internal/metrics"
)

// These records bracket actual Receiver confirmation calls. They contain no
// endpoint, credentials or raw error text, and never grant transfer authority.
func emitReceiverConfirmation(r *metrics.Recorder, batchID string, entry *Entry, stage, outcome string, started time.Time) error {
	event := metrics.Event{Type: "receiver_confirmation", SessionID: batchID, Status: outcome, Metrics: map[string]any{"confirmation_stage": stage}}
	if entry != nil {
		event.SessionID = entry.SessionID
		event.FileID = entry.FileID
		event.Metrics["task_id"] = entry.TaskID
	}
	if !started.IsZero() {
		event.DurationMS = time.Since(started).Milliseconds()
		event.Metrics["confirmation_duration_ms"] = event.DurationMS
	}
	return r.Emit(event)
}
