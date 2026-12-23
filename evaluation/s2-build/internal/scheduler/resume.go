package scheduler

import (
	"errors"
	"fmt"
	"time"
)

// ReconcileReceiverSnapshot treats an authenticated, manifest-bound Receiver
// bitmap as the authoritative durable state during startup recovery. Historical
// receipt provenance remains intact only where the Receiver still attests bytes.
// The caller must authenticate the complete status before calling this method.
func (s *State) ReconcileReceiverSnapshot(indices []int, now time.Time) error {
	seen := make(map[int]bool, len(indices))
	for index, chunk := range s.Chunks {
		if index < 0 || index >= len(s.Chunks) || chunk == nil || chunk.Index != index {
			return fmt.Errorf("invalid checkpoint chunk record %d", index)
		}
	}
	// Validate the entire bitmap first: malformed input cannot partially reset
	// a previous completion or consume/release an Agent reservation.
	for _, index := range indices {
		if chunk, ok := s.Chunks[index]; !ok || chunk == nil || seen[index] {
			return fmt.Errorf("invalid verified chunk index %d", index)
		}
		seen[index] = true
	}
	for index, chunk := range s.Chunks {
		if chunk.State == StateInProgress && chunk.AssignedAgent != "" {
			if stats := s.Agents[chunk.AssignedAgent]; stats != nil && stats.ActiveAssignments > 0 {
				stats.ActiveAssignments--
			}
		}
		chunk.LeaseDeadline = time.Time{}
		if !seen[index] {
			chunk.State = StatePending
			chunk.AssignedAgent = ""
			chunk.AssignedDomain = ""
			chunk.ReceiptVerified = false
			chunk.CompletedAt = time.Time{}
			chunk.ReconstructedFrom = nil
			chunk.DurationMS = 0
			chunk.LastReason = "receiver_snapshot_missing"
			continue
		}
		provenanceValid := chunk.State == StateCompleted && chunk.ReceiptVerified
		if source := chunk.ReconstructedFrom; source != nil && !seen[*source] {
			provenanceValid = false
		}
		if !provenanceValid {
			chunk.AssignedAgent = ""
			chunk.AssignedDomain = ""
			chunk.LastReason = "receiver_attested_recovery"
			chunk.LastError = ""
			chunk.CompletedAt = now
			chunk.ReconstructedFrom = nil
			chunk.DurationMS = 0
		}
		chunk.State = StateCompleted
		chunk.ReceiptVerified = true
	}
	// The caller may set this only from a consistent, authenticated final-file
	// status. A saved success cannot survive missing/corrupt Receiver bytes.
	s.FinalFileVerified = false
	return nil
}

// GrantResumeAttempts adds a fresh bounded retry budget while keeping every
// persisted attempt number monotonic. A failed old attempt is never reused.
func (s *State) GrantResumeAttempts(extra int) error {
	if extra < 1 {
		return errors.New("resume retry budget must be positive")
	}
	maximum := 0
	for _, chunk := range s.Chunks {
		if chunk == nil || chunk.Attempt < 0 {
			return errors.New("invalid persisted chunk attempt")
		}
		if chunk.Attempt > maximum {
			maximum = chunk.Attempt
		}
	}
	if maximum > int(^uint(0)>>1)-extra {
		return errors.New("resume retry budget overflows attempt counter")
	}
	s.MaxAttempts = maximum + extra
	return nil
}
