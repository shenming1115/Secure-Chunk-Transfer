package main

import (
	"time"

	"github.com/capstone/secure-transfer/internal/scheduler"
)

// publicationDecision is publishTask's targeting decision, shared with the S2
// equivalence tests: the selected target, and whether strict targeting makes
// this chunk wait instead of being published.
func publicationDecision(state *scheduler.State, chunkIndex int, now time.Time, heartbeatTTL time.Duration, mode string, strictTargeting bool) (target, reason string, targeted, wait bool) {
	target, reason, targeted = selectPublicationTarget(state, chunkIndex, now, heartbeatTTL, mode)
	wait = strictTargeting && modeUsesTargeting(mode) && (!targeted || reason == "fallback_no_healthy_agent")
	return target, reason, targeted, wait
}

// Exclusions that hold for an Agent regardless of which chunk is being placed.
// quarantined qualifies: the trace reports it only when the policy is not
// performance-only, exactly when SelectAgentForChunkWithAdmission skips a
// quarantined Agent for every chunk. Chunk-dependent exclusions
// (chunk_exceeds_capability for a smaller last chunk,
// requested_replica_unavailable, the diversity check trusted_inventory_missing)
// are deliberately absent, so they never end a pass early.
var agentLevelExclusions = map[string]bool{
	"trusted_key_revoked":        true,
	"not_registered":             true,
	"heartbeat_expired":          true,
	"operational_cooldown":       true,
	"quarantined":                true,
	"advertised_slots_exhausted": true,
	"capacity_exhausted":         true,
	"probation_inflight_limit":   true,
}

// dispatchSaturated reports, right after a chunk had to wait, whether no other
// due chunk in this pass can be placed either: the selection's trace shows
// every Agent excluded for an Agent-level reason. Within one pass now is fixed
// and waiting changes no capacity, so the remaining selections would wait too;
// the refreshQuarantine and decayPenalty they would repeat are idempotent at the
// same now. Each skipped selection would also have advanced
// state.SelectionCount, which paces exploration; skipSaturatedSelections
// reproduces that, so skipping changes only state.LastDecisionTrace.
//
// S2 -dispatch-saturation-break only: the formal build evaluated every due
// chunk on every pass, an O(remaining chunks) cost per Coordinator event.
func dispatchSaturated(state *scheduler.State) bool {
	return dispatchSaturatedTrace(state.LastDecisionTrace)
}

func dispatchSaturatedTrace(trace scheduler.CausalDecisionTrace) bool {
	for _, candidate := range trace.Candidates {
		if candidate.Eligible || !agentLevelExclusions[candidate.Exclusion] {
			return false
		}
	}
	return true
}

// skipSaturatedSelections accounts for the selections a saturation break skips.
// SelectAgentForChunkWithAdmission increments SelectionCount once per call for
// every known chunk, waits included, and the formal loop reaches the selection
// for every remaining due chunk once the in-flight limit has not stopped it
// (waits do not change leases). Exploration is paced by this counter.
func skipSaturatedSelections(state *scheduler.State, skipped int) {
	state.SelectionCount += skipped
}
