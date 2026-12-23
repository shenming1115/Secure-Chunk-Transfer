package main

// Opt-in multi-receiver Coordinator optimisations ported from the S2 branch
// (6a04e04 -dispatch-saturation-break, e8e71b2 -checkpoint-min-interval) to the
// one-to-many loop in multi.go. Both are off by default; with defaults the loop
// behaves exactly as before. Neither changes internal/scheduler, verification
// or any fail-closed rule.
//
// The flags are registered here, not in main.go, so the frozen single-receiver
// loop is untouched; it does not read them.

import (
	"flag"
	"time"

	"github.com/capstone/secure-transfer/internal/scheduler"
)

var (
	multiCheckpointMinInterval   = flag.Duration("checkpoint-min-interval", 0, "multi-receiver (-receivers) only: write per-event lane checkpoints at most this often per lane; lane-terminal, lane-final and exit saves are always written (0 = every event; ignored by the single-receiver loop)")
	multiDispatchSaturationBreak = flag.Bool("dispatch-saturation-break", false, "multi-receiver (-receivers) only: end a publication pass once a wait shows every Agent excluded for an Agent-level reason (default off: evaluate every due chunk; ignored by the single-receiver loop)")
)

// applyMultiOptimizationFlags copies the command-line switches into the
// options; tests set the option fields directly.
func applyMultiOptimizationFlags(o *multiReceiverOptions) {
	if o.checkpointMinInterval == 0 {
		o.checkpointMinInterval = *multiCheckpointMinInterval
	}
	if !o.dispatchSaturationBreak {
		o.dispatchSaturationBreak = *multiDispatchSaturationBreak
	}
}

// Exclusions that hold for an Agent regardless of which chunk, or which lane,
// is being placed. Every lane's State shares one Agent ledger, Config, Policy
// and trusted inventory, so an Agent-level exclusion seen by one lane's
// selection holds for every lane at the same now. quarantined qualifies: the
// trace reports it only when the policy is not performance-only, exactly when
// SelectAgentForChunkWithAdmission skips a quarantined Agent for every chunk.
// Chunk-dependent exclusions (chunk_exceeds_capability for a smaller last
// chunk, requested_replica_unavailable, the diversity check
// trusted_inventory_missing) are deliberately absent, so they never end a pass.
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
// and waits change no capacity, so the remaining selections would wait too; the
// refreshQuarantine and decayPenalty they would repeat on the shared ledger are
// idempotent at the same now.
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

// saturationBreakObserved lets tests count how many selections a break saved.
var saturationBreakObserved func(skipped int)

// skipSaturatedLaneSelections replays what the formal pass would still do for
// the remaining items, minus the selection itself. Each lane has its own
// State.SelectionCount (it paces that lane's exploration), and the formal pass
// reaches a lane's selection only when the lane still admits publication;
// probe results drained between items can pause a lane mid-pass. So the
// remaining items keep their drainProbes and admission checks in order, and
// each item that would have reached SelectAgentForChunk advances its own
// lane's SelectionCount. Only each lane's State.LastDecisionTrace differs.
func skipSaturatedLaneSelections(o multiReceiverOptions, lanes []*receiverLane, rest []laneTask, drainProbes func()) {
	skipped := 0
	for _, item := range rest {
		drainProbes()
		if o.maxInFlight > 0 && activeLaneLeases(lanes) >= o.maxInFlight {
			break
		}
		if !lanePublicationAllowed(item.lane, o.maxInFlightPerLane) {
			continue
		}
		item.lane.State.SelectionCount++
		skipped++
	}
	if saturationBreakObserved != nil {
		saturationBreakObserved(skipped)
	}
}

// checkpointThrottle limits how often one lane's per-event checkpoint is
// written. At 1 GiB each save serializes the lane's whole State twice, MACs and
// fsyncs it; one save per assignment and result per lane dominated the
// Coordinator's CPU. Skipping a save only changes how far a crashed Coordinator
// can resume from (resume still reconciles each lane with its Receiver's signed
// snapshot); it never feeds back into scheduling.
type checkpointThrottle struct {
	interval time.Duration
	last     time.Time
}

func (t *checkpointThrottle) allow(now time.Time) bool {
	if t.interval <= 0 {
		return true
	}
	if !t.last.IsZero() && now.Sub(t.last) < t.interval {
		return false
	}
	t.last = now
	return true
}

// laneCheckpointer writes per-event lane checkpoints through one throttle per
// lane. A lane that has ended, or whose chunks are all terminal, is always
// saved, as are the lane-final and exit saves, which call save directly.
type laneCheckpointer struct {
	interval time.Duration
	total    int
	gates    map[*receiverLane]*checkpointThrottle
	save     func(*receiverLane)
}

func newLaneCheckpointer(interval time.Duration, total int, save func(*receiverLane)) *laneCheckpointer {
	return &laneCheckpointer{interval: interval, total: total, gates: map[*receiverLane]*checkpointThrottle{}, save: save}
}

func (c *laneCheckpointer) persist(lane *receiverLane, now time.Time) {
	gate := c.gates[lane]
	if gate == nil {
		gate = &checkpointThrottle{interval: c.interval}
		c.gates[lane] = gate
	}
	if lane.done() || lane.State.TerminalCount() == c.total || gate.allow(now) {
		c.save(lane)
	}
}
