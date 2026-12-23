package main

import (
	"sort"

	transfermetrics "github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

// Called only by the existing owner loop. Reading these stored values performs
// no scheduler update, score calculation or evidence classification.
func emitTrustObservations(o multiReceiverOptions, state *scheduler.State) {
	if o.trustSnapshotInterval <= 0 || o.recorder == nil || state == nil {
		return
	}
	ids := make([]string, 0, len(state.Agents))
	for id := range state.Agents {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		a := state.Agents[id]
		_ = o.recorder.Emit(transfermetrics.Event{Type: "agent_trust_snapshot", SessionID: o.m.SessionID, AgentID: id, Status: string(a.AgentState), Metrics: map[string]any{
			"security_trust": a.SecurityTrust, "operational_reliability": a.OperationalReliability,
			"performance_score": a.PerformanceScore,
		}})
	}
}

func emitLaneObservation(o multiReceiverOptions, lane *receiverLane, wasPaused bool, emit func(*receiverLane, transfermetrics.Event)) {
	if o.trustSnapshotInterval <= 0 || lane.done() || lane.paused() == wasPaused {
		return
	}
	typeName, status, reason := "receiver_lane_resumed", "active", "status_probe_ok"
	if lane.paused() {
		typeName, status, reason = "receiver_lane_paused", "paused", "status_probe_failed"
	}
	emit(lane, transfermetrics.Event{Type: typeName, SessionID: o.m.SessionID, Status: status, Reason: reason})
}
