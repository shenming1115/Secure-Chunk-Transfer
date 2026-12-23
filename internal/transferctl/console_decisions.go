package transferctl

import (
	"github.com/capstone/secure-transfer/internal/scheduler"
	"math"
	"sort"
)

const maxConsoleDecisions, maxConsoleCandidates = 200, 256

func finiteMetric(value float64, known bool) *float64 {
	if !known || math.IsNaN(value) || math.IsInf(value, 0) {
		return nil
	}
	v := value
	return &v
}
func decisionCode(value string) string {
	switch value {
	case "healthy_registered", "healthy_registered_avoiding_prior_failure", "fallback_no_healthy_agent", "shared_queue_no_registered_agent", "diversity_preferred", "diversity_preferred_degraded", "diversity_relaxed_domain_limit", "diversity_constraint_wait", "trusted_key_revoked", "not_registered", "heartbeat_expired", "operational_cooldown", "quarantined", "trusted_inventory_missing", "chunk_exceeds_capability", "requested_replica_unavailable", "advertised_slots_exhausted", "capacity_exhausted", "probation_inflight_limit", "prior_failure_for_chunk", "diversity_constraint", "adaptive_window", "adaptive_unavailable", "agent_evidence_mode_incompatible", "admission_denied", "global_window", "task_window", "control_denied", "fallback_suppressed", "paused", "scheduler_wait":
		return value
	}
	if value == "" {
		return ""
	}
	return "unknown"
}
func consoleDecision(e EventView) (ConsoleDecision, bool) {
	if e.Decision == nil || e.Decision.CaptureVersion != 1 {
		return ConsoleDecision{}, false
	}
	if e.Type != "task_published" && e.Type != "scheduler_suppressed" {
		return ConsoleDecision{}, false
	}
	t := e.Decision
	d := ConsoleDecision{Timestamp: e.Timestamp, TaskID: e.TaskID, ChunkIndex: e.ChunkIndex, Attempt: e.Attempt, Outcome: "suppressed", SelectedAgent: consoleID(t.SelectedAgent), Reason: decisionCode(t.Reason), Criterion: "unknown", PolicyVersion: safeIdentifier(t.PolicyVersion), ConfigDigest: consoleID(t.ConfigDigest), SharedNetworkDegraded: t.SharedNetworkDegraded, Candidates: []ConsoleCandidate{}, CandidateCount: len(t.Candidates)}
	if e.Type == "task_published" {
		d.Outcome = "published"
	}
	if reason, ok := e.Details["decision_reason"].(string); ok {
		d.Reason = decisionCode(reason)
	}
	switch t.SelectionCriterion {
	case "score", "round-robin", "least_assigned_exploration", "admission":
		d.Criterion = t.SelectionCriterion
	}
	ordered := append([]scheduler.CandidateDecision(nil), t.Candidates...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].Rank == 0 || ordered[j].Rank == 0 {
			if ordered[i].Rank != ordered[j].Rank {
				return ordered[i].Rank > 0
			}
		} else if ordered[i].Rank != ordered[j].Rank {
			return ordered[i].Rank < ordered[j].Rank
		}
		return ordered[i].AgentID < ordered[j].AgentID
	})
	for _, c := range ordered {
		if len(d.Candidates) == maxConsoleCandidates {
			break
		}
		pool := "excluded"
		if c.SelectionPool == "healthy" || c.SelectionPool == "fallback" {
			pool = c.SelectionPool
		}
		d.Candidates = append(d.Candidates, ConsoleCandidate{AgentID: consoleID(c.AgentID), Rank: c.Rank, Eligible: c.Eligible, Selected: c.AgentID == t.SelectedAgent, Pool: pool, Exclusion: decisionCode(c.Exclusion), State: consoleState(string(c.State)), Score: finiteMetric(c.FinalScore, true), SecurityTrust: finiteMetric(c.SecurityTrust, true), OperationalReliability: finiteMetric(c.OperationalReliability, true), SecurityObservations: c.SecurityObservations, OperationalObservations: c.OperationalObservations, VerifiedSamples: c.VerifiedSamples, VerifiedBytes: c.VerifiedBytes, ReportedTotalOperationDurationMS: c.ReportedTotalOperationDurationMS, VerifiedThroughputSource: "verified_representation_bytes_over_agent_reported_total_operation_duration", VerifiedThroughputMbps: finiteMetric(c.MeasuredThroughputMbps, c.VerifiedSamples > 0 && c.MeasuredThroughputMbps > 0), OperationEWMAThroughputMbps: finiteMetric(c.EWMAThroughputMbps, c.EWMAThroughputMbps > 0), OperationEWMALatencyMS: finiteMetric(c.EWMALatencyMS, c.EWMALatencyMS > 0), PredictionFactor: finiteMetric(c.PredictionFactor, c.Forecast.Observations > 0 && !c.Forecast.Warmup), PredictionWarmup: c.Forecast.Warmup, InFlight: c.InFlight, Capacity: c.Capacity, AvailableSlots: c.AvailableSlots})
	}
	return d, true
}
func safeIdentifier(s string) string {
	if len(s) == 0 || len(s) > 80 {
		return "unknown"
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return "unknown"
		}
	}
	return s
}

func consoleID(s string) string {
	if s == "" {
		return ""
	}
	return safeIdentifier(ShortID(s))
}
