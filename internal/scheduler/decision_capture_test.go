package scheduler

import (
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
)

func decisionState(t *testing.T) (*State, time.Time) {
	t.Helper()
	now := time.Now().UTC()
	cfg := DefaultConfig()
	cfg.EnableExploration = false
	s := NewStateWithConfig(1, 3, time.Second, cfg)
	for _, id := range []string{"a", "b", "c"} {
		s.RegisterHeartbeat(protocol.AgentHeartbeat{AgentID: id, Timestamp: now, Capacity: 2, AvailableSlots: 2}, now)
	}
	return s, now
}

func candidateFor(t *testing.T, s *State, id string) CandidateDecision {
	t.Helper()
	for _, c := range s.LastDecisionTrace.Candidates {
		if c.AgentID == id {
			return c
		}
	}
	t.Fatalf("missing candidate %s", id)
	return CandidateDecision{}
}

func TestActualCaptureRefreshCooldownAdmissionAndMeasurements(t *testing.T) {
	s, now := decisionState(t)
	s.Agents["a"].Quarantined = true
	s.Agents["a"].QuarantinedUntil = now.Add(-time.Second)
	s.Agents["a"].AgentState = AgentQuarantined
	s.Agents["a"].Completed, s.Agents["a"].VerifiedBytes = 2, 8192
	s.Agents["a"].VerifiedThroughput, s.Agents["a"].EWMAThroughput, s.Agents["a"].EWMALatencyMS = 4, 3, 11
	s.Agents["b"].OperationalCooldownUntil = now.Add(time.Second)
	selected, _, ok := s.SelectAgentForChunkWithAdmission(0, 64, now, time.Second, func(id string) string {
		if id == "c" {
			return "adaptive_window"
		}
		return ""
	})
	if !ok || selected != "a" {
		t.Fatalf("selection = %s %v", selected, ok)
	}
	a, b, c := candidateFor(t, s, "a"), candidateFor(t, s, "b"), candidateFor(t, s, "c")
	if !a.Eligible || a.State == AgentQuarantined || a.Rank != 1 || a.VerifiedSamples != 2 || a.MeasuredThroughputMbps != 4 || a.EWMALatencyMS != 11 {
		t.Fatalf("a capture = %+v", a)
	}
	if b.Eligible || b.Exclusion != "operational_cooldown" || c.Eligible || c.Exclusion != "adaptive_window" {
		t.Fatalf("exclusions = %+v %+v", b, c)
	}
	if s.LastDecisionTrace.CaptureVersion != 1 {
		t.Fatal("missing actual capture version")
	}
}

func TestActualCaptureFallbackAndPerformanceOnly(t *testing.T) {
	s, now := decisionState(t)
	for id := range s.Agents {
		s.Chunks[0].AvoidAgents[id] = struct{}{}
	}
	selected, reason, ok := s.SelectAgentForChunk(0, 64, now, time.Second)
	if !ok || reason != "fallback_no_healthy_agent" || candidateFor(t, s, selected).SelectionPool != "fallback" {
		t.Fatalf("fallback = %s %s %v", selected, reason, ok)
	}
	s.Policy = PolicyPerformanceOnly
	s.Agents["a"].Quarantined, s.Agents["a"].AgentState = true, AgentQuarantined
	s.Agents["a"].QuarantinedUntil = now.Add(time.Hour)
	selected, _, ok = s.SelectAgentForChunk(0, 64, now, time.Second)
	if !ok || !candidateFor(t, s, "a").Eligible || candidateFor(t, s, selected).SelectionPool != "healthy" {
		t.Fatal("capture contradicts performance-only baseline")
	}
}

func TestRoundRobinRotatesOnlyActualEligiblePool(t *testing.T) {
	s, now := decisionState(t)
	s.Config.SelectionStrategy = "round-robin"
	for _, expected := range []string{"a", "b", "c", "a"} {
		got, _, ok := s.SelectAgentForChunk(0, 64, now, time.Second)
		if !ok || got != expected || candidateFor(t, s, got).Rank != 1 || s.LastDecisionTrace.SelectionCriterion != "round-robin" {
			t.Fatalf("got %s expected %s", got, expected)
		}
	}
	s.Agents["b"].Revoked = true
	got, _, _ := s.SelectAgentForChunk(0, 64, now, time.Second)
	if got != "c" || candidateFor(t, s, "b").Eligible {
		t.Fatal("round robin bypassed revoked boundary")
	}
}

func TestExplorationCaptureUsesActualAssignedOrder(t *testing.T) {
	s, now := decisionState(t)
	s.Config.EnableExploration, s.Config.ExplorationEvery = true, 1
	s.Agents["a"].Assigned, s.Agents["b"].Assigned, s.Agents["c"].Assigned = 10, 5, 1
	got, _, _ := s.SelectAgentForChunk(0, 64, now, time.Second)
	if got != "c" || !candidateFor(t, s, got).ExplorationCandidate || candidateFor(t, s, got).Rank != 1 {
		t.Fatal("exploration capture differs from selection")
	}
}
