package scheduler

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
)

func adaptiveState(chunks int) *State {
	cfg := DefaultConfig()
	cfg.QuarantineMode = "adaptive"
	state := NewStateWithConfig(chunks, 8, time.Second, cfg)
	_ = state.SetPolicy(PolicyDualTrustAdaptive)
	return state
}

func TestDualTrustTimeoutChangesOperationalTrustOnly(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(1)
	state.RegisterAgent("slow-honest", "ready", now)
	state.MarkPublishedTo(0, "slow-honest", now)
	state.DueTasks(now.Add(2 * time.Second))
	stats := state.Agents["slow-honest"]
	if stats.SecurityTrust != 1 {
		t.Fatalf("timeout changed security trust: %.3f", stats.SecurityTrust)
	}
	if stats.OperationalReliability >= 1 || stats.Quarantined {
		t.Fatalf("timeout classification incorrect: %+v", stats)
	}
}

func TestAdaptiveEvidenceQuarantinesAfterMinimumAuthenticatedFailures(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(2)
	m := testSchedulerManifest()
	for index := 0; index < 2; index++ {
		state.MarkPublishedTo(index, "on-off-agent", now.Add(time.Duration(index)*time.Second))
		err := state.ApplyVerifiedResult(protocol.ChunkResult{FileID: m.FileID, SessionID: m.SessionID, ChunkIndex: index, AgentID: "on-off-agent", Attempt: 1, Status: protocol.ResultRejected, Receipt: signedReceipt(m, index, 1, "on-off-agent", protocol.ResultRejected, string(protocol.RejectHashMismatch))}, m, []byte(schedulerTestSecret), now.Add(time.Duration(index)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
	}
	stats := state.Agents["on-off-agent"]
	if stats.AgentState != AgentQuarantined || !stats.Quarantined || stats.SecurityTrust >= 1 {
		t.Fatalf("authenticated failures did not quarantine: %+v", stats)
	}
}

func TestSecurityFailureDuringProbationRelapsesImmediatelyFromExplicitProbation(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(1)
	stats := state.agentStats("relapse-agent")
	stats.AgentState = AgentProbation
	stats.ProbationRemaining = 1
	chunk := state.Chunks[0]
	chunk.AssignedAgent = "relapse-agent"
	chunk.Attempt = 2
	state.recordSecurityEvidence("relapse-agent", "hash_mismatch", 1, 1, chunk, now)
	if stats.AgentState != AgentQuarantined || stats.ProbationRelapses != 1 {
		t.Fatalf("probation relapse was not quarantined: %+v", stats)
	}
}

func TestOnOffPatternRetainsSuspicionMemoryAcrossSixObservations(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(1)
	stats := state.agentStats("on-off")
	chunk := state.Chunks[0]
	chunk.AssignedAgent = "on-off"
	for i := 0; i < 6; i++ {
		chunk.Attempt = i + 1
		at := now.Add(time.Duration(i) * time.Second)
		if i%2 == 0 {
			state.recordSecurityEvidence("on-off", "hash_mismatch", 1, 1, chunk, at)
		} else {
			state.recordHealthyEvidence(stats, chunk, at)
		}
	}
	if stats.OnOffPatternDetections == 0 || stats.SecurityTrust >= state.Config.SecurityDeprioritizeAt {
		t.Fatalf("on-off pattern was forgotten too quickly: %+v", stats)
	}
}

func TestSharedNetworkFailureDoesNotReduceSecurityTrustAcrossTwoChunks(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(2)
	state.RegisterAgent("agent-a", "ready", now)
	state.RegisterAgent("agent-b", "ready", now)
	for index, id := range []string{"agent-a", "agent-b"} {
		chunk := state.Chunks[index]
		chunk.AssignedAgent = id
		chunk.Attempt = 1
		state.recordOperationalEvidence(id, "network_timeout", 0.5, chunk, now.Add(time.Duration(index)*time.Millisecond))
	}
	if !state.SharedNetworkDegraded || state.NetworkFailureRate < 1 {
		t.Fatalf("shared degradation not classified: rate=%.2f", state.NetworkFailureRate)
	}
	for _, id := range []string{"agent-a", "agent-b"} {
		if state.Agents[id].SecurityTrust != 1 {
			t.Fatalf("network failure reduced %s security trust", id)
		}
	}
}

func TestSharedNetworkFailureDoesNotPermanentlyAvoidAgent(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(2)
	state.RegisterAgent("agent-a", "ready", now)
	state.RegisterAgent("agent-b", "ready", now)
	for index, id := range []string{"agent-a", "agent-b"} {
		chunk := state.Chunks[index]
		chunk.AssignedAgent = id
		chunk.Attempt = 1
		state.recordTransportFailure(id, chunk, 1, now.Add(time.Duration(index)*time.Millisecond))
	}
	if !state.SharedNetworkDegraded {
		t.Fatalf("shared degradation not classified")
	}
	for index, id := range []string{"agent-a", "agent-b"} {
		if _, avoided := state.Chunks[index].AvoidAgents[id]; avoided {
			t.Fatalf("shared network failure permanently avoided %s", id)
		}
	}
}

func TestSharedNetworkCooldownPreventsImmediateRetryAmplification(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(3)
	for _, id := range []string{"agent-a", "agent-b", "agent-good"} {
		state.RegisterAgent(id, "ready", now)
	}
	for index, id := range []string{"agent-a", "agent-b"} {
		chunk := state.Chunks[index]
		chunk.AssignedAgent = id
		chunk.Attempt = 1
		state.recordTransportFailure(id, chunk, 1, now.Add(time.Duration(index)*time.Millisecond))
	}
	if !state.SharedNetworkDegraded {
		t.Fatalf("shared degradation not classified")
	}
	selected, _, ok := state.SelectAgent(2, now.Add(10*time.Millisecond), time.Second)
	if !ok || selected == "agent-a" || selected == "agent-b" {
		t.Fatalf("cooldown failed, selected=%q ok=%t", selected, ok)
	}
}

func TestDuplicateReceiptCannotUpdateTrustTwice(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(1)
	m := testSchedulerManifest()
	state.MarkPublishedTo(0, "evil", now)
	result := protocol.ChunkResult{FileID: m.FileID, SessionID: m.SessionID, ChunkIndex: 0, AgentID: "evil", Attempt: 1, Status: protocol.ResultRejected, Receipt: signedReceipt(m, 0, 1, "evil", protocol.ResultRejected, string(protocol.RejectHashMismatch))}
	if err := state.ApplyVerifiedResult(result, m, []byte(schedulerTestSecret), now); err != nil {
		t.Fatal(err)
	}
	observations := state.Agents["evil"].SecurityObservations
	if err := state.ApplyVerifiedResult(result, m, []byte(schedulerTestSecret), now.Add(time.Millisecond)); !errors.Is(err, ErrDuplicateResult) {
		t.Fatalf("duplicate result error=%v", err)
	}
	if state.Agents["evil"].SecurityObservations != observations {
		t.Fatal("duplicate receipt updated trust twice")
	}
}

func TestCausalTraceIncludesEligibleAndExcludedCandidates(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(1)
	state.RegisterAgent("healthy", "ready", now)
	state.RegisterAgent("quarantined", "ready", now)
	state.Agents["quarantined"].Quarantined = true
	state.Agents["quarantined"].AgentState = AgentQuarantined
	selected, _, ok := state.SelectAgent(0, now, time.Second)
	if !ok || selected != "healthy" || len(state.LastDecisionTrace.Candidates) != 2 {
		t.Fatalf("incomplete decision trace: %+v", state.LastDecisionTrace)
	}
}

func TestDualTrustCheckpointPersistsStateAndIdempotencyKeys(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(1)
	stats := state.agentStats("agent-a")
	state.transition(stats, AgentDeprioritized, "test", "evidence", now)
	state.ProcessedResults["receipt-key"] = true
	path := filepath.Join(t.TempDir(), "checkpoint.json")
	if err := SaveCheckpoint(path, "file", "session", state); err != nil {
		t.Fatal(err)
	}
	restored, err := LoadCheckpoint(path, "file", "session")
	if err != nil {
		t.Fatal(err)
	}
	if restored.Agents["agent-a"].AgentState != AgentDeprioritized || !restored.ProcessedResults["receipt-key"] {
		t.Fatalf("dual trust checkpoint was incomplete: %+v", restored.Agents["agent-a"])
	}
}

func TestRuntimeInvariantRejectsUnverifiedCompletedChunk(t *testing.T) {
	state := adaptiveState(1)
	m := testSchedulerManifest()
	state.Chunks[0].State = StateCompleted
	if err := state.ValidateInvariants(m); err == nil {
		t.Fatal("unverified completed chunk passed invariant check")
	}
}
