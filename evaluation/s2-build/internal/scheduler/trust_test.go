package scheduler

import (
	"errors"
	"testing"
	"time"
)

func TestDualTrustSeparatesSecurityAndOperationalEvidence(t *testing.T) {
	now := time.Unix(100, 0)
	state := NewStateWithOptions(1, 4, time.Second)
	state.RegisterAgent("slow-honest", "ready", now)
	chunk := state.Chunks[0]
	state.recordOperationalEvidence("slow-honest", "temporary_timeout", 0.25, chunk, now)
	stats := state.Agents["slow-honest"]
	if stats.SecurityTrust != 1 || stats.OperationalReliability >= 1 || stats.Quarantined {
		t.Fatalf("operational evidence contaminated security trust: %+v", stats)
	}
}

func TestAdaptiveSecurityEvidenceQuarantinesAtConfiguredThreshold(t *testing.T) {
	now := time.Unix(100, 0)
	state := NewStateWithOptions(1, 4, time.Second)
	if err := state.SetPolicy(PolicyDualTrustAdaptive); err != nil {
		t.Fatal(err)
	}
	chunk := state.Chunks[0]
	chunk.Attempt = 1
	state.recordSecurityEvidence("evil", "hash_mismatch", 1, 1, chunk, now)
	state.quarantineIfRequired(state.Agents["evil"], now)
	if state.Agents["evil"].Quarantined {
		t.Fatal("adaptive policy quarantined before minimum evidence")
	}
	chunk.Attempt = 2
	state.recordSecurityEvidence("evil", "hash_mismatch", 1, 1, chunk, now.Add(time.Second))
	state.quarantineIfRequired(state.Agents["evil"], now.Add(time.Second))
	if !state.Agents["evil"].Quarantined || state.Agents["evil"].AgentState != AgentQuarantined {
		t.Fatalf("strong repeated evidence did not quarantine: %+v", state.Agents["evil"])
	}
}

func TestSecurityFailureDuringProbationRelapsesImmediately(t *testing.T) {
	now := time.Unix(100, 0)
	state := NewStateWithOptions(1, 4, time.Second)
	stats := state.agentStats("relapse")
	stats.Quarantined = true
	stats.AgentState = AgentQuarantined
	stats.QuarantinedUntil = now.Add(time.Second)
	state.refreshQuarantine(stats, now.Add(2*time.Second))
	if stats.AgentState != AgentProbation {
		t.Fatalf("state=%s, want probation", stats.AgentState)
	}
	state.recordSecurityEvidence("relapse", "replay", 1, 1, state.Chunks[0], now.Add(3*time.Second))
	if stats.AgentState != AgentQuarantined || stats.ProbationRelapses != 1 {
		t.Fatalf("probation relapse was not quarantined: %+v", stats)
	}
}

func TestOnOffPatternRetainsSuspicionMemory(t *testing.T) {
	now := time.Unix(100, 0)
	state := NewStateWithOptions(1, 10, time.Second)
	stats := state.agentStats("on-off")
	chunk := state.Chunks[0]
	for i := 0; i < 3; i++ {
		chunk.Attempt++
		state.recordSecurityEvidence("on-off", "hash_mismatch", 1, 1, chunk, now.Add(time.Duration(i*2)*time.Second))
		state.recordHealthyEvidence(stats, chunk, now.Add(time.Duration(i*2+1)*time.Second))
	}
	if stats.OnOffPatternDetections == 0 || stats.SecurityTrust >= 0.9 {
		t.Fatalf("on-off pattern not retained: trust=%f patterns=%d evidence=%+v", stats.SecurityTrust, stats.OnOffPatternDetections, stats.SecurityEvidence)
	}
}

func TestSharedNetworkFailureDoesNotReduceSecurityTrust(t *testing.T) {
	now := time.Unix(100, 0)
	state := NewStateWithOptions(1, 4, time.Second)
	state.RegisterAgent("a", "ready", now)
	state.RegisterAgent("b", "ready", now)
	state.recordOperationalEvidence("a", "timeout", 0.5, state.Chunks[0], now)
	shared := state.recordOperationalEvidence("b", "timeout", 0.5, state.Chunks[0], now.Add(time.Second))
	if !shared || !state.SharedNetworkDegraded || state.Agents["a"].SecurityTrust != 1 || state.Agents["b"].SecurityTrust != 1 {
		t.Fatalf("shared degradation classification failed: shared=%t rate=%f a=%+v b=%+v", shared, state.NetworkFailureRate, state.Agents["a"], state.Agents["b"])
	}
}

func TestDuplicateResultDoesNotUpdateTrustTwice(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(1, 3, time.Second)
	state.MarkPublishedTo(0, "agent-a", now)
	result := completedResult(m, 0, 1, "agent-a")
	if err := state.ApplyVerifiedResult(result, m, []byte(schedulerTestSecret), now); err != nil {
		t.Fatal(err)
	}
	observations := state.Agents["agent-a"].SecurityObservations
	if err := state.ApplyVerifiedResult(result, m, []byte(schedulerTestSecret), now.Add(time.Second)); !errors.Is(err, ErrDuplicateResult) {
		t.Fatalf("duplicate error=%v", err)
	}
	if state.Agents["agent-a"].SecurityObservations != observations {
		t.Fatal("duplicate result changed trust observations")
	}
}
