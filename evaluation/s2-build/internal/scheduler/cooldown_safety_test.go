package scheduler

import (
	"testing"
	"time"
)

func activateSharedCooldown(t *testing.T, state *State, now time.Time) {
	t.Helper()
	state.RegisterAgent("network-a", "ready", now)
	state.RegisterAgent("network-b", "ready", now)
	for index, id := range []string{"network-a", "network-b"} {
		chunk := state.Chunks[index]
		chunk.AssignedAgent = id
		chunk.Attempt = 1
		state.recordTransportFailure(id, chunk, 1, now.Add(time.Duration(index)*time.Millisecond))
	}
	if !state.SharedNetworkDegraded {
		t.Fatal("shared degradation not activated")
	}
}

func TestCryptographicFailuresBypassActiveCooldown(t *testing.T) {
	reasons := []string{"hash_mismatch", "invalid_receipt", "replay_nonce", "metadata_mismatch", "identity_mismatch"}
	for _, reason := range reasons {
		t.Run(reason, func(t *testing.T) {
			now := time.Unix(100, 0)
			state := adaptiveState(3)
			activateSharedCooldown(t, state, now)
			stats := state.agentStats("network-a")
			before := stats.SecurityTrust
			chunk := state.Chunks[2]
			chunk.AssignedAgent = "network-a"
			chunk.Attempt = 1
			chunk.LastReason = reason
			state.recordFailure("network-a", chunk, state.Config.QuarantinePenalty, now.Add(time.Second))
			if !stats.OperationalCooldownUntil.IsZero() || stats.CooldownRecoveryPending {
				t.Fatal("security evidence remained hidden behind operational cooldown")
			}
			if stats.SecurityTrust >= before || stats.SecurityObservations == 0 {
				t.Fatalf("security evidence suppressed: %+v", stats)
			}
		})
	}
}

func TestPersistentMaliciousAgentRemainsQuarantinableDuringSharedDegradation(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(4)
	activateSharedCooldown(t, state, now)
	for index := 2; index < 4; index++ {
		chunk := state.Chunks[index]
		chunk.AssignedAgent = "network-a"
		chunk.Attempt = 1
		chunk.LastReason = "hash_mismatch"
		state.recordFailure("network-a", chunk, state.Config.QuarantinePenalty, now.Add(time.Duration(index)*time.Second))
	}
	if !state.Agents["network-a"].Quarantined {
		t.Fatal("persistent malicious agent was not quarantined")
	}
}

func TestOnOffMaliciousEvidenceIsNotErasedByCooldown(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(8)
	activateSharedCooldown(t, state, now)
	stats := state.agentStats("network-a")
	for i := 2; i < 8; i++ {
		chunk := state.Chunks[i]
		chunk.AssignedAgent = "network-a"
		chunk.Attempt = i
		if i%2 == 0 {
			state.recordSecurityEvidence("network-a", "hash_mismatch", 1, 1, chunk, now.Add(time.Duration(i)*time.Second))
		} else {
			state.recordHealthyEvidence(stats, chunk, now.Add(time.Duration(i)*time.Second))
		}
	}
	if stats.OnOffPatternDetections == 0 {
		t.Fatal("on-off pattern disappeared during degradation")
	}
}

func TestCooldownExpiresAndRemainingChunkBecomesAssignable(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(3)
	activateSharedCooldown(t, state, now)
	state.RegisterAgent("good", "ready", now)
	selected, _, ok := state.SelectAgent(2, now.Add(time.Duration(state.Config.SharedNetworkCooldownSeconds+1)*time.Second), 10*time.Second)
	if !ok || selected == "" {
		t.Fatal("no agent assignable after bounded cooldown")
	}
	if state.EligibilityRecoveries == 0 {
		t.Fatal("eligibility recovery was not recorded")
	}
}

func TestRepeatedDegradationBurstsRemainBounded(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(4)
	activateSharedCooldown(t, state, now)
	first := state.CorrelatedDegradationDetections
	later := now.Add(time.Duration(state.Config.NetworkWindowSeconds+1) * time.Second)
	for index, id := range []string{"network-a", "network-b"} {
		chunk := state.Chunks[index+2]
		chunk.AssignedAgent = id
		chunk.Attempt = 2
		state.recordTransportFailure(id, chunk, 1, later.Add(time.Duration(index)*time.Millisecond))
	}
	if state.CorrelatedDegradationDetections != first+1 {
		t.Fatalf("detections=%d want=%d", state.CorrelatedDegradationDetections, first+1)
	}
	for _, stats := range state.Agents {
		if stats.OperationalCooldownUntil.After(later.Add(time.Duration(MaxSharedNetworkCooldownSeconds) * time.Second)) {
			t.Fatal("cooldown exceeded strict maximum")
		}
	}
}

func TestSingleSlowHonestAgentDoesNotTriggerCorrelatedDegradation(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(2)
	state.RegisterAgent("slow", "ready", now)
	state.RegisterAgent("good", "ready", now)
	chunk := state.Chunks[0]
	chunk.AssignedAgent = "slow"
	chunk.Attempt = 1
	state.recordTransportFailure("slow", chunk, 1, now)
	if state.SharedNetworkDegraded || state.CooldownActivations != 0 || state.Agents["slow"].Quarantined {
		t.Fatalf("single slow honest agent misclassified: %+v", state.Agents["slow"])
	}
}

func TestDeadAgentIsReassignedWithinLeaseBound(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(1)
	state.RegisterAgent("dead", "ready", now)
	state.RegisterAgent("good", "ready", now)
	state.MarkPublishedTo(0, "dead", now)
	due := state.DueTasks(now.Add(state.LeaseTimeout + time.Millisecond))
	if len(due) != 1 {
		t.Fatalf("due=%v", due)
	}
	selected, _, ok := state.SelectAgent(0, now.Add(state.LeaseTimeout+time.Millisecond), 10*time.Second)
	if !ok || selected != "good" {
		t.Fatalf("dead agent not boundedly reassigned: selected=%q", selected)
	}
}

func TestCooldownConfigHasStrictMaximum(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SharedNetworkCooldownSeconds = MaxSharedNetworkCooldownSeconds + 1
	if err := cfg.Validate(); err == nil {
		t.Fatal("unbounded cooldown configuration accepted")
	}
}

func TestMaliciousLatencyMimicCannotHideLaterCryptographicFailure(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(3)
	activateSharedCooldown(t, state, now)
	stats := state.agentStats("network-a")
	securityBefore := stats.SecurityTrust
	chunk := state.Chunks[2]
	chunk.AssignedAgent = "network-a"
	chunk.Attempt = 2
	chunk.LastReason = "hash_mismatch"
	state.recordFailure("network-a", chunk, state.Config.QuarantinePenalty, now.Add(time.Second))
	if stats.SecurityTrust >= securityBefore || stats.SecurityObservations == 0 {
		t.Fatalf("latency mimic suppressed cryptographic evidence: %+v", stats)
	}
	if !stats.OperationalCooldownUntil.IsZero() || stats.CooldownRecoveryPending {
		t.Fatal("cryptographic failure did not immediately bypass imitated shared degradation")
	}
}

func TestEligibilityRecoveryInterleavedWithLateResultRemainsConsistent(t *testing.T) {
	now := time.Unix(100, 0)
	state := adaptiveState(3)
	activateSharedCooldown(t, state, now)
	state.RegisterAgent("good", "ready", now)
	recoveredAt := now.Add(time.Duration(state.Config.SharedNetworkCooldownSeconds+1) * time.Second)
	selected, _, ok := state.SelectAgent(2, recoveredAt, 10*time.Second)
	if !ok || selected == "" || state.EligibilityRecoveries == 0 {
		t.Fatal("eligibility was not restored after cooldown")
	}
	// Model a prior expired assignment so the recovered assignment is attempt 2.
	state.Chunks[2].Attempt = 1
	state.MarkPublishedTo(2, selected, recoveredAt)
	m := testSchedulerManifest()
	late := completedResult(m, 2, 1, "network-a")
	if err := state.ApplyVerifiedResult(late, m, []byte(schedulerTestSecret), recoveredAt.Add(time.Millisecond)); err == nil {
		t.Fatal("late pre-recovery result was accepted over the recovered assignment")
	}
	if state.LateResultsRejected != 1 || state.Chunks[2].State != StateInProgress {
		t.Fatalf("recovery/late-result interleaving corrupted state: %+v", state.Chunks[2])
	}
}
