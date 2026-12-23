package scheduler

import (
	"testing"
	"time"
)

func repeat3State(t *testing.T, policy Policy) *State {
	t.Helper()
	cfg := DefaultConfig()
	cfg.PolicyVersion = "dual-trust-v3-authenticated-repeat3"
	cfg.EnableAuthenticatedRepeatGate = true
	state := NewStateWithConfig(32, 8, time.Second, cfg)
	if err := state.SetPolicy(policy); err != nil {
		t.Fatal(err)
	}
	return state
}

func TestRepeat3RequiresVersionedConfiguration(t *testing.T) {
	state := adaptiveState(1)
	if err := state.SetPolicy(PolicyDualTrustRepeat3); err == nil {
		t.Fatal("candidate policy accepted without versioned gate")
	}
}

func TestRepeat3DetectsDilutedAuthenticatedOnOffFailures(t *testing.T) {
	now := time.Unix(100, 0)
	for _, policy := range []Policy{PolicyDualTrustAdaptive, PolicyDualTrustRepeat3} {
		state := repeat3State(t, policy)
		stats := state.agentStats("on-off")
		for i := 0; i < 11; i++ {
			chunk := state.Chunks[i]
			chunk.AssignedAgent = "on-off"
			chunk.Attempt = 1
			chunk.ReceiptVerified = true
			at := now.Add(time.Duration(i) * time.Second)
			if i%5 == 0 {
				state.recordSecurityEvidence("on-off", "hash_mismatch", 2.0/3.0, 1, chunk, at)
				state.quarantineIfRequired(stats, at)
			} else {
				state.recordHealthyEvidence(stats, chunk, at)
			}
			if i < 10 && stats.Quarantined {
				t.Fatalf("%s quarantined before third authenticated failure at event %d", policy, i)
			}
		}
		if policy == PolicyDualTrustAdaptive && stats.Quarantined {
			t.Fatal("v2 was unexpectedly changed")
		}
		if policy == PolicyDualTrustRepeat3 && (!stats.Quarantined || stats.LastTransitionReason != "authenticated_repeated_security_failures") {
			t.Fatalf("candidate did not detect on-off sequence: %+v", stats)
		}
	}
}

func TestRepeat3IgnoresDuplicateAndOperationalEvidence(t *testing.T) {
	state := repeat3State(t, PolicyDualTrustRepeat3)
	now := time.Unix(100, 0)
	stats := state.agentStats("agent")
	chunk := state.Chunks[0]
	chunk.AssignedAgent = "agent"
	chunk.Attempt = 1
	chunk.ReceiptVerified = true
	for i := 0; i < 3; i++ {
		state.recordSecurityEvidence("agent", "hash_mismatch", 2.0/3.0, 1, chunk, now.Add(time.Duration(i)*time.Second))
	}
	if state.authenticatedRepeatGateRequired(stats) {
		t.Fatal("same chunk and attempt counted more than once")
	}
	for i := 1; i < 4; i++ {
		state.recordOperationalEvidence("agent", "network_timeout", 0.5, state.Chunks[i], now.Add(time.Duration(i+3)*time.Second))
	}
	for i := 4; i < 7; i++ {
		unverified := state.Chunks[i]
		unverified.AssignedAgent = "agent"
		unverified.Attempt = 1
		state.recordSecurityEvidence("agent", "invalid_receipt", 1, 1, unverified, now.Add(time.Duration(i+4)*time.Second))
	}
	if state.authenticatedRepeatGateRequired(stats) {
		t.Fatal("operational or unauthenticated evidence contributed to security gate")
	}
}

func TestRepeat3HonestTimeoutAndSharedDegradationPreserveSecurityTrust(t *testing.T) {
	state := repeat3State(t, PolicyDualTrustRepeat3)
	now := time.Unix(100, 0)
	for _, id := range []string{"slow-honest", "network-a", "network-b"} {
		state.RegisterAgent(id, "ready", now)
	}
	for i, id := range []string{"network-a", "network-b"} {
		chunk := state.Chunks[i]
		chunk.AssignedAgent = id
		chunk.Attempt = 1
		state.recordOperationalEvidence(id, "network_timeout", 0.5, chunk, now.Add(time.Duration(i)*time.Millisecond))
		state.quarantineIfRequired(state.Agents[id], now.Add(time.Duration(i)*time.Millisecond))
	}
	if !state.SharedNetworkDegraded {
		t.Fatal("shared network degradation was not recognized")
	}
	for i := 2; i < 5; i++ {
		chunk := state.Chunks[i]
		chunk.AssignedAgent = "slow-honest"
		chunk.Attempt = 1
		state.recordOperationalEvidence("slow-honest", "network_timeout", 0.5, chunk, now.Add(time.Duration(i)*time.Millisecond))
		state.quarantineIfRequired(state.Agents["slow-honest"], now.Add(time.Duration(i)*time.Millisecond))
	}
	for _, id := range []string{"slow-honest", "network-a", "network-b"} {
		stats := state.Agents[id]
		if stats.SecurityTrust != 1 || stats.Quarantined || state.authenticatedRepeatGateRequired(stats) {
			t.Fatalf("operational evidence caused security classification for %s: %+v", id, stats)
		}
	}
}

func TestRepeat3CleanAgentAndProbationRelapse(t *testing.T) {
	state := repeat3State(t, PolicyDualTrustRepeat3)
	now := time.Unix(100, 0)
	stats := state.agentStats("agent")
	for i := 0; i < 10; i++ {
		chunk := state.Chunks[i]
		chunk.AssignedAgent = "agent"
		chunk.Attempt = 1
		state.recordHealthyEvidence(stats, chunk, now.Add(time.Duration(i)*time.Second))
	}
	if stats.Quarantined || stats.SecurityTrust != 1 {
		t.Fatalf("clean agent was penalized: %+v", stats)
	}
	stats.AgentState = AgentProbation
	stats.ProbationRemaining = 1
	chunk := state.Chunks[10]
	chunk.AssignedAgent = "agent"
	chunk.Attempt = 1
	state.recordSecurityEvidence("agent", "hash_mismatch", 2.0/3.0, 1, chunk, now.Add(11*time.Second))
	if !stats.Quarantined || stats.ProbationRelapses != 1 {
		t.Fatalf("probation relapse was not preserved: %+v", stats)
	}
}

func TestRepeat3ExpiresOldAuthenticatedFailures(t *testing.T) {
	state := repeat3State(t, PolicyDualTrustRepeat3)
	now := time.Unix(100, 0)
	stats := state.agentStats("agent")
	for i := 0; i < 2; i++ {
		chunk := state.Chunks[i]
		chunk.AssignedAgent = "agent"
		chunk.Attempt = 1
		chunk.ReceiptVerified = true
		state.recordSecurityEvidence("agent", "hash_mismatch", 2.0/3.0, 1, chunk, now.Add(time.Duration(i)*time.Second))
	}
	chunk := state.Chunks[2]
	chunk.AssignedAgent = "agent"
	chunk.Attempt = 1
	chunk.ReceiptVerified = true
	state.recordSecurityEvidence("agent", "hash_mismatch", 2.0/3.0, 1, chunk, now.Add(3*time.Minute))
	if state.authenticatedRepeatGateRequired(stats) {
		t.Fatal("expired failures remained eligible for repeat gate")
	}
}
