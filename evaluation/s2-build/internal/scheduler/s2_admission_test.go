package scheduler

import (
	"strings"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
)

// Review A11: in identical states, AvailabilityAdmits agrees with the
// scheduler's real selection path (SelectAgentForChunk, trust rules inactive)
// and with the exclusion DecisionTrace records, including the boundaries.
func TestAvailabilityAdmitsMatchesSchedulerSelection(t *testing.T) {
	now := time.Unix(10_000, 0)
	const ttl = 3 * time.Second
	const chunkSize = int64(262144)
	base := func() AgentStats {
		return AgentStats{Registered: true, LastSeen: now.Add(-time.Second), Capacity: 2, AvailableSlots: 2}
	}
	cases := []struct {
		name   string
		mutate func(*AgentStats)
		admit  bool
		code   string
	}{
		{"idle", func(*AgentStats) {}, true, ""},
		{"heartbeat exactly at ttl (alive)", func(a *AgentStats) { a.LastSeen = now.Add(-ttl) }, true, ""},
		{"heartbeat just expired", func(a *AgentStats) { a.LastSeen = now.Add(-ttl - time.Nanosecond) }, false, "heartbeat_expired"},
		{"never seen", func(a *AgentStats) { a.LastSeen = time.Time{} }, false, "heartbeat_expired"},
		{"unregistered", func(a *AgentStats) { a.Registered = false }, false, "not_registered"},
		{"revoked", func(a *AgentStats) { a.Revoked = true }, false, "trusted_key_revoked"},
		{"heartbeat in-flight one below capacity", func(a *AgentStats) { a.HeartbeatInFlight = 1 }, true, ""},
		{"heartbeat in-flight at capacity", func(a *AgentStats) { a.HeartbeatInFlight = 2 }, false, "capacity_exhausted"},
		{"active assignments at capacity, stale heartbeat says idle", func(a *AgentStats) { a.ActiveAssignments = 2 }, false, "capacity_exhausted"},
		{"active just decreased, heartbeat still at capacity", func(a *AgentStats) { a.ActiveAssignments, a.HeartbeatInFlight = 1, 2 }, false, "capacity_exhausted"},
		{"in-flight just decreased on both", func(a *AgentStats) { a.ActiveAssignments, a.HeartbeatInFlight = 1, 1 }, true, ""},
		// DefaultConfig MaxInFlightPerAgent is 2.
		{"capacity unreported uses max in-flight", func(a *AgentStats) { a.Capacity, a.ActiveAssignments = 0, 1 }, true, ""},
		{"capacity unreported at max in-flight", func(a *AgentStats) { a.Capacity, a.ActiveAssignments = 0, 2 }, false, "capacity_exhausted"},
		{"capacity above max in-flight is clamped", func(a *AgentStats) { a.Capacity, a.ActiveAssignments = 99, 2 }, false, "capacity_exhausted"},
		{"v2 report with no slot left", func(a *AgentStats) { a.CapacityReportV2, a.AvailableSlots = true, 0 }, false, "advertised_slots_exhausted"},
		{"v2 report with one slot", func(a *AgentStats) { a.CapacityReportV2, a.AvailableSlots, a.HeartbeatInFlight = true, 1, 1 }, true, ""},
		{"chunk above capability", func(a *AgentStats) { a.MaxChunkBytes = chunkSize - 1 }, false, "chunk_exceeds_capability"},
		{"chunk at capability", func(a *AgentStats) { a.MaxChunkBytes = chunkSize }, true, ""},
		{"replica known and missing", func(a *AgentStats) { a.ReplicaInventoryKnown, a.ReplicaChunks = true, map[int]bool{1: true} }, false, "requested_replica_unavailable"},
		{"replica known and held", func(a *AgentStats) { a.ReplicaInventoryKnown, a.ReplicaChunks = true, map[int]bool{0: true} }, true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.EnableQuarantine = false // round-robin configuration
			cfg.EnableExploration = false
			state := NewStateWithConfig(4, 8, 10*time.Second, cfg)
			if err := state.SetPolicy(PolicyVerificationOnly); err != nil {
				t.Fatal(err)
			}
			if state.Config.MaxInFlightPerAgent != 2 {
				t.Fatalf("test assumes MaxInFlightPerAgent 2, got %d", state.Config.MaxInFlightPerAgent)
			}
			stats := base()
			tc.mutate(&stats)
			state.Agents["agent"] = &stats
			admit, code := state.AvailabilityAdmits("agent", 0, chunkSize, now, ttl)
			if admit != tc.admit || code != tc.code {
				t.Fatalf("AvailabilityAdmits = %t %q, want %t %q", admit, code, tc.admit, tc.code)
			}
			trace := state.DecisionTrace(0, chunkSize, now, ttl)
			if len(trace.Candidates) != 1 || trace.Candidates[0].Eligible != admit || trace.Candidates[0].Exclusion != code {
				t.Fatalf("DecisionTrace candidate %+v disagrees with %t %q", trace.Candidates, admit, code)
			}
			selected, _, ok := state.SelectAgentForChunk(0, chunkSize, now, ttl)
			if (ok && selected == "agent") != admit {
				t.Fatalf("SelectAgentForChunk = %q %t, AvailabilityAdmits = %t", selected, ok, admit)
			}
		})
	}
}

func cp1TestManifest(chunks int) *manifest.Manifest {
	m := &manifest.Manifest{FileID: "file-1", SessionID: "session-1", ChunkSize: 3, TotalChunks: chunks, TotalFileSize: int64(3 * chunks), FinalFileHash: "final"}
	for i := 0; i < chunks; i++ {
		m.Chunks = append(m.Chunks, protocol.Chunk{Index: i, Offset: int64(3 * i), Size: 3, BLAKE3Hash: "hash", Nonce: "nonce-" + string(rune('a'+i))})
	}
	return m
}

func rejected(m *manifest.Manifest, index, attempt int, agentID, reason string) protocol.ChunkResult {
	return protocol.ChunkResult{FileID: m.FileID, SessionID: m.SessionID, ChunkIndex: index, AgentID: agentID, Attempt: attempt,
		Status: protocol.ResultRejected, ReceiverStatus: string(protocol.ResultRejected), ReceiverReason: reason,
		Receipt: signedReceipt(m, index, attempt, agentID, protocol.ResultRejected, reason), DurationMS: 10}
}

// Review B1: cp1-fixed through the scheduler's real entry points
// (ApplyVerifiedResult, lease expiry in DueTasks, late results): only CP1's
// three states, quarantine reasons only cp1_*, never an operational_cooldown
// exclusion, and a result arriving after its lease expired costs the
// timeout (-0.10) and the stale result (-0.15).
func TestCP1FixedThroughSchedulerEntryPoints(t *testing.T) {
	m := cp1TestManifest(12)
	secret := []byte(schedulerTestSecret)
	cfg := DefaultConfig()
	ConfigureCP1Fixed(&cfg)
	state := NewStateWithConfig(m.TotalChunks, 8, time.Second, cfg)
	if err := state.SetPolicy(PolicyVerificationDrivenFixed); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(10_000, 0)
	for _, id := range []string{"slow", "evil", "good"} {
		state.RegisterAgent(id, "ready", now)
		state.Agents[id].Capacity, state.Agents[id].AvailableSlots = 8, 8
	}
	checkTrace := func() {
		for _, c := range state.DecisionTrace(0, 3, now, time.Hour).Candidates {
			if c.Exclusion == "operational_cooldown" {
				t.Fatalf("operational_cooldown exclusion in cp1-fixed: %+v", c)
			}
		}
	}

	// A result that arrives after its lease expired: timeout, then stale.
	state.MarkPublishedTo(0, "slow", now)
	now = now.Add(2 * time.Second)
	state.DueTasks(now) // lease expired: markTimeout
	if err := state.ApplyVerifiedResult(completedResult(m, 0, 1, "slow"), m, secret, now); err == nil {
		t.Fatal("late result accepted")
	}
	slow := state.Agents["slow"]
	if slow.Timeout != 1 || slow.Stale != 1 || CP1Reliability(slow) != 0.75 {
		t.Fatalf("late result: timeout=%d stale=%d R=%v, want 1, 1, 0.75 (-0.10 - 0.15)", slow.Timeout, slow.Stale, CP1Reliability(slow))
	}
	checkTrace()

	// Repeated lease timeouts: reduced priority below R 0.50, quarantine below 0.30.
	for i := 1; i <= 5; i++ {
		state.MarkPublishedTo(i, "slow", now)
		now = now.Add(2 * time.Second)
		state.DueTasks(now)
		checkTrace()
	}
	if CP1Reliability(slow) != 0.25 || !slow.Quarantined {
		t.Fatalf("after 6 timeouts and 1 stale: R=%v quarantined=%t, want 0.25 and quarantined", CP1Reliability(slow), slow.Quarantined)
	}

	// Security failures through verified Receiver rejections.
	for i, chunk := range []int{6, 7} {
		state.MarkPublishedTo(chunk, "evil", now)
		now = now.Add(100 * time.Millisecond)
		if err := state.ApplyVerifiedResult(rejected(m, chunk, 1, "evil", string(protocol.RejectHashMismatch)), m, secret, now); err != nil {
			t.Fatal(err)
		}
		if quarantined := state.Agents["evil"].Quarantined; quarantined != (i == 1) {
			t.Fatalf("after %d hash mismatches quarantined=%t", i+1, quarantined)
		}
		checkTrace()
	}

	// The honest Agent stays healthy.
	state.MarkPublishedTo(8, "good", now)
	if err := state.ApplyVerifiedResult(completedResult(m, 8, 1, "good"), m, secret, now.Add(10*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	// Cooldowns elapse: CP1 never recovers R, so both stay quarantined.
	now = now.Add(time.Hour)
	state.SelectAgentForChunk(9, 3, now, 2*time.Hour)
	checkTrace()

	for id, stats := range state.Agents {
		for _, tr := range stats.Transitions {
			if tr.To != AgentHealthy && tr.To != AgentDeprioritized && tr.To != AgentQuarantined {
				t.Fatalf("%s: state %s is not one of CP1's three", id, tr.To)
			}
			if tr.To == AgentQuarantined && !strings.HasPrefix(tr.Reason, "cp1_") {
				t.Fatalf("%s: quarantine reason %q is not a cp1_* rule", id, tr.Reason)
			}
		}
		if stats.OperationalCooldownUntil.After(time.Time{}) {
			t.Fatalf("%s: operational cooldown set in cp1-fixed", id)
		}
	}
	if !state.Agents["slow"].Quarantined || !state.Agents["evil"].Quarantined || state.Agents["good"].AgentState != AgentHealthy {
		t.Fatalf("final states: slow %s evil %s good %s", state.Agents["slow"].AgentState, state.Agents["evil"].AgentState, state.Agents["good"].AgentState)
	}
}
