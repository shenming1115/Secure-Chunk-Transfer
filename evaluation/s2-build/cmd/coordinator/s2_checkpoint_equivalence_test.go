package main

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

const equivalenceSecret = "equivalence-secret"

type decision struct {
	Chunk, Attempt           int
	Target, Reason, Executor string
}

type agentOutcome struct {
	SecurityTrust, OperationalReliability, PerformanceScore float64
	Quarantined, Suspicious                                 bool
	Completed, Rejected, Timeout                            int
}

type simulation struct {
	decisions []decision
	agents    map[string]agentOutcome
	// Session counters: timeouts, requeues, max-attempt failures.
	counters [3]int
	saves    int
	events   int
}

// simulateWithCheckpoints drives the formal Coordinator's scheduling calls
// (DueTasks, publication target, MarkPublishedTo, ApplyVerifiedResult) over a
// fixed seeded event sequence on a virtual clock, persisting a real
// authenticated checkpoint through checkpointer at every point the Coordinator
// does. One malicious Agent returns authenticated hash mismatches and one Agent
// sometimes misses its lease.
func simulateWithCheckpoints(t *testing.T, interval time.Duration, seed int64) simulation {
	t.Helper()
	const chunks = 192
	m := equivalenceManifest(chunks)
	state := scheduler.NewStateWithConfig(chunks, 8, 2*time.Second, scheduler.DefaultConfig())
	if err := state.SetPolicy(schedulerPolicyForMode("dual-trust-adaptive")); err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(1_000_000, 0)
	agents := []string{"agent-a", "agent-b", "agent-c", "agent-d"}
	for _, id := range agents {
		state.RegisterAgent(id, "ready", clock)
	}
	path := filepath.Join(t.TempDir(), "checkpoint.json")
	sim := simulation{agents: map[string]agentOutcome{}}
	ckpt := checkpointer{gate: checkpointThrottle{interval: interval}, save: func() {
		sim.saves++
		if err := scheduler.SaveCheckpointWithMetadata(path, m.FileID, m.SessionID, state, scheduler.CheckpointMetadata{ManifestDigest: "digest", AuthKey: []byte(equivalenceSecret)}); err != nil {
			t.Fatal(err)
		}
	}}
	persist := func() { sim.events++; ckpt.persist(clock) }

	rng := rand.New(rand.NewSource(seed))
	type inflight struct {
		chunk, attempt int
		agent          string
		at             time.Time
		drop           bool
	}
	var pending []inflight
	for tick := 0; tick < 4000 && state.TerminalCount() < chunks; tick++ {
		clock = clock.Add(250 * time.Millisecond)
		if tick%8 == 0 { // 2 s heartbeats, as Agents send them
			for _, id := range agents {
				state.RegisterAgent(id, "ready", clock)
			}
		}
		// DueTasks iterates a map, so the formal Coordinator publishes due chunks
		// in a random order. Sorting makes identical inputs give identical
		// decision sequences; it does not change what is compared.
		due := state.DueTasks(clock)
		sort.Ints(due)
		for _, index := range due {
			target, reason, targeted := selectPublicationTarget(state, index, clock, 15*time.Second, "dual-trust-adaptive")
			attempt, ok := state.MarkPublishedTo(index, target, clock)
			if !ok {
				continue
			}
			// An untargeted task goes to the shared queue; a seeded Agent takes it.
			executor := target
			if !targeted || executor == "" {
				executor = agents[rng.Intn(len(agents))]
			}
			sim.decisions = append(sim.decisions, decision{index, attempt, target, reason, executor})
			delay := time.Duration(100+rng.Intn(600)) * time.Millisecond
			drop := executor == "agent-c" && rng.Intn(3) == 0
			pending = append(pending, inflight{index, attempt, executor, clock.Add(delay), drop})
			persist()
		}
		var next []inflight
		for _, p := range pending {
			if p.at.After(clock) {
				next = append(next, p)
				continue
			}
			if p.drop {
				continue
			}
			status, receiverStatus, reason := protocol.ResultCompleted, protocol.ResultAccepted, ""
			if p.agent == "agent-d" && rng.Intn(3) == 0 {
				status, receiverStatus, reason = protocol.ResultRejected, protocol.ResultRejected, "hash_mismatch"
			}
			result := protocol.ChunkResult{FileID: m.FileID, SessionID: m.SessionID, ChunkIndex: p.chunk, AgentID: p.agent, Attempt: p.attempt, Status: status, ReceiverStatus: string(receiverStatus), ReceiverReason: reason, Receipt: equivalenceReceipt(m, p.chunk, p.attempt, p.agent, receiverStatus, reason), DurationMS: 50}
			_ = state.ApplyVerifiedResult(result, m, []byte(equivalenceSecret), clock)
			persist()
		}
		pending = next
	}
	ckpt.save() // terminal save, as after the Coordinator's main loop
	sim.counters = [3]int{state.Timeouts, state.Requeues, state.MaxAttemptFailures}
	for id, stats := range state.Agents {
		sim.agents[id] = agentOutcome{stats.SecurityTrust, stats.OperationalReliability, stats.PerformanceScore, stats.Quarantined, stats.Suspicious, stats.Completed, stats.Rejected, stats.Timeout}
	}
	if state.TerminalCount() != chunks {
		t.Fatalf("simulation did not finish: terminal=%d", state.TerminalCount())
	}
	loaded, err := scheduler.LoadCheckpointWithMetadata(path, m.FileID, m.SessionID, scheduler.CheckpointMetadata{ManifestDigest: "digest", AuthKey: []byte(equivalenceSecret)})
	if err != nil || loaded.TerminalCount() != chunks {
		t.Fatalf("terminal checkpoint not written: err=%v", err)
	}
	return sim
}

func TestCheckpointThrottleKeepsSchedulingDecisionsIdentical(t *testing.T) {
	for _, seed := range []int64{26110201, 1, 42} {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			every := simulateWithCheckpoints(t, 0, seed)
			throttled := simulateWithCheckpoints(t, time.Second, seed)
			if every.saves != every.events+1 {
				t.Fatalf("throttle off skipped saves: saves=%d events=%d", every.saves, every.events)
			}
			if throttled.saves >= every.saves/2 {
				t.Fatalf("throttle did not reduce saves enough to be exercised: %d vs %d", throttled.saves, every.saves)
			}
			if !reflect.DeepEqual(every.decisions, throttled.decisions) {
				t.Fatal("scheduling decision sequence differs with the checkpoint throttle on")
			}
			if !reflect.DeepEqual(every.agents, throttled.agents) {
				t.Fatalf("agent trust differs:\noff=%+v\non=%+v", every.agents, throttled.agents)
			}
			if every.counters != throttled.counters {
				t.Fatalf("session counters differ: off=%v on=%v", every.counters, throttled.counters)
			}
			if every.agents["agent-d"].Rejected == 0 || every.counters[0] == 0 {
				t.Fatalf("simulation did not exercise security and timeout evidence: %+v %v", every.agents, every.counters)
			}
		})
	}
}

func equivalenceManifest(chunks int) *manifest.Manifest {
	m := &manifest.Manifest{FileID: "file-eq", SessionID: "session-eq", ChunkSize: 3, TotalChunks: chunks, TotalFileSize: int64(3 * chunks), FinalFileHash: "final"}
	for i := 0; i < chunks; i++ {
		m.Chunks = append(m.Chunks, protocol.Chunk{Index: i, Offset: int64(3 * i), Size: 3, BLAKE3Hash: fmt.Sprintf("hash-%d", i), Nonce: fmt.Sprintf("nonce-%d", i)})
	}
	return m
}

func equivalenceReceipt(m *manifest.Manifest, index, attempt int, agentID string, status protocol.ChunkResultStatus, reason string) *protocol.Receipt {
	chunk := m.Chunks[index]
	receipt := &protocol.Receipt{FileID: m.FileID, SessionID: m.SessionID, ChunkIndex: index, Attempt: attempt, AgentID: agentID, Status: string(status), Reason: reason, Nonce: chunk.Nonce, BLAKE3Hash: chunk.BLAKE3Hash}
	receipt.Signature = transfercrypto.SignReceipt([]byte(equivalenceSecret), transfercrypto.ReceiptAuthFields{FileID: receipt.FileID, SessionID: receipt.SessionID, Index: receipt.ChunkIndex, Attempt: receipt.Attempt, AgentID: receipt.AgentID, Status: receipt.Status, Reason: receipt.Reason, Nonce: receipt.Nonce, Hash: receipt.BLAKE3Hash})
	return receipt
}
