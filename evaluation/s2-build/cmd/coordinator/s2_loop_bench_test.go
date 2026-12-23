package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

// loopState builds the Coordinator's state for a 4096-chunk (1 GiB / 256 KiB)
// transfer with `remaining` chunks still pending and all four Agents at their
// in-flight limit, as during most of a formal run.
func loopState(b *testing.B, remaining int) (*scheduler.State, time.Time) {
	b.Helper()
	const chunks = 4096
	cfg := scheduler.DefaultConfig()
	cfg.MaxInFlightPerAgent = 2
	state := scheduler.NewStateWithConfig(chunks, 8, 2*time.Second, cfg)
	if err := state.SetPolicy(schedulerPolicyForMode("dual-trust-adaptive")); err != nil {
		b.Fatal(err)
	}
	now := time.Unix(1_000_000, 0)
	agents := []string{"agent-a", "agent-b", "agent-c", "agent-d"}
	for _, id := range agents {
		state.RegisterHeartbeat(protocol.AgentHeartbeat{AgentID: id, Status: "ready", Capacity: 2, MaxConcurrency: 2}, now)
	}
	for i := 0; i < chunks-remaining; i++ {
		state.Chunks[i].State = scheduler.StateCompleted
	}
	busy := 0
	for i := chunks - remaining; busy < 2*len(agents); i++ {
		if _, ok := state.MarkPublishedTo(i, agents[busy/2], now); !ok {
			b.Fatalf("could not lease chunk %d", i)
		}
		busy++
	}
	return state, now.Add(100 * time.Millisecond)
}

// BenchmarkCoordinatorLoopIteration is one pass of the formal main loop's
// scheduling work: DueTasks, then publication-target selection for every due
// chunk. With every Agent busy, each selection ends in a wait.
func BenchmarkCoordinatorLoopIteration(b *testing.B) {
	for _, remaining := range []int{4096, 2048, 512, 64} {
		b.Run(fmt.Sprintf("remaining=%d", remaining), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				state, now := loopState(b, remaining)
				b.StartTimer()
				for _, index := range state.DueTasks(now) {
					if target, _, _ := selectPublicationTarget(state, index, now, 15*time.Second, "dual-trust-adaptive"); target != "" {
						b.Fatalf("chunk %d selected %s although every Agent is busy", index, target)
					}
				}
			}
		})
	}
}
