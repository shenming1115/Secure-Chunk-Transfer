package scheduler

import (
	"github.com/capstone/secure-transfer/internal/protocol"
	"sync"
	"testing"
	"time"
)

// The production Coordinator serializes NATS callback channels into one
// scheduler owner loop. This test exercises concurrent producers while keeping
// all State mutation on that owner, which is the race-safety contract.
func TestConcurrentForecastInputsAreSerializedByOwnerLoop(t *testing.T) {
	state := NewState(1)
	now := time.Now()
	heartbeats := make(chan protocol.AgentHeartbeat, 100)
	outcomes := make(chan bool, 100)
	leases := make(chan time.Time, 100)
	var producers sync.WaitGroup
	producers.Add(3)
	go func() {
		defer producers.Done()
		for i := 0; i < 100; i++ {
			heartbeats <- protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "agent", Status: "ready", MaxConcurrency: 2, AvailableSlots: 1, Timestamp: now}
		}
	}()
	go func() {
		defer producers.Done()
		for i := 0; i < 100; i++ {
			outcomes <- i%5 != 0
		}
	}()
	go func() {
		defer producers.Done()
		for i := 0; i < 100; i++ {
			leases <- now.Add(time.Duration(i) * time.Millisecond)
		}
	}()
	go func() { producers.Wait(); close(heartbeats); close(outcomes); close(leases) }()
	for heartbeats != nil || outcomes != nil || leases != nil {
		select {
		case heartbeat, ok := <-heartbeats:
			if !ok {
				heartbeats = nil
				continue
			}
			state.RegisterHeartbeat(heartbeat, now)
		case valid, ok := <-outcomes:
			if !ok {
				outcomes = nil
				continue
			}
			stats := state.agentStats("agent")
			state.updateOutcomeForecast(stats, 100, false, !valid, !valid, valid, now)
		case _, ok := <-leases:
			if !ok {
				leases = nil
				continue
			}
			_ = state.DueTasks(now)
		}
	}
	stats := state.Agents["agent"]
	if stats == nil || stats.ForecastObservations != 100 || stats.ForecastHeartbeatObservations != 100 {
		t.Fatalf("serialized forecast lost updates: %+v", stats)
	}
}
