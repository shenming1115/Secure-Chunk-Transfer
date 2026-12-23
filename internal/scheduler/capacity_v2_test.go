package scheduler

import (
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
)

func TestCapacityV2DefensiveBoundsAndReplicaEligibility(t *testing.T) {
	now := time.Now()
	state := NewStateWithConfig(2, 3, time.Second, DefaultConfig())
	state.RegisterHeartbeat(protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "malformed", Status: "ready", MaxConcurrency: 1_000_000, InFlight: -9, AvailableSlots: 999, QueueDepth: -3, CPUPressure: 5, MemoryPressure: -2}, now)
	bad := state.Agents["malformed"]
	if bad.Capacity != state.Config.MaxInFlightPerAgent || bad.HeartbeatInFlight != bad.Capacity || bad.AvailableSlots != 0 || bad.QueueDepth != 0 || bad.CPUPressure != 1 || bad.MemoryPressure != 0 {
		t.Fatalf("malformed report not clamped: %+v", bad)
	}

	state.RegisterHeartbeat(protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "replica", Status: "ready", MaxConcurrency: 2, AvailableSlots: 2, Capabilities: []string{"chunk-transfer", "replica-inventory"}, ReplicaChunks: []int{1}}, now)
	if agent, _, ok := state.SelectAgentForChunk(0, 1, now, time.Second); ok && agent == "replica" {
		t.Fatal("agent without requested replica selected")
	}
	agent, _, ok := state.SelectAgentForChunk(1, 1, now, time.Second)
	if !ok || agent != "replica" {
		t.Fatalf("eligible replica agent not selected: %q %t", agent, ok)
	}
}

func TestCapacityCannotOverrideQuarantine(t *testing.T) {
	now := time.Now()
	state := NewState(1)
	state.RegisterHeartbeat(protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "evil", Status: "ready", MaxConcurrency: 2, AvailableSlots: 2}, now)
	stats := state.Agents["evil"]
	stats.Quarantined = true
	stats.AgentState = AgentQuarantined
	stats.QuarantinedUntil = now.Add(time.Hour)
	if agent, _, ok := state.SelectAgent(0, now, time.Second); ok || agent != "" {
		t.Fatal("quarantined high-capacity agent was selected")
	}
}
