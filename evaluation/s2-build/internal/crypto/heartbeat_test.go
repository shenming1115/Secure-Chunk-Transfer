package transfercrypto

import (
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
)

func TestHeartbeatSignatureAuthenticatesCapacityAndInventory(t *testing.T) {
	key := []byte("per-agent-heartbeat-key")
	h := protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "agent-a", Timestamp: time.Unix(100, 9).UTC(), Status: "ready", MaxConcurrency: 4, AvailableSlots: 3, QueueDepth: 1, CPUPressure: .2, Capabilities: []string{"replica-inventory", "chunk-transfer"}, ReplicaChunks: []int{4, 1}}
	h.Signature = SignHeartbeat(key, h)
	if !VerifyHeartbeat(key, h) {
		t.Fatal("valid heartbeat rejected")
	}
	for name, mutate := range map[string]func(*protocol.AgentHeartbeat){
		"capacity":  func(v *protocol.AgentHeartbeat) { v.MaxConcurrency++ },
		"slots":     func(v *protocol.AgentHeartbeat) { v.AvailableSlots-- },
		"queue":     func(v *protocol.AgentHeartbeat) { v.QueueDepth++ },
		"pressure":  func(v *protocol.AgentHeartbeat) { v.CPUPressure += .1 },
		"inventory": func(v *protocol.AgentHeartbeat) { v.ReplicaChunks = append(v.ReplicaChunks, 9) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := h
			mutate(&changed)
			if VerifyHeartbeat(key, changed) {
				t.Fatal("tampered heartbeat accepted")
			}
		})
	}
}
