package scheduler

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
)

func testInventory(t *testing.T, secret []byte, generation uint64, placements []AgentPlacement) *TrustedInventory {
	t.Helper()
	file := InventoryFile{Version: InventoryVersion, Generation: generation, Agents: placements}
	if err := SignInventoryFile(&file, secret); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(file)
	inventory, err := ParseTrustedInventory(b, secret)
	if err != nil {
		t.Fatal(err)
	}
	return inventory
}

func TestTrustedInventoryAuthenticationAndAtomicGeneration(t *testing.T) {
	secret := []byte("inventory-authentication-secret")
	placements := []AgentPlacement{{AgentID: "a", FailureDomain: "zone-a"}}
	current := testInventory(t, secret, 1, placements)
	if _, err := ParseTrustedInventory([]byte(`{"version":1,"generation":2,"agents":[],"hmac_sha256":"00"}`), secret); err == nil {
		t.Fatal("unauthenticated inventory accepted")
	}
	next := testInventory(t, secret, 2, []AgentPlacement{{AgentID: "a", FailureDomain: "zone-b"}})
	if err := current.Replace(next); err != nil {
		t.Fatal(err)
	}
	if placement, _ := current.Placement("a"); placement.FailureDomain != "zone-b" {
		t.Fatal("atomic inventory replacement did not become active")
	}
	if err := current.Replace(testInventory(t, secret, 1, placements)); err == nil {
		t.Fatal("inventory generation downgrade accepted")
	}
}

func TestDiversityAwareFourPlusTwoPlacementAndControlledDegradation(t *testing.T) {
	now := time.Now().UTC()
	secret := []byte("inventory-authentication-secret")
	placements := []AgentPlacement{{AgentID: "a", FailureDomain: "zone-a"}, {AgentID: "b", FailureDomain: "zone-b"}, {AgentID: "c", FailureDomain: "zone-c"}}
	cfg := DefaultConfig()
	cfg.EnableDiversityScheduling = true
	cfg.DiversityAllowRelaxation = false
	cfg.MaxInFlightPerAgent = 6
	state := NewStateWithConfig(6, 3, time.Minute, cfg)
	state.Inventory = testInventory(t, secret, 1, placements)
	chunks := make([]protocol.Chunk, 6)
	for i := range chunks {
		chunks[i] = protocol.Chunk{Index: i, GroupID: 0, ShardIndex: i, DataShards: 4, ParityShards: 2}
	}
	state.ConfigurePlacement(&manifest.Manifest{StorageProfile: manifest.StorageProfileErasureCoded, ErasureCoding: manifest.ErasureCodingMetadata{DataShards: 4, ParityShards: 2}, Chunks: chunks})
	for _, id := range []string{"a", "b", "c"} {
		state.RegisterHeartbeat(protocol.AgentHeartbeat{AgentID: id, Timestamp: now, Status: "healthy", Capacity: 6}, now)
	}
	counts := map[string]int{}
	for index := 0; index < 6; index++ {
		agent, reason, ok := state.SelectAgent(index, now, time.Minute)
		if !ok {
			t.Fatalf("selection %d failed: %s", index, reason)
		}
		if _, ok := state.MarkPublishedTo(index, agent, now); !ok {
			t.Fatal("failed to mark placement")
		}
		counts[state.Chunks[index].AssignedDomain]++
	}
	if counts["zone-a"] > 2 || counts["zone-b"] > 2 || counts["zone-c"] > 2 {
		t.Fatalf("4+2 domain-loss budget violated: %#v", counts)
	}
	if state.LastDecisionTrace.DegradedDiversity {
		t.Fatalf("three-domain 4+2 placement unexpectedly degraded: %#v", state.LastDecisionTrace)
	}

	degradedCfg := cfg
	degradedCfg.DiversityAllowRelaxation = true
	degraded := NewStateWithConfig(6, 3, time.Minute, degradedCfg)
	degraded.Inventory = testInventory(t, secret, 1, placements[:2])
	degraded.ConfigurePlacement(&manifest.Manifest{StorageProfile: manifest.StorageProfileErasureCoded, ErasureCoding: manifest.ErasureCodingMetadata{DataShards: 4, ParityShards: 2}, Chunks: chunks})
	for _, id := range []string{"a", "b"} {
		degraded.RegisterHeartbeat(protocol.AgentHeartbeat{AgentID: id, Timestamp: now, Status: "healthy", Capacity: 6}, now)
	}
	for index := 0; index < 5; index++ {
		agent, _, ok := degraded.SelectAgent(index, now, time.Minute)
		if !ok {
			t.Fatal("controlled relaxation failed")
		}
		degraded.MarkPublishedTo(index, agent, now)
	}
	if !degraded.LastDecisionTrace.DegradedDiversity || degraded.LastDecisionTrace.ConstraintRelaxation == "" {
		t.Fatal("insufficient domains were not made explicit")
	}
}

func TestDiversityDisabledPreservesBaselineAndRevocationReplacesLease(t *testing.T) {
	now := time.Now().UTC()
	cfg := DefaultConfig()
	cfg.EnableDiversityScheduling = false
	state := NewStateWithConfig(1, 3, time.Minute, cfg)
	for _, id := range []string{"a", "b"} {
		state.RegisterHeartbeat(protocol.AgentHeartbeat{AgentID: id, Timestamp: now, Status: "healthy", Capacity: 2}, now)
	}
	agent, reason, ok := state.SelectAgent(0, now, time.Minute)
	if !ok || agent != "a" || reason != "healthy_registered" {
		t.Fatalf("baseline changed while diversity disabled: %s %s", agent, reason)
	}
	state.MarkPublishedTo(0, agent, now)
	released := state.RevokeAgent(agent, now.Add(time.Second))
	if len(released) != 1 || state.Chunks[0].State != StatePending || state.Chunks[0].AssignedDomain != "" {
		t.Fatal("revocation did not safely release placement")
	}
	replacement, _, ok := state.SelectAgent(0, now.Add(time.Second), time.Minute)
	if !ok || replacement != "b" {
		t.Fatal("revoked Agent received replacement work")
	}
}

func TestConcurrentInventoryReloadAndRead(t *testing.T) {
	secret := []byte("inventory-authentication-secret")
	current := testInventory(t, secret, 1, []AgentPlacement{{AgentID: "a", FailureDomain: "zone-a"}})
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				if placement, ok := current.Placement("a"); !ok || placement.FailureDomain == "" {
					t.Error("atomic inventory read failed")
					return
				}
			}
		}()
	}
	for generation := uint64(2); generation < 20; generation++ {
		zone := "zone-a"
		if generation%2 == 0 {
			zone = "zone-b"
		}
		candidate := testInventory(t, secret, generation, []AgentPlacement{{AgentID: "a", FailureDomain: zone}})
		if err := current.Replace(candidate); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
}
