package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

func TestWriteNewDataKeyNeverOverwrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.key")
	key := bytes.Repeat([]byte{1}, transfercrypto.DataKeySize)
	if err := writeNewDataKey(path, key); err != nil {
		t.Fatal(err)
	}
	original, _ := os.ReadFile(path)
	if err := writeNewDataKey(path, bytes.Repeat([]byte{2}, transfercrypto.DataKeySize)); err == nil {
		t.Fatal("existing key was overwritten")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(original, after) {
		t.Fatal("existing key content changed")
	}
}

func TestErasureSchedulingRequestsKThenParityOnWithholding(t *testing.T) {
	m := &manifest.Manifest{StorageProfile: manifest.StorageProfileErasureCoded, ErasureCoding: manifest.ErasureCodingMetadata{DataShards: 4, ParityShards: 2}, Chunks: make([]protocol.Chunk, 6)}
	for i := range m.Chunks {
		m.Chunks[i].Index = i
	}
	state := scheduler.NewStateWithOptions(6, 3, time.Second)
	due := state.DueTasks(time.Now())
	selected := selectErasureDueTasks(m, state, due)
	if !reflect.DeepEqual(selected, []int{0, 1, 2, 3}) {
		t.Fatalf("initial selection=%v", selected)
	}
	state.Chunks[0].Attempt = 1
	state.Chunks[0].State = scheduler.StatePending
	for _, index := range []int{1, 2, 3} {
		state.Chunks[index].State = scheduler.StateCompleted
	}
	selected = selectErasureDueTasks(m, state, state.DueTasks(time.Now()))
	if len(selected) != 1 || selected[0] != 4 {
		t.Fatalf("parity was not preferred after withholding: %v", selected)
	}
}

func TestAdaptiveTargetedModeUsesRegisteredAgent(t *testing.T) {
	now := time.Unix(100, 0)
	state := scheduler.NewStateWithOptions(1, 3, time.Second)
	state.RegisterAgent("agent-a", "ready", now)

	target, reason, targeted := selectPublicationTarget(state, 0, now, time.Second, schedulingModeAdaptiveTargeted)
	if !targeted || target != "agent-a" {
		t.Fatalf("target=%q targeted=%t reason=%q, want agent-a targeted", target, targeted, reason)
	}
	if subject := publicationSubject(target, targeted); subject != protocol.TargetedTaskSubject("agent-a") {
		t.Fatalf("subject=%q, want targeted subject", subject)
	}
}

func TestBaselineSharedModeUsesSharedSubject(t *testing.T) {
	now := time.Unix(100, 0)
	state := scheduler.NewStateWithOptions(1, 3, time.Second)
	state.RegisterAgent("agent-a", "ready", now)

	target, reason, targeted := selectPublicationTarget(state, 0, now, time.Second, schedulingModeBaselineShared)
	if targeted || target != "" {
		t.Fatalf("target=%q targeted=%t reason=%q, want shared baseline", target, targeted, reason)
	}
	if reason != "baseline_shared" {
		t.Fatalf("reason=%q, want baseline_shared", reason)
	}
	if subject := publicationSubject(target, targeted); subject != protocol.SubjectChunkTasks {
		t.Fatalf("subject=%q, want shared subject", subject)
	}
}

func TestValidateSchedulingModeRejectsUnknownMode(t *testing.T) {
	for _, mode := range []string{schedulingModeVerificationDriven, schedulingModePerformanceOnly, schedulingModeVerificationOnly} {
		if err := validateSchedulingMode(mode); err != nil {
			t.Fatalf("mode %s: %v", mode, err)
		}
	}
	if err := validateSchedulingMode(schedulingModeAdaptiveTargeted); err != nil {
		t.Fatal(err)
	}
	if err := validateSchedulingMode(schedulingModeBaselineShared); err != nil {
		t.Fatal(err)
	}
	if err := validateSchedulingMode("unsafe-fast"); err == nil {
		t.Fatal("expected invalid mode error")
	}
}

func TestWaitForInitialHeartbeatReturnsOnFirstReadyAgent(t *testing.T) {
	state := scheduler.NewStateWithOptions(1, 3, time.Second)
	heartbeats := make(chan protocol.AgentHeartbeat, 1)
	heartbeats <- protocol.AgentHeartbeat{AgentID: "agent-ready", Status: "ready", Timestamp: time.Unix(100, 0), Capacity: 1}
	waitForInitialHeartbeat(heartbeats, state, time.Hour)
	stats := state.Agents["agent-ready"]
	if stats == nil || !stats.Registered {
		t.Fatal("first ready heartbeat was not registered")
	}
}
