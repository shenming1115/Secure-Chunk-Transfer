package batch

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/scheduler"
)

func controlGenerationFile(t *testing.T, s *ControlStore) os.FileInfo {
	t.Helper()
	info, err := os.Stat(filepath.Join(s.root, "control.json"))
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestControlPulseCoalescesWritesButReadsCommands(t *testing.T) {
	s, owner, _, _ := controlFixture(t)
	v, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	now := v.Heartbeat
	s.clock = func() time.Time { return now }
	original := controlGenerationFile(t, s)
	for i := 1; i <= 9; i++ {
		v, err = s.Pulse(owner, now.Add(time.Duration(i)*100*time.Millisecond))
		if err != nil || !v.Heartbeat.Equal(now) || !os.SameFile(original, controlGenerationFile(t, s)) {
			t.Fatalf("idle pulse replaced durable state: %s %v", v.Heartbeat, err)
		}
	}
	// A separate controller commits a command between idle pulses. Every pulse
	// must observe it immediately even when a heartbeat write is not due.
	other, err := OpenControl(s.root, s.plan, []byte("independent-control-token-32bytes-long"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = other.Command("", "pause", v.Generation, now.Add(900*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	commandFile := controlGenerationFile(t, s)
	v, err = s.Pulse(owner, now.Add(950*time.Millisecond))
	if err != nil || v.Batch.Phase != "paused" || !os.SameFile(commandFile, controlGenerationFile(t, s)) {
		t.Fatalf("coalesced pulse missed command or rewrote it: %+v %v", v.Batch, err)
	}
	v, err = s.Pulse(owner, now.Add(controlPulseInterval))
	if err != nil || !v.Heartbeat.Equal(now.Add(controlPulseInterval)) || os.SameFile(commandFile, controlGenerationFile(t, s)) {
		t.Fatalf("due heartbeat was not durable: %s %v", v.Heartbeat, err)
	}
	if v.Connected(v.Heartbeat.Add(ControlFreshness + time.Nanosecond)) {
		t.Fatal("heartbeat coalescing extended freshness")
	}
}

func TestControlNoopKeepsDurableGeneration(t *testing.T) {
	s, _, _, _ := controlFixture(t)
	v, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	now := v.Heartbeat
	s.clock = func() time.Time { return now }
	original := controlGenerationFile(t, s)
	if _, err = s.Command("", "resume", v.Generation, now); err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(original, controlGenerationFile(t, s)) {
		t.Fatal("idempotent command replaced unchanged durable control state")
	}
	// Authentication is checked on every no-op, not satisfied by a cache.
	if err = os.WriteFile(filepath.Join(s.root, "control.json"), []byte(`{"version":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Command("", "resume", v.Generation, now); err == nil {
		t.Fatal("idempotent command accepted unauthenticated disk state")
	}
}

func TestControlReserveReturnsCommittedSnapshot(t *testing.T) {
	s, owner, taskID, now := controlFixture(t)
	id, admitted, snapshot, err := s.reserveTask(owner, taskID, controlAssignment(t, s, taskID, 0, 1), now)
	if err != nil || !admitted || snapshot.Reservations[id].Task == nil {
		t.Fatalf("missing committed admission: %v %v", admitted, err)
	}
	reopened, err := s.Snapshot()
	if err != nil || snapshot.MAC != reopened.MAC || reopened.Reservations[id].Attempt != 1 {
		t.Fatalf("returned snapshot differs from durable intent: %v", err)
	}
	if _, err = s.Command("", "pause", snapshot.Generation, snapshot.Heartbeat); err != nil {
		t.Fatal(err)
	}
	v, err := s.Pulse(owner, snapshot.Heartbeat)
	if err != nil || v.Batch.Phase != "draining" || v.InFlight("") != 1 {
		t.Fatalf("racing command revoked committed reservation: %+v %v", v.Batch, err)
	}
}

func TestPublicationPersistsAttemptWithoutRewritingUnchangedProgress(t *testing.T) {
	f := newFixture(t, map[string]string{"one": "abcdefgh"})
	e := f.plan.Entries[0]
	m, err := LoadFile(f.state, e, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	global := scheduler.NewStateWithConfig(0, 3, time.Second, scheduler.DefaultConfig())
	file := &fileRun{Entry: e, Manifest: m, State: scheduler.NewStateWithConfig(m.TotalChunks, 3, time.Second, scheduler.DefaultConfig()), Expiry: f.plan.ExpiresAt}
	file.State.Agents = global.Agents
	files := []*fileRun{file}
	if err = persist(f.plan, files, global, f.state, f.secret); err != nil {
		t.Fatal(err)
	}
	progressPath := filepath.Join(f.state, "progress.json")
	original, err := os.Stat(progressPath)
	if err != nil {
		t.Fatal(err)
	}
	if attempt, ok := file.State.MarkPublishedTo(0, "agent", time.Now().UTC()); !ok || attempt != 1 {
		t.Fatal("fixture publication failed")
	}
	if err = persistChanged(f.plan, files, global, f.state, f.secret, file); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(progressPath)
	if err != nil || !os.SameFile(original, after) {
		t.Fatal("publication rewrote unchanged progress")
	}
	restored, err := scheduler.LoadCheckpointWithMetadata(filepath.Join(f.state, "files", e.TaskID, "coordinator.checkpoint.json"), m.FileID, m.SessionID, scheduler.CheckpointMetadata{ManifestDigest: e.ManifestDigest, AuthKey: f.secret})
	if err != nil || restored.Chunks[0].Attempt != 1 || restored.OriginalAssignments != 1 {
		t.Fatalf("publication skipped authoritative attempt checkpoint: %v", err)
	}
	file.State.Chunks[0].State = scheduler.StateCompleted
	file.State.Chunks[0].ReceiptVerified = true
	if err = persistChanged(f.plan, files, global, f.state, f.secret, file); err != nil {
		t.Fatal(err)
	}
	progress, err := Status(f.state, f.secret)
	if err != nil || progress.Files[0].Completed != 1 {
		t.Fatalf("counter transition was not committed: %+v %v", progress, err)
	}
}
