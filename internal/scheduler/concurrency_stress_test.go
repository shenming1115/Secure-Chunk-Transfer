package scheduler

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestSimultaneousLeaseExpiryChargesEachChunkExactlyOnce(t *testing.T) {
	now := time.Unix(100, 0)
	state := NewStateWithOptions(64, 4, time.Second)
	for index := 0; index < 64; index++ {
		state.MarkPublishedTo(index, "dead", now)
	}
	due := state.DueTasks(now.Add(time.Second + time.Millisecond))
	if len(due) != 64 || state.Timeouts != 64 || state.Requeues != 64 {
		t.Fatalf("mass expiry mismatch due=%d timeouts=%d requeues=%d", len(due), state.Timeouts, state.Requeues)
	}
	if again := state.DueTasks(now.Add(2 * time.Second)); len(again) != 64 || state.Timeouts != 64 || state.Requeues != 64 {
		t.Fatalf("pending scan double charged: due=%d timeouts=%d requeues=%d", len(again), state.Timeouts, state.Requeues)
	}
}

func TestLateOriginalResultRacingReassignmentCannotDoubleComplete(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(1, 4, time.Second)
	state.MarkPublishedTo(0, "slow", now)
	state.DueTasks(now.Add(2 * time.Second))
	state.MarkPublishedTo(0, "good", now.Add(2*time.Second))
	late := completedResult(m, 0, 1, "slow")
	if err := state.ApplyVerifiedResult(late, m, []byte(schedulerTestSecret), now.Add(2500*time.Millisecond)); !errors.Is(err, ErrStaleResult) {
		t.Fatalf("late original result=%v", err)
	}
	current := completedResult(m, 0, 2, "good")
	if err := state.ApplyVerifiedResult(current, m, []byte(schedulerTestSecret), now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if state.TerminalCount() != 1 || state.Agents["good"].Completed != 1 || state.LateResultsRejected != 1 {
		t.Fatalf("double completion or lost late metric: %+v", state)
	}
}

func TestDuplicatePublishIsPreventedWithoutRetryCharge(t *testing.T) {
	now := time.Unix(100, 0)
	state := NewStateWithOptions(1, 4, time.Second)
	state.MarkPublishedTo(0, "a", now)
	if _, ok := state.MarkPublishedTo(0, "b", now); ok {
		t.Fatal("duplicate in-progress publication accepted")
	}
	if state.OriginalAssignments != 1 || state.RetryAttempts != 0 || state.DuplicateRetriesPrevented != 1 {
		t.Fatalf("duplicate retry accounting: %+v", state)
	}
}

func TestCheckpointAfterMassTimeoutPreservesEveryPendingChunk(t *testing.T) {
	now := time.Unix(100, 0)
	state := NewStateWithOptions(32, 4, time.Second)
	for index := 0; index < 32; index++ {
		state.MarkPublishedTo(index, "dead", now)
	}
	state.DueTasks(now.Add(2 * time.Second))
	path := filepath.Join(t.TempDir(), "checkpoint.json")
	if err := SaveCheckpoint(path, "file", "session", state); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadCheckpoint(path, "file", "session")
	if err != nil {
		t.Fatal(err)
	}
	if due := loaded.DueTasks(now.Add(3 * time.Second)); len(due) != 32 {
		t.Fatalf("pending chunks lost across checkpoint: %d", len(due))
	}
	if loaded.Timeouts != 32 || loaded.Requeues != 32 || loaded.OriginalAssignments != 32 {
		t.Fatalf("checkpoint counters corrupted: %+v", loaded)
	}
}
