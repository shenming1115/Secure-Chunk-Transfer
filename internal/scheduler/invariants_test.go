package scheduler

import (
	"testing"
	"time"
)

func TestRuntimeInvariantsAcceptVerifiedCompletion(t *testing.T) {
	m := testSchedulerManifest()
	state := NewStateWithOptions(m.TotalChunks, 3, time.Second)
	state.MarkPublishedTo(0, "agent-a", time.Unix(100, 0))
	if err := state.ApplyVerifiedResult(completedResult(m, 0, 1, "agent-a"), m, []byte(schedulerTestSecret), time.Unix(101, 0)); err != nil {
		t.Fatal(err)
	}
	if err := state.ValidateInvariants(m); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeInvariantsRejectUnverifiedCompletedChunk(t *testing.T) {
	m := testSchedulerManifest()
	state := NewStateWithOptions(m.TotalChunks, 3, time.Second)
	state.Chunks[0].State = StateCompleted
	state.Chunks[0].AssignedAgent = "agent-a"
	if err := state.ValidateInvariants(m); err == nil {
		t.Fatal("expected completed-without-receipt invariant failure")
	}
}

func TestRuntimeInvariantsRejectPrematureFinalVerification(t *testing.T) {
	m := testSchedulerManifest()
	state := NewStateWithOptions(m.TotalChunks, 3, time.Second)
	state.FinalFileVerified = true
	if err := state.ValidateInvariants(m); err == nil {
		t.Fatal("expected premature final verification failure")
	}
}

func TestReceiverAttestedRecoveryKeepsDistinctProvenance(t *testing.T) {
	m := testSchedulerManifest()
	state := NewStateWithOptions(m.TotalChunks, 3, time.Second)
	state.MarkPublishedTo(0, "agent-a", time.Unix(100, 0))
	if err := state.ReconcileVerifiedChunks([]int{0}, time.Unix(101, 0)); err != nil {
		t.Fatal(err)
	}
	chunk := state.Chunks[0]
	if chunk.AssignedAgent != "" || chunk.LastReason != "receiver_attested_recovery" {
		t.Fatalf("recovered chunk falsely attributed to agent: %+v", chunk)
	}
	if err := state.ValidateInvariants(m); err != nil {
		t.Fatal(err)
	}

	// A normally completed chunk retains its accepted agent when reconciliation
	// confirms that the receiver still has it.
	state.MarkPublishedTo(1, "agent-b", time.Unix(100, 0))
	if err := state.ApplyVerifiedResult(completedResult(m, 1, 1, "agent-b"), m, []byte(schedulerTestSecret), time.Unix(101, 0)); err != nil {
		t.Fatal(err)
	}
	if err := state.ReconcileVerifiedChunks([]int{1}, time.Unix(102, 0)); err != nil {
		t.Fatal(err)
	}
	if state.Chunks[1].AssignedAgent != "agent-b" {
		t.Fatalf("accepted agent provenance lost: %+v", state.Chunks[1])
	}
}
