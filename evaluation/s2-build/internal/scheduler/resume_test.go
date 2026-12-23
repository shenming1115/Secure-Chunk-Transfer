package scheduler

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestReceiverSnapshotRequeuesOnlyMissingSavedCompletionsAndFailures(t *testing.T) {
	now := time.Now().UTC()
	s := NewStateWithOptions(4, 3, time.Second)
	s.RegisterAgent("agent", "ready", now)
	stats := s.Agents["agent"]
	stats.SecurityTrust = .8
	stats.SecurityObservations = 2
	stats.OperationalReliability = .9
	stats.OperationalObservations = 3
	stats.Quarantined = true
	stats.QuarantinedUntil = now.Add(time.Hour)
	stats.AgentState = AgentQuarantined
	stats.Assigned = 8
	stats.Completed = 4
	stats.Failed = 2
	stats.SecurityEvidence = []EvidenceRecord{{ID: "history", Class: EvidenceSecurity, Reason: "hash_mismatch"}}
	for _, index := range []int{0, 1} {
		ch := s.Chunks[index]
		ch.State = StateCompleted
		ch.Attempt = 2
		ch.AssignedAgent = "agent"
		ch.AssignedDomain = "rack"
		ch.ReceiptVerified = true
		ch.CompletedAt = now.Add(-time.Minute)
		ch.DurationMS = 23
		ch.LastReason = "accepted"
		ch.AvoidAgents["other"] = struct{}{}
	}
	s.Chunks[2].State = StateFailed
	s.Chunks[2].Attempt = 3
	s.Chunks[2].LastError = "max attempts exceeded"
	s.Chunks[2].AvoidAgents["agent"] = struct{}{}
	s.Chunks[3].Attempt = 1
	s.FinalFileVerified = true
	s.ProcessedResults["historic-result"] = true
	beforeStats, _ := json.Marshal(stats)
	beforeComplete, _ := json.Marshal(s.Chunks[0])
	if err := s.ReconcileReceiverSnapshot([]int{0}, now); err != nil {
		t.Fatal(err)
	}
	afterComplete, _ := json.Marshal(s.Chunks[0])
	if !bytes.Equal(beforeComplete, afterComplete) {
		t.Fatal("valid saved receipt/placement/timing provenance changed")
	}
	for _, index := range []int{1, 2, 3} {
		ch := s.Chunks[index]
		if ch.State != StatePending || ch.ReceiptVerified || ch.AssignedAgent != "" || ch.AssignedDomain != "" || !ch.CompletedAt.IsZero() || !ch.LeaseDeadline.IsZero() || ch.ReconstructedFrom != nil {
			t.Fatalf("missing saved chunk not requeued: %+v", ch)
		}
	}
	if s.FinalFileVerified || !s.ProcessedResults["historic-result"] || s.Chunks[1].Attempt != 2 || s.Chunks[2].Attempt != 3 || len(s.Chunks[1].AvoidAgents) != 1 || len(s.Chunks[2].AvoidAgents) != 1 {
		t.Fatal("resume erased historical attempts/evidence or trusted stale final success")
	}
	afterStats, _ := json.Marshal(stats)
	if !bytes.Equal(beforeStats, afterStats) {
		t.Fatal("Receiver snapshot modified Agent security/history")
	}
	if err := s.GrantResumeAttempts(3); err != nil || s.MaxAttempts != 6 {
		t.Fatalf("resume max=%d err=%v", s.MaxAttempts, err)
	}
	if attempt, ok := s.MarkPublishedTo(2, "other", now); !ok || attempt != 4 {
		t.Fatalf("failed attempt not retried monotonically: %d %t", attempt, ok)
	}
}

func TestReceiverSnapshotFullyValidatesBeforeMutation(t *testing.T) {
	for _, indices := range [][]int{{0, 7}, {0, 0}} {
		s := NewState(2)
		s.MarkPublishedTo(0, "agent", time.Now().UTC())
		s.FinalFileVerified = true
		before, _ := json.Marshal(s)
		if err := s.ReconcileReceiverSnapshot(indices, time.Now()); err == nil {
			t.Fatal("malformed bitmap accepted")
		}
		after, _ := json.Marshal(s)
		if !bytes.Equal(before, after) {
			t.Fatal("malformed bitmap partially changed resume state")
		}
	}
}

func TestResumeAttemptBudgetRejectsOverflowAndInvalidBudgetWithoutMutation(t *testing.T) {
	s := NewState(1)
	s.Chunks[0].Attempt = int(^uint(0)>>1) - 1
	for _, extra := range []int{-1, 0, 2} {
		if err := s.GrantResumeAttempts(extra); err == nil || s.MaxAttempts != 3 {
			t.Fatalf("invalid budget accepted or modified state: extra=%d max=%d err=%v", extra, s.MaxAttempts, err)
		}
	}
	if err := s.GrantResumeAttempts(1); err != nil || s.MaxAttempts != int(^uint(0)>>1) {
		t.Fatalf("valid boundary budget rejected: %v", err)
	}
}

func TestReceiverSnapshotRecoveryDoesNotInventAgentReceipt(t *testing.T) {
	s := NewState(2)
	s.MarkPublishedTo(0, "agent", time.Now().UTC())
	if err := s.ReconcileReceiverSnapshot([]int{0}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if s.Chunks[0].AssignedAgent != "" || s.Chunks[0].LastReason != "receiver_attested_recovery" || !s.Chunks[0].ReceiptVerified || s.Agents["agent"].ActiveAssignments != 0 {
		t.Fatal("Receiver recovery fabricated Agent completion attribution or retained a lease")
	}
}
