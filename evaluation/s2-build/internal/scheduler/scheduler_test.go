package scheduler

import (
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
)

const schedulerTestSecret = "dev-secret"

func TestTimeoutRequeuesInProgressChunk(t *testing.T) {
	now := time.Unix(100, 0)
	state := NewStateWithOptions(1, 3, time.Second)
	attempt, ok := state.MarkPublished(0, now)
	if !ok || attempt != 1 {
		t.Fatalf("attempt = %d ok=%t, want attempt 1", attempt, ok)
	}

	due := state.DueTasks(now.Add(2 * time.Second))
	if len(due) != 1 || due[0] != 0 {
		t.Fatalf("due = %v, want [0]", due)
	}
	if state.Chunks[0].State != StatePending {
		t.Fatalf("state = %s, want pending", state.Chunks[0].State)
	}
	if got := state.Chunks[0].LeaseDeadline; !got.Equal(now.Add(time.Second)) {
		t.Fatalf("lease deadline = %s, want %s", got, now.Add(time.Second))
	}

	attempt, ok = state.MarkPublished(0, now.Add(2*time.Second))
	if !ok || attempt != 2 {
		t.Fatalf("attempt = %d ok=%t, want attempt 2", attempt, ok)
	}
}

func TestReceiptFinalFlagCannotBypassCoordinatorCompletionState(t *testing.T) {
	m := testSchedulerManifest()
	state := NewStateWithOptions(m.TotalChunks, 3, time.Second)
	state.MarkPublishedTo(0, "agent-a", time.Unix(100, 0))
	result := completedResult(m, 0, 1, "agent-a")
	result.Receipt.FinalFileHash = m.FinalFileHash
	result.Receipt.FinalFileVerified = true
	result.Receipt.Signature = transfercrypto.SignReceipt([]byte(schedulerTestSecret), transfercrypto.ReceiptAuthFields{
		FileID: result.Receipt.FileID, SessionID: result.Receipt.SessionID,
		Index: result.Receipt.ChunkIndex, Attempt: result.Receipt.Attempt,
		AgentID: result.Receipt.AgentID, Status: result.Receipt.Status,
		Reason: result.Receipt.Reason, Nonce: result.Receipt.Nonce,
		Hash: result.Receipt.BLAKE3Hash, FinalFileHash: result.Receipt.FinalFileHash,
		FinalFileVerified: true,
	})
	if err := state.ApplyVerifiedResult(result, m, []byte(schedulerTestSecret), time.Unix(101, 0)); err != nil {
		t.Fatal(err)
	}
	if state.FinalFileVerified {
		t.Fatal("receipt final flag must not mark the coordinator final before every chunk is applied")
	}
	if err := state.ValidateInvariants(m); err != nil {
		t.Fatal(err)
	}
}

func TestTerminalChunkIsNeverRequeued(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(1, 3, time.Second)
	state.MarkPublished(0, now)
	if err := state.ApplyVerifiedResult(completedResult(m, 0, 1, "agent-a"), m, []byte(schedulerTestSecret), now); err != nil {
		t.Fatal(err)
	}

	if due := state.DueTasks(now.Add(10 * time.Second)); len(due) != 0 {
		t.Fatalf("due = %v, want no terminal requeue", due)
	}
	if _, ok := state.MarkPublished(0, now.Add(10*time.Second)); ok {
		t.Fatal("terminal completed chunk was published again")
	}
}

func TestMaxAttemptsEventuallyMarksChunkFailed(t *testing.T) {
	now := time.Unix(100, 0)
	state := NewStateWithOptions(1, 1, time.Second)
	state.MarkPublished(0, now)

	due := state.DueTasks(now.Add(2 * time.Second))
	if len(due) != 0 {
		t.Fatalf("due = %v, want none", due)
	}
	if state.Chunks[0].State != StateFailed {
		t.Fatalf("state = %s, want failed", state.Chunks[0].State)
	}
}

func TestCompletedResultWithValidCurrentAttemptMarksCompleted(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(1, 3, time.Second)
	state.MarkPublished(0, now)

	err := state.ApplyVerifiedResult(protocol.ChunkResult{
		FileID:         m.FileID,
		SessionID:      m.SessionID,
		ChunkIndex:     0,
		AgentID:        "agent-a",
		Attempt:        1,
		Status:         protocol.ResultCompleted,
		ReceiverStatus: string(protocol.ResultAccepted),
		Receipt:        signedReceipt(m, 0, 1, "agent-a", protocol.ResultAccepted, ""),
		DurationMS:     25,
	}, m, []byte(schedulerTestSecret), now.Add(500*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	if state.Chunks[0].State != StateCompleted {
		t.Fatalf("state = %s, want completed", state.Chunks[0].State)
	}
	if !state.Chunks[0].ReceiptVerified {
		t.Fatal("expected receipt verified")
	}
}

func TestCompletedResultWithStaleAttemptIsIgnored(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(1, 3, time.Second)
	state.MarkPublished(0, now)
	state.DueTasks(now.Add(2 * time.Second))
	state.MarkPublished(0, now.Add(2*time.Second))

	err := state.ApplyVerifiedResult(protocol.ChunkResult{
		FileID:     m.FileID,
		SessionID:  m.SessionID,
		ChunkIndex: 0,
		AgentID:    "agent-a",
		Attempt:    1,
		Status:     protocol.ResultCompleted,
		Receipt:    signedReceipt(m, 0, 1, "agent-a", protocol.ResultAccepted, ""),
	}, m, []byte(schedulerTestSecret), now.Add(3*time.Second))
	if err == nil {
		t.Fatal("expected stale result error")
	}
	if state.Chunks[0].State == StateCompleted {
		t.Fatal("stale result marked chunk completed")
	}
	if state.StaleResults != 1 {
		t.Fatalf("stale results = %d, want 1", state.StaleResults)
	}
}

func TestRejectedResultDoesNotMarkCompleted(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(1, 3, time.Second)
	state.MarkPublished(0, now)

	err := state.ApplyVerifiedResult(protocol.ChunkResult{
		FileID:         m.FileID,
		SessionID:      m.SessionID,
		ChunkIndex:     0,
		AgentID:        "agent-a",
		Attempt:        1,
		Status:         protocol.ResultRejected,
		ReceiverStatus: string(protocol.ResultRejected),
		ReceiverReason: string(protocol.RejectHashMismatch),
		Receipt:        signedReceipt(m, 0, 1, "agent-a", protocol.ResultRejected, string(protocol.RejectHashMismatch)),
	}, m, []byte(schedulerTestSecret), now)
	if err != nil {
		t.Fatal(err)
	}
	if state.Chunks[0].State == StateCompleted {
		t.Fatal("rejected result marked chunk completed")
	}
	if state.Chunks[0].State != StatePending {
		t.Fatalf("state = %s, want pending retry", state.Chunks[0].State)
	}
}

func TestRejectedChunkAvoidsFailedAgentOnNextAttempt(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(1, 3, time.Second)
	state.MarkPublished(0, now)

	err := state.ApplyVerifiedResult(protocol.ChunkResult{
		FileID:     m.FileID,
		SessionID:  m.SessionID,
		ChunkIndex: 0,
		AgentID:    "evil-agent",
		Attempt:    1,
		Status:     protocol.ResultRejected,
		Receipt:    signedReceipt(m, 0, 1, "evil-agent", protocol.ResultRejected, string(protocol.RejectHashMismatch)),
	}, m, []byte(schedulerTestSecret), now)
	if err != nil {
		t.Fatal(err)
	}

	avoid := state.AvoidAgents(0)
	if len(avoid) != 1 || avoid[0] != "evil-agent" {
		t.Fatalf("avoid agents = %v, want [evil-agent]", avoid)
	}
	if !state.Agents["evil-agent"].Suspicious {
		t.Fatal("expected hash mismatch agent to be suspicious")
	}
}

func TestRegisteredAgentsCanBeSelectedForTargetedAssignment(t *testing.T) {
	now := time.Unix(100, 0)
	state := NewStateWithOptions(1, 3, time.Second)
	state.RegisterAgent("agent-a", "ready", now)

	agentID, reason, ok := state.SelectAgent(0, now, time.Second)
	if !ok || agentID != "agent-a" {
		t.Fatalf("selected agent=%q reason=%q ok=%t, want agent-a", agentID, reason, ok)
	}
	attempt, ok := state.MarkPublishedTo(0, agentID, now)
	if !ok || attempt != 1 {
		t.Fatalf("attempt=%d ok=%t, want attempt 1", attempt, ok)
	}
	if got := state.Chunks[0].AssignedAgent; got != "agent-a" {
		t.Fatalf("assigned agent=%q, want agent-a", got)
	}
}

func TestQuarantinedAgentIsNotSelectedWhenHealthyAgentAvailable(t *testing.T) {
	now := time.Unix(100, 0)
	state := NewStateWithOptions(1, 3, time.Second)
	state.RegisterAgent("bad-agent", "ready", now)
	state.RegisterAgent("good-agent", "ready", now)
	state.Agents["bad-agent"].Quarantined = true
	state.Agents["bad-agent"].ReliabilityPenalty = 9

	agentID, _, ok := state.SelectAgent(0, now, time.Second)
	if !ok || agentID != "good-agent" {
		t.Fatalf("selected agent=%q ok=%t, want good-agent", agentID, ok)
	}
}

func TestTemporaryQuarantineExpires(t *testing.T) {
	now := time.Unix(100, 0)
	state := NewStateWithOptions(1, 3, time.Second)
	state.RegisterAgent("agent-a", "ready", now)
	state.Agents["agent-a"].Quarantined = true
	state.Agents["agent-a"].QuarantinedUntil = now.Add(time.Second)
	state.Agents["agent-a"].ReliabilityPenalty = 8

	if agent, _, ok := state.SelectAgent(0, now, 3*time.Second); ok || agent != "" {
		t.Fatalf("selected quarantined agent %q", agent)
	}
	agent, _, ok := state.SelectAgent(0, now.Add(2*time.Second), 3*time.Second)
	if !ok || agent != "agent-a" || state.Agents["agent-a"].Quarantined {
		t.Fatalf("agent=%q ok=%t stats=%+v", agent, ok, state.Agents["agent-a"])
	}
}

func TestPerformanceOnlyDoesNotLearnFromVerificationFailure(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(1, 3, time.Second)
	if err := state.SetPolicy(PolicyPerformanceOnly); err != nil {
		t.Fatal(err)
	}
	state.MarkPublished(0, now)
	err := state.ApplyVerifiedResult(protocol.ChunkResult{
		FileID: m.FileID, SessionID: m.SessionID, ChunkIndex: 0, AgentID: "agent-a",
		Attempt: 1, Status: protocol.ResultRejected,
		Receipt: signedReceipt(m, 0, 1, "agent-a", protocol.ResultRejected, string(protocol.RejectHashMismatch)),
	}, m, []byte(schedulerTestSecret), now)
	if err != nil {
		t.Fatal(err)
	}
	stats := state.Agents["agent-a"]
	if stats.ReliabilityPenalty != 0 || stats.Suspicious || len(state.AvoidAgents(0)) != 0 {
		t.Fatalf("performance-only learned verification trust state: stats=%+v avoid=%v", stats, state.AvoidAgents(0))
	}
}

func TestAvoidedAgentIsNotSelectedWhenAlternativeExists(t *testing.T) {
	now := time.Unix(100, 0)
	state := NewStateWithOptions(1, 3, time.Second)
	state.RegisterAgent("evil-agent", "ready", now)
	state.RegisterAgent("normal-agent", "ready", now)
	state.Chunks[0].AvoidAgents["evil-agent"] = struct{}{}

	agentID, reason, ok := state.SelectAgent(0, now, time.Second)
	if !ok || agentID != "normal-agent" {
		t.Fatalf("selected agent=%q reason=%q ok=%t, want normal-agent", agentID, reason, ok)
	}
	if reason != "healthy_registered_avoiding_prior_failure" {
		t.Fatalf("reason=%q, want healthy_registered_avoiding_prior_failure", reason)
	}
}

func TestRejectedChunkIsReassignedToAnotherRegisteredHealthyAgent(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(1, 3, time.Second)
	state.RegisterAgent("evil-agent", "ready", now)
	state.RegisterAgent("normal-agent", "ready", now)

	state.MarkPublishedTo(0, "evil-agent", now)
	err := state.ApplyVerifiedResult(protocol.ChunkResult{
		FileID:     m.FileID,
		SessionID:  m.SessionID,
		ChunkIndex: 0,
		AgentID:    "evil-agent",
		Attempt:    1,
		Status:     protocol.ResultRejected,
		Receipt:    signedReceipt(m, 0, 1, "evil-agent", protocol.ResultRejected, string(protocol.RejectHashMismatch)),
	}, m, []byte(schedulerTestSecret), now)
	if err != nil {
		t.Fatal(err)
	}

	agentID, _, ok := state.SelectAgent(0, now.Add(100*time.Millisecond), time.Second)
	if !ok || agentID != "normal-agent" {
		t.Fatalf("selected agent=%q ok=%t, want normal-agent", agentID, ok)
	}
}

func TestTargetedResultFromWrongAgentIsStaleAndCannotComplete(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(1, 3, time.Second)
	state.MarkPublishedTo(0, "agent-a", now)

	err := state.ApplyVerifiedResult(completedResult(m, 0, 1, "agent-b"), m, []byte(schedulerTestSecret), now)
	if err == nil {
		t.Fatal("expected wrong targeted agent result to be stale")
	}
	if state.Chunks[0].State == StateCompleted {
		t.Fatal("wrong agent completed targeted chunk")
	}
	if state.StaleResults != 1 {
		t.Fatalf("stale results=%d, want 1", state.StaleResults)
	}
}

func TestTimeoutRequeueAllowsAnotherAgentToComplete(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(1, 3, time.Second)
	state.MarkPublished(0, now)
	state.Chunks[0].AssignedAgent = "slow-agent"

	due := state.DueTasks(now.Add(2 * time.Second))
	if len(due) != 1 {
		t.Fatalf("due = %v, want one requeue", due)
	}
	if state.Agents["slow-agent"].Timeout != 1 {
		t.Fatalf("slow-agent timeouts = %d, want 1", state.Agents["slow-agent"].Timeout)
	}
	if !containsAgent(state.AvoidAgents(0), "slow-agent") {
		t.Fatalf("avoid agents = %v, want slow-agent", state.AvoidAgents(0))
	}

	attempt, ok := state.MarkPublished(0, now.Add(2*time.Second))
	if !ok || attempt != 2 {
		t.Fatalf("attempt = %d ok=%t, want attempt 2", attempt, ok)
	}
	if err := state.ApplyVerifiedResult(completedResult(m, 0, 2, "normal-agent"), m, []byte(schedulerTestSecret), now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if state.Chunks[0].State != StateCompleted {
		t.Fatalf("state = %s, want completed", state.Chunks[0].State)
	}
}

func TestMissingOrInvalidReceiptDoesNotMarkCompleted(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(1, 3, time.Second)
	state.MarkPublished(0, now)

	err := state.ApplyVerifiedResult(protocol.ChunkResult{
		FileID:     m.FileID,
		SessionID:  m.SessionID,
		ChunkIndex: 0,
		AgentID:    "agent-a",
		Attempt:    1,
		Status:     protocol.ResultCompleted,
	}, m, []byte(schedulerTestSecret), now)
	if err == nil {
		t.Fatal("expected missing receipt error")
	}
	if state.Chunks[0].State == StateCompleted {
		t.Fatal("missing receipt marked completed")
	}
}

func TestForgedCompletedResultIncrementsSuspiciousStats(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(1, 3, time.Second)
	state.MarkPublished(0, now)

	err := state.ApplyVerifiedResult(protocol.ChunkResult{
		FileID:     m.FileID,
		SessionID:  m.SessionID,
		ChunkIndex: 0,
		AgentID:    "forged-agent",
		Attempt:    1,
		Status:     protocol.ResultCompleted,
	}, m, []byte(schedulerTestSecret), now)
	if err == nil {
		t.Fatal("expected missing receipt error")
	}
	if state.Chunks[0].State == StateCompleted {
		t.Fatal("forged completed result marked completed")
	}
	if state.Agents["forged-agent"].Failed != 1 {
		t.Fatalf("failed = %d, want 1", state.Agents["forged-agent"].Failed)
	}
}

func TestResultStatusAndReceiptStatusConflictDoesNotComplete(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(1, 3, time.Second)
	state.MarkPublished(0, now)

	err := state.ApplyVerifiedResult(protocol.ChunkResult{
		FileID:     m.FileID,
		SessionID:  m.SessionID,
		ChunkIndex: 0,
		AgentID:    "agent-a",
		Attempt:    1,
		Status:     protocol.ResultCompleted,
		Receipt:    signedReceipt(m, 0, 1, "agent-a", protocol.ResultRejected, string(protocol.RejectHashMismatch)),
	}, m, []byte(schedulerTestSecret), now)
	if err == nil {
		t.Fatal("expected receipt status conflict error")
	}
	if state.Chunks[0].State == StateCompleted {
		t.Fatal("conflicting receipt marked completed")
	}
}

func TestReceiptMetadataMismatchDoesNotComplete(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(2, 3, time.Second)
	state.MarkPublished(0, now)

	receipt := signedReceipt(m, 0, 1, "agent-a", protocol.ResultAccepted, "")
	receipt.BLAKE3Hash = m.Chunks[1].BLAKE3Hash
	err := state.ApplyVerifiedResult(protocol.ChunkResult{
		FileID:     m.FileID,
		SessionID:  m.SessionID,
		ChunkIndex: 0,
		AgentID:    "agent-a",
		Attempt:    1,
		Status:     protocol.ResultCompleted,
		Receipt:    receipt,
	}, m, []byte(schedulerTestSecret), now)
	if err == nil {
		t.Fatal("expected receipt metadata mismatch error")
	}
	if state.Chunks[0].State == StateCompleted {
		t.Fatal("mismatched receipt marked completed")
	}
}

func TestLateResultAfterCompletionDoesNotOverwriteCompletedState(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(1, 3, time.Second)
	state.MarkPublished(0, now)
	if err := state.ApplyVerifiedResult(completedResult(m, 0, 1, "agent-a"), m, []byte(schedulerTestSecret), now); err != nil {
		t.Fatal(err)
	}

	err := state.ApplyVerifiedResult(protocol.ChunkResult{
		FileID:     m.FileID,
		SessionID:  m.SessionID,
		ChunkIndex: 0,
		AgentID:    "agent-b",
		Attempt:    1,
		Status:     protocol.ResultFailed,
		Error:      "late failure",
	}, m, []byte(schedulerTestSecret), now.Add(time.Second))
	if err == nil {
		t.Fatal("expected stale result error")
	}
	if state.Chunks[0].State != StateCompleted {
		t.Fatalf("state = %s, want completed", state.Chunks[0].State)
	}
}

func TestDuplicateResultIsIdempotentForTerminalState(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(1, 3, time.Second)
	state.MarkPublished(0, now)
	result := completedResult(m, 0, 1, "agent-a")
	if err := state.ApplyVerifiedResult(result, m, []byte(schedulerTestSecret), now); err != nil {
		t.Fatal(err)
	}
	if err := state.ApplyVerifiedResult(result, m, []byte(schedulerTestSecret), now); err == nil {
		t.Fatal("expected duplicate terminal result to be stale")
	}
	if state.Chunks[0].State != StateCompleted {
		t.Fatalf("state = %s, want completed", state.Chunks[0].State)
	}
}

func TestPerAgentStatsCountCompletedRejectedFailedTimeoutsAndStale(t *testing.T) {
	now := time.Unix(100, 0)
	m := testSchedulerManifest()
	state := NewStateWithOptions(4, 2, time.Second)

	state.MarkPublished(0, now)
	_ = state.ApplyVerifiedResult(completedResult(m, 0, 1, "agent-a"), m, []byte(schedulerTestSecret), now)

	state.MarkPublished(1, now)
	_ = state.ApplyVerifiedResult(protocol.ChunkResult{
		FileID:     m.FileID,
		SessionID:  m.SessionID,
		ChunkIndex: 1,
		AgentID:    "agent-a",
		Attempt:    1,
		Status:     protocol.ResultRejected,
		Receipt:    signedReceipt(m, 1, 1, "agent-a", protocol.ResultRejected, string(protocol.RejectHashMismatch)),
	}, m, []byte(schedulerTestSecret), now)

	state.MarkPublished(2, now)
	_ = state.ApplyVerifiedResult(protocol.ChunkResult{
		FileID:     m.FileID,
		SessionID:  m.SessionID,
		ChunkIndex: 2,
		AgentID:    "agent-b",
		Attempt:    1,
		Status:     protocol.ResultFailed,
		Error:      "network error",
	}, m, []byte(schedulerTestSecret), now)

	state.MarkPublished(3, now)
	state.Chunks[3].AssignedAgent = "agent-b"
	state.DueTasks(now.Add(2 * time.Second))
	_ = state.ApplyVerifiedResult(completedResult(m, 0, 1, "agent-c"), m, []byte(schedulerTestSecret), now)

	if state.Agents["agent-a"].Completed != 1 || state.Agents["agent-a"].Rejected != 1 {
		t.Fatalf("agent-a stats = %+v", state.Agents["agent-a"])
	}
	if state.Agents["agent-b"].Failed != 1 || state.Agents["agent-b"].Timeout != 1 {
		t.Fatalf("agent-b stats = %+v", state.Agents["agent-b"])
	}
	if state.StaleResults != 1 {
		t.Fatalf("stale = %d, want 1", state.StaleResults)
	}
}

func TestRequeuedTaskIncrementsAttempt(t *testing.T) {
	now := time.Unix(100, 0)
	state := NewStateWithOptions(1, 3, time.Second)
	first, _ := state.MarkPublished(0, now)
	state.DueTasks(now.Add(2 * time.Second))
	second, _ := state.MarkPublished(0, now.Add(2*time.Second))

	if first != 1 || second != 2 {
		t.Fatalf("attempts = %d, %d; want 1, 2", first, second)
	}
}

func TestTransportTimeoutDoesNotQuarantineAgent(t *testing.T) {
	now := time.Unix(100, 0)
	state := NewStateWithOptions(1, 20, time.Second)
	state.RegisterAgent("slow-valid", "ready", now)
	for i := 0; i < 10; i++ {
		state.Chunks[0].State = StatePending
		state.MarkPublishedTo(0, "slow-valid", now.Add(time.Duration(i)*2*time.Second))
		state.DueTasks(now.Add(time.Duration(i)*2*time.Second + 1500*time.Millisecond))
	}
	stats := state.Agents["slow-valid"]
	if stats.Quarantined || stats.SecurityFailures != 0 || stats.TransportFailures == 0 {
		t.Fatalf("transport failure incorrectly treated as security failure: %+v", stats)
	}
}

func containsAgent(agents []string, want string) bool {
	for _, agent := range agents {
		if agent == want {
			return true
		}
	}
	return false
}

func completedResult(m *manifest.Manifest, index, attempt int, agentID string) protocol.ChunkResult {
	return protocol.ChunkResult{
		FileID:         m.FileID,
		SessionID:      m.SessionID,
		ChunkIndex:     index,
		AgentID:        agentID,
		Attempt:        attempt,
		Status:         protocol.ResultCompleted,
		ReceiverStatus: string(protocol.ResultAccepted),
		Receipt:        signedReceipt(m, index, attempt, agentID, protocol.ResultAccepted, ""),
		DurationMS:     10,
	}
}

func testSchedulerManifest() *manifest.Manifest {
	return &manifest.Manifest{
		FileID:        "file-1",
		SessionID:     "session-1",
		TotalFileSize: 12,
		ChunkSize:     3,
		TotalChunks:   4,
		FinalFileHash: "final",
		Chunks: []protocol.Chunk{
			{Index: 0, Offset: 0, Size: 3, BLAKE3Hash: "hash-0", Nonce: "nonce-0"},
			{Index: 1, Offset: 3, Size: 3, BLAKE3Hash: "hash-1", Nonce: "nonce-1"},
			{Index: 2, Offset: 6, Size: 3, BLAKE3Hash: "hash-2", Nonce: "nonce-2"},
			{Index: 3, Offset: 9, Size: 3, BLAKE3Hash: "hash-3", Nonce: "nonce-3"},
		},
	}
}

func signedReceipt(m *manifest.Manifest, index, attempt int, agentID string, status protocol.ChunkResultStatus, reason string) *protocol.Receipt {
	chunk := m.Chunks[index]
	receipt := &protocol.Receipt{
		FileID:     m.FileID,
		SessionID:  m.SessionID,
		ChunkIndex: index,
		Attempt:    attempt,
		AgentID:    agentID,
		Status:     string(status),
		Reason:     reason,
		Nonce:      chunk.Nonce,
		BLAKE3Hash: chunk.BLAKE3Hash,
	}
	receipt.Signature = transfercrypto.SignReceipt([]byte(schedulerTestSecret), transfercrypto.ReceiptAuthFields{
		FileID:    receipt.FileID,
		SessionID: receipt.SessionID,
		Index:     receipt.ChunkIndex,
		Attempt:   receipt.Attempt,
		AgentID:   receipt.AgentID,
		Status:    receipt.Status,
		Reason:    receipt.Reason,
		Nonce:     receipt.Nonce,
		Hash:      receipt.BLAKE3Hash,
	})
	return receipt
}
