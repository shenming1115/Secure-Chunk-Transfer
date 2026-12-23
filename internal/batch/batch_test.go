package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/qos"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

type fixture struct {
	root, source, state, dest string
	plan                      *Plan
	secret                    []byte
}

func newFixture(t *testing.T, names map[string]string) fixture {
	t.Helper()
	root := t.TempDir()
	f := fixture{root: root, source: filepath.Join(root, "source"), state: filepath.Join(root, "state"), dest: filepath.Join(root, "dest"), secret: []byte("test-private-batch-secret")}
	if err := os.MkdirAll(f.source, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range names {
		p := filepath.Join(f.source, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Prepare(context.Background(), PrepareOptions{SourceRoot: f.source, StateRoot: f.state, ChunkSize: 4, MaxInFlight: 1}, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	f.plan = p
	return f
}
func TestPlanAndFileManifestAuthentication(t *testing.T) {
	f := newFixture(t, map[string]string{"a.txt": "alpha", "nested/b.txt": "beta"})
	if _, err := Load(f.state, f.secret); err != nil {
		t.Fatal(err)
	}
	changed := *f.plan
	changed.Entries = append([]Entry(nil), f.plan.Entries...)
	changed.Entries[0].RelativePath = "other.txt"
	if err := storageutil.WriteJSON(filepath.Join(f.state, "batch.json"), ".test-", changed); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(f.state, f.secret); err == nil {
		t.Fatal("tampered batch path accepted")
	}
	if err := storageutil.WriteJSON(filepath.Join(f.state, "batch.json"), ".test-", f.plan); err != nil {
		t.Fatal(err)
	}
	foreign, err := LoadFile(f.state, f.plan.Entries[1], f.secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := storageutil.WriteJSON(filepath.Join(f.state, "files", f.plan.Entries[0].TaskID, "manifest.json"), ".test-", foreign); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(f.state, f.secret); err == nil {
		t.Fatal("foreign per-file manifest accepted")
	}
}
func TestPrepareDoesNotRegenerateIdentity(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "payload"})
	if _, err := Prepare(context.Background(), PrepareOptions{SourceRoot: f.source, StateRoot: f.state, ChunkSize: 4, MaxInFlight: 1}, f.secret); err == nil {
		t.Fatal("existing batch overwritten")
	}
	p, err := Load(f.state, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	if p.BatchID != f.plan.BatchID || p.Entries[0].SessionID != f.plan.Entries[0].SessionID {
		t.Fatal("session changed")
	}
}
func TestPrepareRootSelectionDot(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "a"), []byte("a"), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := Prepare(context.Background(), PrepareOptions{SourceRoot: source, StateRoot: filepath.Join(root, "state"), ChunkSize: 4, MaxInFlight: 1, Selected: []string{"."}}, []byte("test-secret"))
	if err != nil || len(p.Entries) != 1 {
		t.Fatalf("root selection failed: %v", err)
	}
}
func TestSkippedVerifiedNonemptyDoesNotNeedFreeSpace(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "nonempty"})
	if err := os.Mkdir(f.dest, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dest, "a"), []byte("nonempty"), 0600); err != nil {
		t.Fatal(err)
	}
	called := false
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := ServeReceiver(ctx, ServeOptions{StateRoot: f.state, Root: f.dest, Listen: "127.0.0.1:0", Conflict: "skip-verified", SpaceCheck: func(string, uint64) error { called = true; return storageutil.ErrInsufficientSpace }}, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("all-verified batch incorrectly requested new disk space")
	}
	if _, err := os.Stat(filepath.Join(f.dest, stagingRelativePath(f.plan.Entries[0]))); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("skip created a staging file")
	}
}
func TestReceiverAggregateSpaceCheckBeforeOutputs(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "12345", "nested/b": "123456789"})
	expected := uint64(5+9+8+2*(1<<20)) + uint64(receiver.DefaultMinFreeDiskBytes)
	called := false
	err := ServeReceiver(context.Background(), ServeOptions{StateRoot: f.state, Root: f.dest, Listen: "127.0.0.1:0", SpaceCheck: func(_ string, n uint64) error {
		called = true
		if n != expected {
			t.Errorf("reservation=%d want %d", n, expected)
		}
		return storageutil.ErrInsufficientSpace
	}}, f.secret)
	if !errors.Is(err, storageutil.ErrInsufficientSpace) || !called {
		t.Fatalf("aggregate check: %v", err)
	}
	if _, err := os.Stat(f.dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed preflight created destination")
	}
}

func TestRound5ReceiverQuotaPlanRefusalBeforeOutputs(t *testing.T) {
	for _, mode := range []string{"transfer", "aggregate-temporary"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t, map[string]string{"a": "12345", "b": "123456789"})
			limits := receiver.ResourceLimits{MaxTransferBytes: 4}
			expected := receiver.ErrTransferLimit
			if mode == "aggregate-temporary" {
				limits = receiver.ResourceLimits{MaxTemporaryBytes: 1}
				expected = receiver.ErrTemporaryLimit
			}
			called := false
			err := ServeReceiver(context.Background(), ServeOptions{StateRoot: f.state, Root: f.dest, Listen: "127.0.0.1:0", ReceiverLimits: limits, SpaceCheck: func(string, uint64) error { called = true; return nil }}, f.secret)
			if !errors.Is(err, expected) || called {
				t.Fatalf("pre-output plan refusal: err=%v disk_called=%t", err, called)
			}
			if _, err := os.Stat(f.dest); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("quota refusal created destination: %v", err)
			}
		})
	}
}
func TestPrivateStageNamesAllowPartialSuffixFiles(t *testing.T) {
	f := newFixture(t, map[string]string{"foo": "one", "foo.partial": "two"})
	paths := []string{}
	for _, e := range f.plan.Entries {
		paths = append(paths, e.RelativePath, stagingRelativePath(e))
	}
	if err := validatePathSet(paths); err != nil {
		t.Fatal(err)
	}
	// A signed entry can still choose the private stage name of another task.
	paths = append(paths, stagingRelativePath(f.plan.Entries[0]))
	if err := validatePathSet(paths); err == nil {
		t.Fatal("generated stage collision accepted")
	}
}
func TestCompletionReceiptRequiresAllCommittedAndUnchanged(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "alpha", "nested/b": "beta"})
	r := CompletionReceipt{Version: Version, BatchID: f.plan.BatchID, PlanDigest: f.plan.Digest(), CreatedAt: time.Now().UTC()}
	for _, e := range f.plan.Entries {
		m, err := LoadFile(f.state, e, f.secret)
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(f.dest, filepath.FromSlash(e.RelativePath))
		if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(f.source, filepath.FromSlash(e.RelativePath)))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, data, 0600); err != nil {
			t.Fatal(err)
		}
		r.Files = append(r.Files, CompletedFile{Entry: e, Committed: true, ReceiverStatus: completedStatus(f.plan, m, f.secret)})
	}
	save := func() {
		r.MAC = receiptMAC(&r, f.secret)
		if err := storageutil.WriteJSON(filepath.Join(f.state, "receipt.json"), ".receipt-test-", r); err != nil {
			t.Fatal(err)
		}
	}
	save()
	if _, err := Verify(f.state, f.dest, f.secret); err != nil {
		t.Fatal(err)
	}
	r.Files[1].Committed = false
	save()
	if _, err := Verify(f.state, f.dest, f.secret); err == nil {
		t.Fatal("partial receipt accepted")
	}
	r.Files[1].Committed = true
	status := &r.Files[0].ReceiverStatus
	status.VerifiedChunks = nil
	status.Signature = transfercrypto.SignStatus(f.secret, status.AuthFields())
	save()
	if _, err := Verify(f.state, f.dest, f.secret); err == nil {
		t.Fatal("incomplete signed bitmap accepted")
	}
	m, err := LoadFile(f.state, f.plan.Entries[0], f.secret)
	if err != nil {
		t.Fatal(err)
	}
	r.Files[0].ReceiverStatus = completedStatus(f.plan, m, f.secret)
	save()
	if err := os.WriteFile(filepath.Join(f.dest, "a"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(f.state, f.dest, f.secret); err == nil {
		t.Fatal("changed committed file accepted")
	}
}
func TestStatusRecoveringBitmapAndAuthentication(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "abcdefgh"})
	m, err := LoadFile(f.state, f.plan.Entries[0], f.secret)
	if err != nil {
		t.Fatal(err)
	}
	s := completedStatus(f.plan, m, f.secret)
	s.Lifecycle = "recovering"
	s.FinalFileVerified = false
	s.CompletedChunks = 1
	s.VerifiedChunks = []int{0}
	s.Signature = transfercrypto.SignStatus(f.secret, s.AuthFields())
	if err := validateStatus(s, m, f.secret); err != nil {
		t.Fatal(err)
	}
	s.VerifiedChunks = []int{0, 0}
	s.CompletedChunks = 2
	s.Signature = transfercrypto.SignStatus(f.secret, s.AuthFields())
	if err := validateStatus(s, m, f.secret); err == nil {
		t.Fatal("duplicate bitmap accepted")
	}
}
func TestAuthenticatedHeartbeatRejectsReplayAndUnknown(t *testing.T) {
	now := time.Now().UTC()
	key := []byte("private-agent-key")
	keys := map[string][]byte{"a": key}
	seen := map[string]time.Time{}
	h := protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "a", Timestamp: now}
	if acceptHeartbeat(h, keys, true, time.Second, seen, now) {
		t.Fatal("unsigned heartbeat accepted")
	}
	h.Signature = transfercrypto.SignHeartbeat(key, h)
	if !acceptHeartbeat(h, keys, true, time.Second, seen, now) {
		t.Fatal("valid heartbeat rejected")
	}
	if acceptHeartbeat(h, keys, true, time.Second, seen, now) {
		t.Fatal("replayed heartbeat accepted")
	}
	h.AgentID = "unknown"
	h.Timestamp = now.Add(time.Millisecond)
	h.Signature = transfercrypto.SignHeartbeat(key, h)
	if acceptHeartbeat(h, keys, true, time.Second, seen, now) {
		t.Fatal("unknown identity accepted")
	}
	h.AgentID = "a"
	h.Timestamp = now.Add(2 * time.Second)
	h.Signature = transfercrypto.SignHeartbeat(key, h)
	if acceptHeartbeat(h, keys, true, time.Second, seen, now) {
		t.Fatal("future heartbeat accepted")
	}
}
func TestOwnedResultsCannotReleaseAnotherFileOrAttempt(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "abcdefgh", "b": "abcdefgh"})
	runs := []*fileRun{}
	now := time.Now().UTC()
	for _, e := range f.plan.Entries {
		m, err := LoadFile(f.state, e, f.secret)
		if err != nil {
			t.Fatal(err)
		}
		s := scheduler.NewStateWithOptions(m.TotalChunks, 3, time.Second)
		s.MarkPublishedTo(0, "agent-a", now)
		runs = append(runs, &fileRun{Entry: e, Manifest: m, State: s})
	}
	task := makeTask(runs[0], 0, 1, "agent-a", "http://localhost:9000", "http://localhost:9001", f.secret)
	r := protocol.ChunkResult{FileID: task.FileID, SessionID: task.SessionID, ManifestDigest: task.ManifestDigest, ManifestID: task.ManifestID, ChunkIndex: 0, Attempt: 1, AgentID: "agent-a"}
	if !ownedResult(runs[0], r) {
		t.Fatal("owned current result rejected")
	}
	if ownedResult(runs[1], r) {
		t.Fatal("same-content foreign-file result owns permit")
	}
	r.Attempt = 2
	if ownedResult(runs[0], r) {
		t.Fatal("future attempt owns old permit")
	}
	r.Attempt = 1
	r.AgentID = "agent-b"
	if ownedResult(runs[0], r) {
		t.Fatal("foreign Agent owns permit")
	}
	r.AgentID = "agent-a"
	runs[0].State.Chunks[0].State = scheduler.StateCompleted
	if ownedResult(runs[0], r) {
		t.Fatal("duplicate completed result owns permit")
	}
}
func TestSharedAgentGateAppliesAcrossFiles(t *testing.T) {
	cfg := scheduler.DefaultConfig()
	a := scheduler.NewStateWithConfig(1, 3, time.Second, cfg)
	b := scheduler.NewStateWithConfig(1, 3, time.Second, cfg)
	a.SetPolicy(scheduler.PolicyDualTrustAdaptive)
	b.SetPolicy(scheduler.PolicyDualTrustAdaptive)
	b.Agents = a.Agents
	now := time.Now().UTC()
	a.RegisterHeartbeat(protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "agent", Timestamp: now, Status: "ready", Capacity: 1, MaxConcurrency: 1, AvailableSlots: 1}, now)
	agent, reason, ok := a.SelectAgentForChunk(0, 4, now, time.Second)
	if !ok || agent != "agent" || reason == "fallback_no_healthy_agent" {
		t.Fatalf("healthy Agent not eligible: %s %s", agent, reason)
	}
	a.MarkPublishedTo(0, agent, now)
	agent, reason, ok = b.SelectAgentForChunk(0, 4, now, time.Second)
	if ok && agent != "" && reason != "fallback_no_healthy_agent" {
		t.Fatal("another file bypassed shared Agent capacity")
	}
	stats := a.Agents["agent"]
	stats.ActiveAssignments = 0
	stats.Quarantined = true
	stats.QuarantinedUntil = now.Add(time.Hour)
	agent, reason, ok = b.SelectAgentForChunk(0, 4, now, time.Second)
	if ok && agent != "" && reason != "fallback_no_healthy_agent" {
		t.Fatal("another file bypassed shared quarantine")
	}
}
func TestRoleLockReleasedAfterClose(t *testing.T) {
	root := t.TempDir()
	unlock, err := lockRole(root, "run")
	if err != nil {
		t.Fatal(err)
	}
	if other, err := lockRole(root, "run"); err == nil {
		other()
		t.Fatal("concurrent coordinator lock accepted")
	}
	unlock()
	second, err := lockRole(root, "run")
	if err != nil {
		t.Fatal(err)
	}
	second()
}
func TestBatchRejectsAdvancedManifest(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "abcd"})
	e := f.plan.Entries[0]
	m, err := manifest.GenerateV3(context.Background(), filepath.Join(f.source, "a"), 4, e.SessionID, "v1", "default", f.secret, manifest.GenerateOptions{VerificationMode: manifest.VerificationFullList})
	if err != nil {
		t.Fatal(err)
	}
	if err := storageutil.WriteJSON(filepath.Join(f.state, "files", e.TaskID, "manifest.json"), ".test-", m); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(f.state, e, f.secret); err == nil {
		t.Fatal("v3 was silently downgraded")
	}
}
func TestTaskOptionsAreSigned(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "a"})
	e := f.plan.Entries[0]
	e.Priority = qos.PriorityUrgent
	copy := *f.plan
	copy.Entries = append([]Entry(nil), f.plan.Entries...)
	copy.Entries[0] = e
	if err := storageutil.WriteJSON(filepath.Join(f.state, "batch.json"), ".test-", copy); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(f.state, f.secret); err == nil {
		t.Fatal("priority tampering accepted")
	}
}

func TestBatchReceiverSnapshotClearsMissingProvenancePreservesGlobalSecurity(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "abcdefghijk"})
	m, err := LoadFile(f.state, f.plan.Entries[0], f.secret)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	s := scheduler.NewStateWithOptions(m.TotalChunks, 3, time.Second)
	s.RegisterAgent("agent", "ready", now)
	stats := s.Agents["agent"]
	stats.SecurityTrust = .4
	stats.Quarantined = true
	stats.QuarantinedUntil = now.Add(time.Hour)
	stats.SecurityObservations = 3
	stats.SecurityEvidence = []scheduler.EvidenceRecord{{ID: "history", Class: scheduler.EvidenceSecurity, Reason: "hash_mismatch"}}
	s.ProcessedResults["previous-receipt"] = true
	s.FinalFileVerified = true
	for i, ch := range s.Chunks {
		ch.ExpectedSize = m.Chunks[i].Size
		ch.State = scheduler.StateCompleted
		ch.Attempt = 2
		ch.AssignedAgent = "agent"
		ch.AssignedDomain = "rack-a"
		ch.CompletedAt = now.Add(-time.Hour)
		ch.ReceiptVerified = true
		ch.DurationMS = 17
		ch.AvoidAgents["prior-bad-agent"] = struct{}{}
	}
	group := 0
	s.Chunks[1].ReconstructedFrom = &group
	s.Chunks[2].State = scheduler.StateFailed
	s.Chunks[2].Attempt = 3
	s.Chunks[2].LeaseDeadline = now.Add(time.Minute)
	savedValid, _ := json.Marshal(s.Chunks[0])
	savedSecurity, _ := json.Marshal(stats)
	status := completedStatus(f.plan, m, f.secret)
	status.Lifecycle = "recovering"
	status.FinalFileVerified = false
	status.ActualFinalFileHash = ""
	status.CompletedChunks = 1
	status.VerifiedChunks = []int{0}
	status.Signature = transfercrypto.SignStatus(f.secret, status.AuthFields())
	if err := reconcileFileState(s, m, status, f.secret, 3, now); err != nil {
		t.Fatal(err)
	}
	restoredValid, _ := json.Marshal(s.Chunks[0])
	restoredSecurity, _ := json.Marshal(stats)
	if !bytes.Equal(savedValid, restoredValid) {
		t.Fatal("Receiver-verified receipt provenance changed")
	}
	if !bytes.Equal(savedSecurity, restoredSecurity) {
		t.Fatal("shared Agent security/evidence changed")
	}
	for _, i := range []int{1, 2} {
		ch := s.Chunks[i]
		if ch.State != scheduler.StatePending || ch.AssignedAgent != "" || ch.AssignedDomain != "" || ch.ReceiptVerified || !ch.CompletedAt.IsZero() || !ch.LeaseDeadline.IsZero() || ch.ReconstructedFrom != nil || ch.DurationMS != 0 {
			t.Fatalf("missing chunk retained stale completion attribution: %+v", ch)
		}
		if len(ch.AvoidAgents) != 1 {
			t.Fatal("avoid history was erased")
		}
	}
	if s.FinalFileVerified || !s.ProcessedResults["previous-receipt"] || s.MaxAttempts != 6 || s.Chunks[1].Attempt != 2 || s.Chunks[2].Attempt != 3 {
		t.Fatal("resume trusted stale final success or erased monotonic/history state")
	}
	if attempt, ok := s.MarkPublishedTo(2, "replacement-agent", now); !ok || attempt != 4 {
		t.Fatalf("failed chunk reused an attempt: %d %t", attempt, ok)
	}
}

func TestBatchReceiverSnapshotRejectsOverflowAndUnauthenticatedStatusWithoutMutation(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "abcd"})
	m, err := LoadFile(f.state, f.plan.Entries[0], f.secret)
	if err != nil {
		t.Fatal(err)
	}
	s := scheduler.NewStateWithOptions(1, 3, time.Second)
	s.Chunks[0].State = scheduler.StateFailed
	s.Chunks[0].Attempt = int(^uint(0)>>1) - 1
	s.Chunks[0].AssignedDomain = "historic-rack"
	s.Chunks[0].CompletedAt = time.Now().UTC()
	status := completedStatus(f.plan, m, f.secret)
	before, _ := json.Marshal(s)
	if err := reconcileFileState(s, m, status, f.secret, 2, time.Now().UTC()); err == nil {
		t.Fatal("overflow retry budget accepted")
	}
	after, _ := json.Marshal(s)
	if !bytes.Equal(before, after) {
		t.Fatal("overflow rejection mutated recovery state")
	}
	status.Signature = "invalid"
	if err := reconcileFileState(s, m, status, f.secret, 1, time.Now().UTC()); err == nil {
		t.Fatal("unauthenticated status accepted")
	}
	after, _ = json.Marshal(s)
	if !bytes.Equal(before, after) {
		t.Fatal("unauthenticated Receiver status mutated recovery state")
	}
}
