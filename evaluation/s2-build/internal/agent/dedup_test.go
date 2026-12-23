package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
)

type dedupOutcome struct {
	result protocol.ChunkResult
	reused bool
	err    error
}

func dedupTestTask() protocol.ChunkTask {
	return protocol.ChunkTask{FileID: "file", FileVersion: "1", SessionID: "session", ManifestID: "manifest", ManifestDigest: "digest", Attempt: 1, AgentHint: "agent", CapabilityToken: "original-cap", AssignmentSignature: "original-assignment", Chunk: protocol.Chunk{Index: 0, Size: 7}}
}
func dedupTestResult(task protocol.ChunkTask) protocol.ChunkResult {
	now := time.Now().UTC()
	return protocol.ChunkResult{FileID: task.FileID, SessionID: task.SessionID, ManifestID: task.ManifestID, ManifestDigest: task.ManifestDigest, ChunkIndex: task.Chunk.Index, Attempt: task.Attempt, AgentID: "agent", CapabilityToken: task.CapabilityToken, Status: protocol.ResultCompleted, StartedAt: now, CompletedAt: now, Receipt: &protocol.Receipt{Signature: "original-receipt", ContentProof: &protocol.AgentDeliveryClaim{Signature: "original-content-proof"}}}
}

func TestDedupWaitsForRealUploadAndReturnsOriginalEvidence(t *testing.T) {
	payload := []byte("payload")
	sender := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(payload) }))
	defer sender.Close()
	started, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	var uploads atomic.Int64
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if uploads.Add(1) == 1 {
			close(started)
		}
		<-release
		_ = json.NewEncoder(w).Encode(receiver.UploadResponse{Status: protocol.ResultAccepted, Receipt: &protocol.Receipt{Signature: "original-receipt", ContentProof: &protocol.AgentDeliveryClaim{Signature: "original-proof"}}})
	}))
	defer recv.Close()
	defer unblock()
	task := dedupTestTask()
	task.SenderURL, task.ReceiverURL = sender.URL, recv.URL
	worker := NewWorker("agent", nil)
	cache := NewTaskDeduplicator(10, time.Minute)
	run := func() protocol.ChunkResult { return worker.ProcessTask(context.Background(), task) }
	first, second := make(chan dedupOutcome, 1), make(chan dedupOutcome, 1)
	go func() {
		result, reused, err := cache.Execute(context.Background(), "agent", task, run)
		first <- dedupOutcome{result, reused, err}
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("real upload did not start")
	}
	go func() {
		result, reused, err := cache.Execute(context.Background(), "agent", task, run)
		second <- dedupOutcome{result, reused, err}
	}()
	select {
	case outcome := <-second:
		t.Fatalf("duplicate confirmed termination before upload ended: %+v", outcome)
	case <-time.After(40 * time.Millisecond):
	}
	unblock()
	a, b := <-first, <-second
	if a.err != nil || b.err != nil || a.reused || !b.reused || uploads.Load() != 1 {
		t.Fatalf("execution dedup failed: first=%+v second=%+v uploads=%d", a, b, uploads.Load())
	}
	firstBytes, _ := json.Marshal(a.result)
	secondBytes, _ := json.Marshal(b.result)
	if !bytes.Equal(firstBytes, secondBytes) {
		t.Fatal("duplicate changed original terminal evidence")
	}
	b.result.Receipt.ContentProof.Signature = "mutated returned proof"
	third, reused, err := cache.Execute(context.Background(), "agent", task, run)
	if err != nil || !reused || third.Receipt.ContentProof.Signature != "original-proof" || uploads.Load() != 1 {
		t.Fatal("returned result aliases cache or repeat caused another upload")
	}
}

func TestDedupNeverEvictsActiveTaskAndCancelledWaiterCannotConfirmIt(t *testing.T) {
	cache := NewTaskDeduplicator(1, time.Millisecond)
	task := dedupTestTask()
	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan dedupOutcome, 1)
	go func() {
		result, reused, err := cache.Execute(context.Background(), "agent", task, func() protocol.ChunkResult { close(started); <-release; return dedupTestResult(task) })
		done <- dedupOutcome{result, reused, err}
	}()
	<-started
	other := task
	other.Chunk.Index++
	if _, _, err := cache.Execute(context.Background(), "agent", other, func() protocol.ChunkResult { return dedupTestResult(other) }); !errors.Is(err, ErrDedupCapacity) {
		t.Fatalf("active cache entry was evicted: %v", err)
	}
	changed := task
	changed.CapabilityToken = "different-capability"
	if _, _, err := cache.Execute(context.Background(), "agent", changed, func() protocol.ChunkResult { t.Fatal("conflicting task executed"); return protocol.ChunkResult{} }); !errors.Is(err, ErrTaskConflict) {
		t.Fatalf("assignment conflict accepted: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if result, reused, err := cache.Execute(ctx, "agent", task, func() protocol.ChunkResult { t.Fatal("duplicate executed"); return protocol.ChunkResult{} }); !errors.Is(err, context.DeadlineExceeded) || !reused || result.Status != "" {
		t.Fatal("cancelled waiter synthesized a terminal result")
	}
	close(release)
	if outcome := <-done; outcome.err != nil {
		t.Fatal(outcome.err)
	}
}

func TestDedupExpiryRunsAgainInsteadOfInventingCachedCompletion(t *testing.T) {
	cache := NewTaskDeduplicator(2, time.Minute)
	clock := time.Now()
	cache.now = func() time.Time { return clock }
	task := dedupTestTask()
	calls := 0
	run := func() protocol.ChunkResult { calls++; return dedupTestResult(task) }
	if _, reused, err := cache.Execute(context.Background(), "agent", task, run); err != nil || reused {
		t.Fatal("first execution failed")
	}
	clock = clock.Add(2 * time.Minute)
	if _, reused, err := cache.Execute(context.Background(), "agent", task, run); err != nil || reused || calls != 2 {
		t.Fatal("lost cache was mistaken for known terminal execution")
	}
}

func TestDedupInterruptedCallbackDoesNotCreateCompletion(t *testing.T) {
	cache := NewTaskDeduplicator(10, time.Minute)
	task := dedupTestTask()
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected callback interruption")
			}
		}()
		_, _, _ = cache.Execute(context.Background(), "agent", task, func() protocol.ChunkResult { panic("interrupted execution") })
	}()
	run := false
	result, reused, err := cache.Execute(context.Background(), "agent", task, func() protocol.ChunkResult { run = true; return dedupTestResult(task) })
	if err != nil || reused || !run || result.Status != protocol.ResultCompleted {
		t.Fatal("interrupted task was cached as completed")
	}
}

func TestAgentInstanceLockRejectsSameIdentityInAnotherProcess(t *testing.T) {
	if os.Getenv("AGENT_LOCK_TEST_CHILD") == "1" {
		unlock, err := AcquireInstanceLock(os.Getenv("AGENT_LOCK_TEST_DIR"), "agent")
		if err == nil {
			unlock()
			os.Exit(32)
		}
		os.Exit(31)
	}
	dir := filepath.Join(t.TempDir(), "locks")
	unlock, err := AcquireInstanceLock(dir, "agent")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if second, err := AcquireInstanceLock(dir, "agent"); err == nil {
		second()
		t.Fatal("second owner acquired same identity")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, executable, "-test.run=^TestAgentInstanceLockRejectsSameIdentityInAnotherProcess$")
	child.Env = append(os.Environ(), "AGENT_LOCK_TEST_CHILD=1", "AGENT_LOCK_TEST_DIR="+dir)
	output, err := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 31 {
		t.Fatalf("child acquired locked identity or failed unexpectedly: %v %s", err, output)
	}
	unlock()
	unlock()
	third, err := AcquireInstanceLock(dir, "agent")
	if err != nil {
		t.Fatal("identity lock was not released")
	}
	third()
}
