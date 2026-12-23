package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
)

// Two receiver lanes legitimately share (chunk, attempt); both must execute.
func TestDedupSeparatesReceiverLanesWithSameChunkAndAttempt(t *testing.T) {
	cache := NewTaskDeduplicator(10, time.Minute)
	var runs atomic.Int64
	for _, receiverID := range []string{"r1", "r2"} {
		task := dedupTestTask()
		task.ReceiverID, task.ReceiverURL = receiverID, "http://"+receiverID
		result, reused, err := cache.Execute(context.Background(), "agent", task, func() protocol.ChunkResult {
			runs.Add(1)
			out := dedupTestResult(task)
			out.ReceiverID = task.ReceiverID
			return out
		})
		if err != nil || reused || result.ReceiverID != receiverID {
			t.Fatalf("lane %s: err=%v reused=%t result_receiver=%q", receiverID, err, reused, result.ReceiverID)
		}
	}
	if runs.Load() != 2 {
		t.Fatalf("expected one real execution per receiver lane, got %d", runs.Load())
	}
}

// A duplicate delivery of the same lane task is still deduplicated.
func TestDedupStillReusesDuplicateLaneTask(t *testing.T) {
	cache := NewTaskDeduplicator(10, time.Minute)
	task := dedupTestTask()
	task.ReceiverID, task.ReceiverURL = "r2", "http://r2"
	var runs atomic.Int64
	run := func() protocol.ChunkResult {
		runs.Add(1)
		out := dedupTestResult(task)
		out.ReceiverID = task.ReceiverID
		return out
	}
	if _, reused, err := cache.Execute(context.Background(), "agent", task, run); err != nil || reused {
		t.Fatalf("first execution: reused=%t err=%v", reused, err)
	}
	if _, reused, err := cache.Execute(context.Background(), "agent", task, run); err != nil || !reused {
		t.Fatalf("duplicate execution: reused=%t err=%v", reused, err)
	}
	if runs.Load() != 1 {
		t.Fatalf("duplicate lane task executed %d times", runs.Load())
	}
}

// A callback that drops the lane identity is rejected as a different assignment.
func TestDedupRejectsResultForDifferentReceiverLane(t *testing.T) {
	cache := NewTaskDeduplicator(10, time.Minute)
	task := dedupTestTask()
	task.ReceiverID, task.ReceiverURL = "r1", "http://r1"
	_, _, err := cache.Execute(context.Background(), "agent", task, func() protocol.ChunkResult {
		out := dedupTestResult(task)
		out.ReceiverID = "r2"
		return out
	})
	if err == nil {
		t.Fatal("result for another receiver lane was accepted")
	}
}

func TestWorkerEchoesReceiverIDAndUploadsToLaneURL(t *testing.T) {
	payload := []byte("payload")
	sender := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(payload) }))
	defer sender.Close()
	var hits [2]atomic.Int64
	newReceiver := func(slot int) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			hits[slot].Add(1)
			_ = json.NewEncoder(w).Encode(receiver.UploadResponse{Status: protocol.ResultAccepted, Receipt: &protocol.Receipt{Signature: "receipt"}})
		}))
	}
	r1, r2 := newReceiver(0), newReceiver(1)
	defer r1.Close()
	defer r2.Close()
	worker := NewWorker("agent", nil)
	for _, lane := range []struct{ id, url string }{{"r1", r1.URL}, {"r2", r2.URL}} {
		task := dedupTestTask()
		task.SenderURL, task.ReceiverURL, task.ReceiverID = sender.URL, lane.url, lane.id
		result := worker.ProcessTask(context.Background(), task)
		if result.Status != protocol.ResultCompleted || result.ReceiverID != lane.id {
			t.Fatalf("lane %s: status=%s receiver_id=%q error=%s", lane.id, result.Status, result.ReceiverID, result.Error)
		}
	}
	if hits[0].Load() != 1 || hits[1].Load() != 1 {
		t.Fatalf("each receiver should receive exactly one upload, got r1=%d r2=%d", hits[0].Load(), hits[1].Load())
	}
}
