package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
)

func cacheTask(index int) protocol.ChunkTask {
	return protocol.ChunkTask{SenderURL: "http://s", SessionID: "sess", ManifestDigest: "d", Chunk: protocol.Chunk{Index: index, Offset: int64(index) * 4, Size: 4, Nonce: "n"}}
}

func TestChunkCacheHitMissExpiryAndEviction(t *testing.T) {
	cache := NewChunkCache(8, time.Minute)
	clock := time.Unix(0, 0)
	cache.now = func() time.Time { return clock }
	var fetches atomic.Int64
	fetch := func(payload string) func() ([]byte, protocol.Chunk, error) {
		return func() ([]byte, protocol.Chunk, error) {
			fetches.Add(1)
			return []byte(payload), protocol.Chunk{Index: 9, MerkleProof: []protocol.MerkleProofNode{{Hash: "h"}}}, nil
		}
	}
	if _, _, hit, _ := cache.Get(cacheTask(0), fetch("aaaa")); hit {
		t.Fatal("first access was a hit")
	}
	data, chunk, hit, err := cache.Get(cacheTask(0), fetch("zzzz"))
	if err != nil || !hit || string(data) != "aaaa" || len(chunk.MerkleProof) != 1 || fetches.Load() != 1 {
		t.Fatalf("expected cached payload and metadata: %q hit=%t fetches=%d", data, hit, fetches.Load())
	}
	cache.Get(cacheTask(1), fetch("bbbb"))
	cache.Get(cacheTask(0), fetch("zzzz")) // touch 0, so 1 is least recent
	cache.Get(cacheTask(2), fetch("cccc")) // 12 bytes > 8: evicts 1
	if _, _, hit, _ := cache.Get(cacheTask(1), fetch("bbbb")); hit {
		t.Fatal("least recently used entry was not evicted")
	}
	if _, _, used := cache.Stats(); used > 8 {
		t.Fatalf("cache exceeds byte budget: %d", used)
	}
	clock = clock.Add(2 * time.Minute)
	if _, _, hit, _ := cache.Get(cacheTask(0), fetch("aaaa")); hit {
		t.Fatal("expired entry was served")
	}
	if NewChunkCache(0, time.Minute) != nil {
		t.Fatal("zero budget must disable the cache")
	}
}

func TestChunkCacheDoesNotCacheErrorsOrMixKeys(t *testing.T) {
	cache := NewChunkCache(1<<20, time.Minute)
	failing := func() ([]byte, protocol.Chunk, error) { return nil, protocol.Chunk{}, errors.New("sender down") }
	if _, _, _, err := cache.Get(cacheTask(0), failing); err == nil {
		t.Fatal("fetch error was swallowed")
	}
	ok := func() ([]byte, protocol.Chunk, error) { return []byte("good"), protocol.Chunk{}, nil }
	if _, _, hit, err := cache.Get(cacheTask(0), ok); hit || err != nil {
		t.Fatal("an error was cached")
	}
	other := cacheTask(0)
	other.ManifestDigest = "other-session-digest"
	if _, _, hit, _ := cache.Get(other, ok); hit {
		t.Fatal("cache entry reused across manifests")
	}
	otherNonce := cacheTask(0)
	otherNonce.Chunk.AEADNonce = "different"
	if _, _, hit, _ := cache.Get(otherNonce, ok); hit {
		t.Fatal("cache entry reused for a different authenticated chunk")
	}
}

func TestChunkCacheCoalescesConcurrentFetches(t *testing.T) {
	cache := NewChunkCache(1<<20, time.Minute)
	release := make(chan struct{})
	var fetches atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			data, _, _, err := cache.Get(cacheTask(3), func() ([]byte, protocol.Chunk, error) {
				fetches.Add(1)
				<-release
				return []byte("data"), protocol.Chunk{}, nil
			})
			if err != nil || string(data) != "data" {
				t.Errorf("unexpected %q %v", data, err)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if fetches.Load() != 1 {
		t.Fatalf("concurrent lanes fetched %d times", fetches.Load())
	}
}

func TestWorkerCacheFetchesOnceForSeveralReceiverLanes(t *testing.T) {
	payload := []byte("payload")
	var senderHits atomic.Int64
	sender := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		senderHits.Add(1)
		_, _ = w.Write(payload)
	}))
	defer sender.Close()
	var uploads atomic.Int64
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if len(body) == 0 {
			t.Error("empty upload")
		}
		uploads.Add(1)
		_ = json.NewEncoder(w).Encode(receiver.UploadResponse{Status: protocol.ResultAccepted, Receipt: &protocol.Receipt{Signature: "r"}})
	}))
	defer recv.Close()
	worker := NewWorker("agent", nil)
	worker.ChunkCache = NewChunkCache(1<<20, time.Minute)
	for _, id := range []string{"r1", "r2", "r3"} {
		task := dedupTestTask()
		task.SenderURL, task.ReceiverURL, task.ReceiverID = sender.URL, recv.URL, id
		if result := worker.ProcessTask(context.Background(), task); result.Status != protocol.ResultCompleted {
			t.Fatalf("lane %s: %s %s", id, result.Status, result.Error)
		}
	}
	if senderHits.Load() != 1 || uploads.Load() != 3 {
		t.Fatalf("expected 1 Sender fetch and 3 uploads, got %d and %d", senderHits.Load(), uploads.Load())
	}
	if hits, misses, _ := worker.ChunkCache.Stats(); hits != 2 || misses != 1 {
		t.Fatalf("cache stats hits=%d misses=%d", hits, misses)
	}
	// Single-receiver tasks (no receiver_id) keep the stage0 streaming path.
	for i := 0; i < 2; i++ {
		task := dedupTestTask()
		task.SenderURL, task.ReceiverURL = sender.URL, recv.URL
		if result := worker.ProcessTask(context.Background(), task); result.Status != protocol.ResultCompleted {
			t.Fatalf("single-receiver task failed: %s", result.Error)
		}
	}
	if senderHits.Load() != 3 {
		t.Fatalf("single-receiver tasks must fetch from the Sender every time, hits=%d", senderHits.Load())
	}
}
