package transferctl

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/metrics"
)

// Small concurrent append/read coverage remains enabled in race builds. The
// separate Coordinator integration exercises actual v3 Receiver transfers.
func TestSessionConcurrentLiveReaders(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "events.jsonl")
	key := []byte("public-unit-audit-value")
	m, err := NewSessionModel(SessionOptions{EventsPath: path, Secret: key})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var readers sync.WaitGroup
	errors := make(chan error, 10)
	for i := 0; i < 2; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			last := 0
			for {
				v, err := m.Snapshot(ctx)
				if err != nil && ctx.Err() == nil {
					errors <- err
					return
				}
				if err == nil {
					if len(v.Events) < last {
						errors <- fmt.Errorf("event count regressed")
						return
					}
					last = len(v.Events)
					seen := map[int]bool{}
					for _, e := range v.Events {
						if seen[e.Sequence] {
							errors <- fmt.Errorf("duplicate event sequence")
							return
						}
						seen[e.Sequence] = true
					}
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Millisecond):
				}
			}
		}()
	}
	r, err := metrics.NewRecorderWithKey(path, key)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		for _, kind := range []string{"assignment", "result"} {
			e := metrics.Event{Type: kind, SessionID: "concurrent-unit-session", AgentID: "a1", ChunkIndex: i / 3, Attempt: 1, Metrics: map[string]any{"receiver_id": fmt.Sprintf("r%d", i%3+1)}}
			if kind == "result" {
				e.Status = "completed"
			}
			if err := r.Emit(e); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(time.Millisecond)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	cancel()
	readers.Wait()
	close(errors)
	for err := range errors {
		t.Error(err)
	}
	final, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	replay, err := NewSessionModel(SessionOptions{ReplayDir: root, Secret: key})
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	saved, err := replay.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Active-lane elapsed time is sampled at each read, not a stored counter.
	for i := range final.Lanes {
		final.Lanes[i].DurationMS = 0
	}
	for i := range saved.Lanes {
		saved.Lanes[i].DurationMS = 0
	}
	if final.Integrity.ChainStatus != "verified" || final.Integrity.MACStatus != "verified" || len(final.Events) != 60 || !reflect.DeepEqual(final.Events, saved.Events) || !reflect.DeepEqual(final.Attempts, saved.Attempts) || !reflect.DeepEqual(final.Lanes, saved.Lanes) {
		t.Fatal("concurrent live projection differs from replay")
	}
}
