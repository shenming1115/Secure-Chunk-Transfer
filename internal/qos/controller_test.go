package qos

import (
	"bytes"
	"context"
	"io"
	"sync"
	"testing"
	"time"
)

func controllerForTest(t *testing.T, cfg Config, tasks ...TaskConfig) *Controller {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, task := range tasks {
		if err := c.Register(task); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func TestUrgentBurstAndAgingPreventStarvation(t *testing.T) {
	c := controllerForTest(t, Config{MaxInFlight: 1, UrgentBurst: 3, AgingAfter: time.Second}, TaskConfig{ID: "large", Priority: PriorityBackground, MaxInFlight: 1}, TaskConfig{ID: "small", Priority: PriorityUrgent, MaxInFlight: 1})
	now := time.Unix(100, 0)
	candidates := []Candidate{{TaskID: "large", ChunkIndex: 0, Bytes: 1 << 20}, {TaskID: "small", ChunkIndex: 0, Bytes: 1024}}
	for i := 0; i < 3; i++ {
		p := c.Next(now, candidates)
		if len(p) != 1 || p[0].TaskID != "small" {
			t.Fatalf("urgent grant %d: %v", i, p)
		}
		c.Release(p[0])
	}
	p := c.Next(now, candidates)
	if len(p) != 1 || p[0].TaskID != "large" {
		t.Fatalf("background starved after urgent burst: %v", p)
	}
	c.Release(p[0])
	// Saturated admission remembers a queued job, and ages it before release.
	p = c.Next(now, candidates)
	if len(c.Next(now.Add(2*time.Second), candidates)) != 0 {
		t.Fatal("exceeded global concurrency")
	}
	c.Release(p[0])
	p = c.Next(now.Add(2*time.Second), candidates)
	if len(p) != 1 || p[0].TaskID != "large" {
		t.Fatalf("aged task lost: %v", p)
	}
	if c.Snapshot().AgedGrants != 1 {
		t.Fatal("aged grant not recorded")
	}
}

func TestNormalPriorityGetsMoreByteShareThanBackground(t *testing.T) {
	c := controllerForTest(t, Config{MaxInFlight: 1, AgingAfter: time.Hour}, TaskConfig{ID: "background", Priority: PriorityBackground}, TaskConfig{ID: "normal", Priority: PriorityNormal})
	counts := map[string]int{}
	for i := 0; i < 60; i++ {
		p := c.Next(time.Unix(100, 0), []Candidate{{TaskID: "background", ChunkIndex: i, Bytes: 1024}, {TaskID: "normal", ChunkIndex: i, Bytes: 1024}})
		counts[p[0].TaskID]++
		c.Release(p[0])
	}
	if counts["normal"] != 40 || counts["background"] != 20 {
		t.Fatalf("priority byte share=%v, want normal2:background1", counts)
	}
}

func TestPerTaskLimitsDedupAndIdempotentRelease(t *testing.T) {
	c := controllerForTest(t, Config{MaxInFlight: 3}, TaskConfig{ID: "a", MaxInFlight: 1}, TaskConfig{ID: "b", MaxInFlight: 2})
	now := time.Unix(100, 0)
	p := c.Next(now, []Candidate{{TaskID: "a", ChunkIndex: 0, Bytes: 8}})[0]
	if len(c.Next(now, []Candidate{{TaskID: "a", ChunkIndex: 0, Bytes: 9}, {TaskID: "a", ChunkIndex: 1, Bytes: 8}})) != 0 {
		t.Fatal("duplicate or per-task overflow")
	}
	c.Release(Permit{ID: p.ID, TaskID: p.TaskID, ChunkIndex: p.ChunkIndex, Bytes: 1})
	if c.Snapshot().InFlight != 1 {
		t.Fatal("modified permit released capacity")
	}
	c.Release(p)
	c.Release(p)
	if c.Snapshot().InFlight != 0 || c.Snapshot().TaskInFlight["a"] != 0 {
		t.Fatal("release not idempotent")
	}
}

func TestDeniedPublicationDoesNotSpendServiceOrUrgentBurst(t *testing.T) {
	c := controllerForTest(t, Config{MaxInFlight: 1, UrgentBurst: 1}, TaskConfig{ID: "urgent", Priority: PriorityUrgent}, TaskConfig{ID: "normal", Priority: PriorityNormal})
	candidates := []Candidate{{TaskID: "urgent", ChunkIndex: 0, Bytes: 1000}, {TaskID: "normal", ChunkIndex: 0, Bytes: 1000}}
	for i := 0; i < 5; i++ {
		p := c.Next(time.Unix(100, 0), candidates)
		if len(p) != 1 || p[0].TaskID != "urgent" {
			t.Fatalf("unpublished grant spent urgent budget: %v", p)
		}
		c.Cancel(p[0])
		c.Cancel(p[0])
	}
	if c.tasks["urgent"].service != 0 || c.Snapshot().Grants != 0 || c.Snapshot().CancelledGrants != 5 {
		t.Fatal("cancel did not refund virtual service")
	}
	p := c.Next(time.Unix(100, 0), candidates)
	c.Release(p[0])
	p = c.Next(time.Unix(100, 0), candidates)
	if p[0].TaskID != "normal" {
		t.Fatal("published urgent burst did not yield")
	}
}

func TestAdaptiveWindowAndLeaseBudget(t *testing.T) {
	c := controllerForTest(t, Config{MaxInFlight: 4, MinInFlight: 1, Adaptive: true}, TaskConfig{ID: "a"})
	c.Observe(Sample{Bytes: 1024, Duration: time.Second})
	if c.Snapshot().Window != 2 {
		t.Fatal("window did not increase")
	}
	c.Observe(Sample{Failed: true})
	if c.Snapshot().Window != 1 {
		t.Fatal("window did not back off")
	}
	budget, err := LeaseBudget(time.Second, 1024, 1024, 0, 4)
	if err != nil || budget != 5*time.Second {
		t.Fatalf("budget=%s err=%v", budget, err)
	}
	if _, err := LeaseBudget(time.Second, 1, 1, 0, 0); err == nil {
		t.Fatal("unbounded concurrency budget accepted")
	}
}

func TestUnlimitedAndInvalidBudgets(t *testing.T) {
	c := controllerForTest(t, Config{}, TaskConfig{ID: "a"})
	for i := 0; i < 12; i++ {
		if len(c.Next(time.Now(), []Candidate{{TaskID: "a", ChunkIndex: i, Bytes: 1}})) != 1 {
			t.Fatal("zero concurrency not unlimited")
		}
	}
	if _, err := New(Config{MaxInFlight: -1}); err == nil {
		t.Fatal("negative budget accepted")
	}
	if err := c.Register(TaskConfig{ID: "bad", Priority: "unknown"}); err == nil {
		t.Fatal("invalid priority accepted")
	}
}

func TestRegisterStartsAtMinimumExistingServiceIncludingZero(t *testing.T) {
	c := controllerForTest(t, Config{}, TaskConfig{ID: "idle"}, TaskConfig{ID: "busy"})
	c.tasks["busy"].service = 1000
	for i := 0; i < 20; i++ {
		id := string(rune('a' + i))
		if err := c.Register(TaskConfig{ID: id}); err != nil {
			t.Fatal(err)
		}
		if c.tasks[id].service != 0 {
			t.Fatalf("new task service=%v, minimum is zero", c.tasks[id].service)
		}
	}
}

func TestLimiterSharedRateAndCancellation(t *testing.T) {
	l, err := NewLimiter(10000, 100)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, e := io.Copy(io.Discard, l.Reader(context.Background(), bytes.NewReader(make([]byte, 1000))))
			if e != nil {
				t.Error(e)
			}
		}()
	}
	wg.Wait()
	if elapsed := time.Since(start); elapsed < 180*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("shared rate elapsed=%s", elapsed)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := l.WaitN(ctx, 1000); err == nil {
		t.Fatal("expected cancellation")
	}
}

func TestLimiterTinyUrgentProgressBehindLargeStream(t *testing.T) {
	l, err := NewLimiter(1000, 40)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	largeStarted := make(chan struct{})
	go func() {
		close(largeStarted)
		_, _ = io.Copy(io.Discard, l.Reader(ctx, bytes.NewReader(make([]byte, 10000))))
	}()
	<-largeStarted
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	data, err := io.ReadAll(l.Reader(ctx, bytes.NewReader(make([]byte, 7))))
	if err != nil || len(data) != 7 {
		t.Fatalf("tiny read=%d err=%v", len(data), err)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("tiny stream blocked by large reader: %s", elapsed)
	}
}

func TestLimiterCanceledHeadDoesNotBlockOtherReaders(t *testing.T) {
	l, _ := NewLimiter(1000, 40)
	if err := l.WaitN(context.Background(), 40); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.WaitN(ctx, 40) }()
	time.Sleep(5 * time.Millisecond)
	cancel()
	if <-done == nil {
		t.Fatal("cancel not propagated")
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	if err := l.WaitN(ctx2, 1); err != nil {
		t.Fatalf("cancelled head blocked next reader: %v", err)
	}
}
