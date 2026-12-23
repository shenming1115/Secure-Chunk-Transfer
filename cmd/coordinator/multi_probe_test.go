package main

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/manifest"
	transfermetrics "github.com/capstone/secure-transfer/internal/metrics"
)

func waitProbeResult(t *testing.T, results <-chan laneProbeResult) laneProbeResult {
	t.Helper()
	select {
	case result := <-results:
		return result
	case <-time.After(2 * time.Second):
		t.Fatal("asynchronous probe result did not arrive")
		return laneProbeResult{}
	}
}

func TestLaneProbeRequestsNeverOverlapOrBlockCoordinator(t *testing.T) {
	var calls, active, maximum atomic.Int64
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		current := active.Add(1)
		defer active.Add(-1)
		for previous := maximum.Load(); current > previous && !maximum.CompareAndSwap(previous, current); previous = maximum.Load() {
		}
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
			_, _ = w.Write([]byte(`{}`))
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	results := make(chan laneProbeResult, 2)
	worker := newLaneProbeWorker(ctx, "r3", server.URL, "session", server.Client(), 30*time.Millisecond, results)
	done := make(chan struct{})
	go func() { defer close(done); worker.run() }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("HTTP probe did not start")
	}
	requested := make(chan struct{})
	go func() {
		for generation := uint64(1); generation <= 10000; generation++ {
			worker.request(generation)
		}
		close(requested)
	}()
	select {
	case <-requested:
	case <-time.After(time.Second):
		t.Fatal("failed-result probe requests blocked on an in-flight HTTP probe")
	}
	if calls.Load() != 1 || maximum.Load() != 1 {
		t.Fatalf("concurrent probes on one lane: calls=%d maximum=%d", calls.Load(), maximum.Load())
	}
	close(release)
	first := waitProbeResult(t, results)
	second := waitProbeResult(t, results)
	if first.Generation != 0 || second.Generation != 10000 || second.Sequence <= first.Sequence {
		t.Fatalf("request coalescing lost the newest generation: first=%+v second=%+v", first, second)
	}
	if second.StartedAt.Sub(first.StartedAt) < 30*time.Millisecond {
		t.Fatal("urgent requests bypassed the configured probe interval")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("lane probe worker did not stop")
	}
}

func TestLaneProbesAreIndependentAndCancelInFlightHTTP(t *testing.T) {
	blockedStarted := make(chan struct{}, 1)
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blockedStarted <- struct{}{}
		<-r.Context().Done()
	}))
	defer blocked.Close()
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	defer healthy.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	results := make(chan laneProbeResult, 2)
	done := make(chan struct{}, 2)
	for id, url := range map[string]string{"r1": healthy.URL, "r3": blocked.URL} {
		worker := newLaneProbeWorker(ctx, id, url, "session", &http.Client{Timeout: 5 * time.Second}, time.Second, results)
		go func() { worker.run(); done <- struct{}{} }()
	}
	select {
	case <-blockedStarted:
	case <-time.After(time.Second):
		t.Fatal("blocked receiver was not probed")
	}
	if result := waitProbeResult(t, results); result.LaneID != "r1" || result.Err != nil {
		t.Fatalf("healthy lane waited behind the blocked lane: %+v", result)
	}
	cancel()
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("shutdown waited for the 5-second status timeout instead of cancelling HTTP")
		}
	}
}

func TestLaneProbeCancellationWhileResultChannelFull(t *testing.T) {
	served := make(chan struct{}, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
		served <- struct{}{}
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	results := make(chan laneProbeResult, 1)
	worker := newLaneProbeWorker(ctx, "r1", server.URL, "session", server.Client(), 10*time.Millisecond, results)
	done := make(chan struct{})
	go func() { defer close(done); worker.run() }()
	for i := 0; i < 2; i++ {
		select {
		case <-served:
		case <-time.After(time.Second):
			t.Fatal("probe did not fill its result channel")
		}
	}
	if len(results) != 1 {
		t.Fatal("result channel was not full before cancellation")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("probe result delivery leaked on shutdown")
	}
}

func TestLaneProbeRejectsStaleLaneSessionGenerationAndSequence(t *testing.T) {
	lane := &receiverLane{ID: "r1", Status: laneStatusActive, probeGeneration: 2, lastProbeSequence: 3}
	o := multiReceiverOptions{m: &manifest.Manifest{SessionID: "session"}}
	base := laneProbeResult{LaneID: lane.ID, SessionID: o.m.SessionID, Generation: 2, Sequence: 4, FinishedAt: time.Now(), Err: errors.New("timeout")}
	stale := []laneProbeResult{base, base, base, base}
	stale[0].LaneID = "r3"
	stale[1].SessionID = "previous-session"
	stale[2].Generation = 1
	stale[3].Sequence = 3
	for _, result := range stale {
		if applyLaneProbeResult(o, lane, result, nil) || lane.paused() || lane.probeReady || lane.lastProbeSequence != 3 {
			t.Fatalf("stale result changed lane state: %+v", result)
		}
	}
	if !applyLaneProbeResult(o, lane, base, nil) || !lane.paused() || !lane.probeReady {
		t.Fatal("current failure result did not pause its lane")
	}
}

func TestZeroUnreachableTimeoutRetainsPauseAndRecoverySemantics(t *testing.T) {
	// The existing flag's zero value disables failing an unreachable lane,
	// not its pause/recovery probes. Keep that compatibility behavior explicit.
	lane := &receiverLane{ID: "r1", Status: laneStatusActive}
	o := multiReceiverOptions{m: &manifest.Manifest{SessionID: "session"}, unreachableTimeout: 0}
	result := laneProbeResult{LaneID: lane.ID, SessionID: o.m.SessionID, Sequence: 1, FinishedAt: time.Now(), Err: errors.New("unreachable")}
	if !applyLaneProbeResult(o, lane, result, nil) || !lane.paused() || lane.done() {
		t.Fatal("zero timeout must keep an unreachable lane paused and active")
	}
	result.Sequence++
	result.Err = nil
	if !applyLaneProbeResult(o, lane, result, nil) || lane.paused() || lane.done() {
		t.Fatal("zero timeout must allow the existing status-probe recovery")
	}
}

func TestFinalLaneVerificationRequiresFreshProbeGeneration(t *testing.T) {
	secret := []byte("lane-secret")
	m := multiTestManifest(t, secret)
	lane := testLanes(m, "r1")[0]
	completeLaneLocally(lane, "a1")
	lane.probeGeneration, lane.finalProbeGeneration = 1, 1
	o := multiReceiverOptions{m: m, secret: secret}
	emit := func(*receiverLane, transfermetrics.Event) {}
	old := laneProbeResult{LaneID: lane.ID, SessionID: m.SessionID, Sequence: 1, Status: signedStatus(secret, m, nil, false), FinishedAt: time.Now()}
	if applyLaneProbeResult(o, lane, old, emit) || lane.done() {
		t.Fatal("status acquired before the terminal transition finalized a lane")
	}
	fresh := old
	fresh.Generation, fresh.Sequence = 1, 2
	fresh.Status = signedStatus(secret, m, nil, true)
	if !applyLaneProbeResult(o, lane, fresh, emit) || lane.Status != laneStatusVerified {
		t.Fatal("fresh signed final status did not verify the lane")
	}
}

func TestLaneInFlightCapAndPausedSnapshotDoNotConsumeAttempts(t *testing.T) {
	m := multiTestManifest(t, []byte("s"))
	lane := testLanes(m, "r1")[0]
	registerTestAgent(lane.State, "a1")
	for i := 0; i < 3; i++ {
		if _, ok := lane.State.MarkPublishedTo(i, "a1", time.Now()); !ok {
			t.Fatal("test could not fill three lane assignments")
		}
	}
	if lanePublicationAllowed(lane, 3) || !lanePublicationAllowed(lane, 0) {
		t.Fatal("per-lane cap boundary or default unlimited behavior changed")
	}
	for _, condition := range []string{"cap", "paused", "failed"} {
		options := multiReceiverOptions{m: m, maxInFlightPerLane: 3}
		if condition == "paused" {
			options.maxInFlightPerLane = 0
			lane.unreachableSince.Store(time.Now().UnixNano())
		}
		if condition == "failed" {
			options.maxInFlightPerLane = 0
			lane.unreachableSince.Store(0)
			lane.Status = laneStatusFailed
		}
		published, _, err := publishLaneTask(options, lane, 3, time.Now(), false, nil)
		if err != nil || published || lane.State.Chunks[3].Attempt != 0 || activeChunkLeases(lane.State) != 3 {
			t.Fatalf("stale due snapshot (%s) consumed an attempt or lease: published=%v err=%v", condition, published, err)
		}
	}
}

func TestMultiLoopAndFinalizationHaveNoSynchronousHTTPProbe(t *testing.T) {
	parsed, err := parser.ParseFile(token.NewFileSet(), "multi.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range parsed.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok || (function.Name.Name != "runMultiReceiver" && function.Name.Name != "finalizeLane") {
			continue
		}
		ast.Inspect(function.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			name, ok := call.Fun.(*ast.Ident)
			if ok && (name.Name == "fetchReceiverStatus" || name.Name == "fetchLaneStatus" || name.Name == "probeLaneOnce") {
				t.Errorf("%s performs a synchronous HTTP probe: %s", function.Name.Name, name.Name)
			}
			return true
		})
	}
}
