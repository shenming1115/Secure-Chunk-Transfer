package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/manifest"
	transfermetrics "github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/nats-io/nats.go"
)

func invariantTestManifest(t *testing.T, secret []byte) *manifest.Manifest {
	t.Helper()
	path := filepath.Join(t.TempDir(), "public-fixture.bin")
	if err := os.WriteFile(path, bytes.Repeat([]byte("0123456789abcdef0123456789abcdef"), 128), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := manifest.GenerateFromFileWithOptions(context.Background(), path, 32, "", "1", "public-test", secret)
	if err != nil || m.TotalChunks != 128 {
		t.Fatalf("128-chunk fixture: manifest=%+v err=%v", m, err)
	}
	return m
}

// Reproduce the observed 127/128 state without sleeping or slowing a live
// Receiver. All three authentic receipts arrive after their 5-second lease;
// the unchanged scheduler must reject every one, including the final attempt.
func laneWithThreeLateReceipts(t *testing.T, m *manifest.Manifest, secret []byte, id string) *receiverLane {
	t.Helper()
	lane := testLanes(m, id)[0]
	registerTestAgent(lane.State, "a1")
	completeLaneLocally(lane, "a1")
	last := lane.State.Chunks[127]
	last.State, last.AssignedAgent, last.Attempt, last.ReceiptVerified = scheduler.StatePending, "", 0, false
	lane.State.LeaseTimeout = 5 * time.Second
	clock := time.Now().UTC().Add(-time.Minute)
	if got, ok := lane.State.MarkPublishedTo(127, "a1", clock); !ok || got != 1 {
		t.Fatalf("first publication failed: attempt=%d ok=%t", got, ok)
	}
	for attempt := 1; attempt <= 3; attempt++ {
		publishedAt := clock.Add(time.Duration(attempt-1) * 5 * time.Second)
		lane.State.DueTasks(publishedAt.Add(5 * time.Second))
		if attempt < 3 {
			// Match the observed chronology: the next assignment is already
			// active before the previous attempt's 6-second result arrives.
			got, ok := lane.State.MarkPublishedTo(127, "a1", publishedAt.Add(5*time.Second))
			if !ok || got != attempt+1 {
				t.Fatalf("attempt %d retry publication failed: attempt=%d ok=%t", attempt+1, got, ok)
			}
		}
		late := signedLaneResult(m, secret, lane, 127, attempt, "a1", protocol.ResultCompleted, "")
		late.StartedAt, late.CompletedAt, late.DurationMS = publishedAt, publishedAt.Add(6*time.Second), 6000
		if err := scheduler.VerifyReceiptForResult(late, m, secret); err != nil {
			t.Fatalf("attempt %d receipt was not authentic: %v", attempt, err)
		}
		if err := lane.State.ApplyVerifiedResult(late, m, secret, late.CompletedAt); !errors.Is(err, scheduler.ErrStaleResult) {
			t.Fatalf("attempt %d late receipt was not rejected: %v", attempt, err)
		}
		if last.State == scheduler.StateCompleted || last.ReceiptVerified {
			t.Fatalf("attempt %d promoted a late receipt", attempt)
		}
	}
	completed, _, failed := lane.State.Counts()
	if completed != 127 || failed != 1 || last.State != scheduler.StateFailed || last.Attempt != 3 || lane.State.LateResultsRejected != 3 {
		t.Fatalf("unexpected reproduced snapshot: completed=%d failed=%d last=%+v late_rejected=%d", completed, failed, last, lane.State.LateResultsRejected)
	}
	return lane
}

func TestLaneFinalInvariantFailureKeepsLateReceiptsRejectedAndOtherLaneContinues(t *testing.T) {
	secret := []byte("public-test-secret")
	m := invariantTestManifest(t, secret)
	bad := laneWithThreeLateReceipts(t, m, secret, "r3")
	good := testLanes(m, "r1")[0]
	completeLaneLocally(good, "a1")
	stats := bad.State.Agents["a1"]
	security, operational := stats.SecurityTrust, stats.OperationalReliability
	var events []transfermetrics.Event
	emit := func(lane *receiverLane, event transfermetrics.Event) {
		if event.Metrics == nil {
			event.Metrics = map[string]any{}
		}
		event.Metrics["receiver_id"] = lane.ID
		events = append(events, event)
	}
	o := multiReceiverOptions{m: m, secret: secret}
	bad.probeGeneration, bad.finalProbeGeneration = 1, 1
	probe := laneProbeResult{LaneID: bad.ID, SessionID: m.SessionID, Generation: 1, Sequence: 1,
		FinishedAt: time.Now(), Status: signedStatus(secret, m, nil, true)}
	if !applyLaneProbeResult(o, bad, probe, emit) || bad.Status != laneStatusFailed || bad.Reason != "runtime_invariant_failed" || bad.State.FinalFileVerified {
		t.Fatalf("invalid final snapshot did not fail only its lane: status=%s reason=%s final=%t", bad.Status, bad.Reason, bad.State.FinalFileVerified)
	}
	if bad.State.Chunks[127].ReceiptVerified || bad.State.Chunks[127].State != scheduler.StateFailed || bad.State.LateResultsRejected != 3 || stats.SecurityTrust != security || stats.OperationalReliability != operational {
		t.Fatal("lane failure changed late-result acceptance or trust evidence")
	}
	if err := bad.State.ValidateInvariants(m); err != nil {
		t.Fatalf("failed checkpoint retained an invalid final flag: %v", err)
	}
	finalizeLane(o, good, signedStatus(secret, m, nil, true), nil, emit)
	if good.Status != laneStatusVerified || !good.State.FinalFileVerified {
		t.Fatal("healthy lane could not finish after the other lane invariant failed")
	}
	if len(events) != 2 || events[0].Reason != "runtime_invariant_failed" || events[0].Metrics["invariant_stage"] != "after_final_verification" || events[0].Metrics["observed_final_file_verified"] != true || !strings.Contains(events[0].Metrics["invariant_error"].(string), "127/128") || events[1].Status != laneStatusVerified {
		t.Fatalf("missing invariant and healthy-lane audit events: %+v", events)
	}
}

func TestLaneBeforeFinalInvariantFailureIsContained(t *testing.T) {
	secret := []byte("public-test-secret")
	m := invariantTestManifest(t, secret)
	lane := laneWithThreeLateReceipts(t, m, secret, "r3")
	lane.State.FinalFileVerified = true
	var event transfermetrics.Event
	finalizeLane(multiReceiverOptions{m: m, secret: secret}, lane, signedStatus(secret, m, nil, true), nil,
		func(_ *receiverLane, current transfermetrics.Event) { event = current })
	if lane.Status != laneStatusFailed || lane.Reason != "runtime_invariant_failed" || lane.State.FinalFileVerified || event.Metrics["invariant_stage"] != "before_final_verification" || event.Metrics["observed_final_file_verified"] != true {
		t.Fatalf("before-final invariant escaped lane containment: lane=%+v event=%+v", lane, event)
	}
}

func TestMultiReceiverInvariantFailurePersistsWhileOtherLaneVerifies(t *testing.T) {
	natsURL := startTestNATS(t)
	secret := []byte("public-test-secret")
	m := invariantTestManifest(t, secret)
	bad := laneWithThreeLateReceipts(t, m, secret, "r3")
	good := testLanes(m, "r1")[0]
	completeLaneLocally(good, "a1")
	status := statusServer(t, signedStatus(secret, m, nil, true))
	nc, err := nats.Connect(natsURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	recorder, eventsPath := testRecorder(t)
	base := filepath.Join(t.TempDir(), "checkpoint.json")
	states := []*scheduler.State{bad.State, good.State}
	index := 0
	code := runMultiReceiver(multiReceiverOptions{
		lanes: []laneSpec{{ID: "r3", URL: status.URL}, {ID: "r1", URL: status.URL}}, m: m, secret: secret, nc: nc, recorder: recorder,
		newState:       func() *scheduler.State { state := states[index]; index++; return state },
		checkpointPath: base, resumeRetention: time.Hour, statusClient: &http.Client{Timeout: 5 * time.Second},
		mode: schedulingModeDualTrustAdaptive, tick: time.Millisecond, probeInterval: time.Millisecond,
	})
	if code != 1 {
		t.Fatalf("expected a contained failed lane (exit 1), got %d", code)
	}
	for _, id := range []string{"r3", "r1"} {
		state, err := scheduler.LoadCheckpointWithMetadata(base+"."+id, m.FileID, m.SessionID,
			scheduler.CheckpointMetadata{ManifestDigest: manifest.IdentityDigest(m), AuthKey: secret})
		if err != nil {
			t.Fatalf("lane %s checkpoint was not persisted by the runtime owner: %v", id, err)
		}
		completed, _, failed := state.Counts()
		if id == "r3" && (completed != 127 || failed != 1 || state.FinalFileVerified || state.LateResultsRejected != 3) {
			t.Fatalf("bad lane persisted an accepted late result: completed=%d failed=%d final=%t late_rejected=%d", completed, failed, state.FinalFileVerified, state.LateResultsRejected)
		}
		if id == "r1" && (completed != 128 || failed != 0 || !state.FinalFileVerified) {
			t.Fatalf("healthy lane checkpoint did not verify: completed=%d failed=%d final=%t", completed, failed, state.FinalFileVerified)
		}
	}
	finals := map[string]transfermetrics.Event{}
	for _, event := range readEvents(t, eventsPath) {
		if event.Type == "receiver_lane_final" {
			finals[event.Metrics["receiver_id"].(string)] = event
		}
	}
	if finals["r3"].Status != laneStatusFailed || finals["r3"].Reason != "runtime_invariant_failed" || finals["r1"].Status != laneStatusVerified {
		t.Fatalf("runtime did not continue to the healthy lane: %+v", finals)
	}
}
