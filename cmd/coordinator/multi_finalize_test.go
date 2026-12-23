package main

import (
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	transfermetrics "github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/nats-io/nats.go"
)

func finalizingStatus(secret []byte, m *manifest.Manifest) receiver.SessionStatus {
	status := signedStatus(secret, m, nil, false)
	status.Lifecycle = "finalizing"
	status.Signature = transfercrypto.SignStatus(secret, status.AuthFields())
	return status
}

func finalProbe(lane *receiverLane, m *manifest.Manifest, sequence uint64, status receiver.SessionStatus, err error) laneProbeResult {
	return laneProbeResult{LaneID: lane.ID, SessionID: m.SessionID, Generation: 1, Sequence: sequence, FinishedAt: time.Now(), Status: status, Err: err}
}

func TestFinalConfirmationWaitsThenVerifies(t *testing.T) {
	secret := []byte("lane-secret")
	m := multiTestManifest(t, secret)
	lane := testLanes(m, "r1")[0]
	completeLaneLocally(lane, "a1")
	lane.probeGeneration, lane.finalProbeGeneration = 1, 1
	o := multiReceiverOptions{m: m, secret: secret}
	emit := func(*receiverLane, transfermetrics.Event) {}
	if !applyLaneProbeResult(o, lane, finalProbe(lane, m, 1, finalizingStatus(secret, m), nil), emit) || lane.done() {
		t.Fatal("a signed finalizing status ended the lane")
	}
	if !applyLaneProbeResult(o, lane, finalProbe(lane, m, 2, receiver.SessionStatus{}, errors.New("timeout")), emit) || lane.done() || !lane.paused() {
		t.Fatal("one failed final probe did not leave the lane waiting under the unreachable timer")
	}
	if !applyLaneProbeResult(o, lane, finalProbe(lane, m, 3, finalizingStatus(secret, m), nil), emit) || lane.done() || lane.paused() {
		t.Fatal("a recovered finalizing Receiver did not clear the outage")
	}
	if !applyLaneProbeResult(o, lane, finalProbe(lane, m, 4, signedStatus(secret, m, nil, true), nil), emit) || lane.Status != laneStatusVerified {
		t.Fatalf("verified status did not finish the lane: %+v", lane.Status)
	}
}

func TestFinalConfirmationNeverAcceptsUnconfirmedStatus(t *testing.T) {
	secret := []byte("lane-secret")
	m := multiTestManifest(t, secret)
	emit := func(*receiverLane, transfermetrics.Event) {}
	forged := finalizingStatus(secret, m)
	forged.Signature = "forged"
	forgedVerified := signedStatus(secret, m, nil, true)
	forgedVerified.Signature = "forged"
	mismatch := signedStatus(secret, m, nil, false)
	mismatch.Lifecycle, mismatch.FinalFileError = "completed", "final file hash mismatch"
	mismatch.Signature = transfercrypto.SignStatus(secret, mismatch.AuthFields())
	for name, status := range map[string]receiver.SessionStatus{"forged finalizing": forged, "forged verified": forgedVerified, "reported mismatch": mismatch} {
		lane := testLanes(m, "r1")[0]
		completeLaneLocally(lane, "a1")
		lane.probeGeneration, lane.finalProbeGeneration = 1, 1
		applyLaneProbeResult(multiReceiverOptions{m: m, secret: secret}, lane, finalProbe(lane, m, 1, status, nil), emit)
		if lane.Status != laneStatusFailed || lane.Reason != "final_verification_failed" || lane.State.FinalFileVerified {
			t.Fatalf("%s: status=%s reason=%s", name, lane.Status, lane.Reason)
		}
	}
	lane := testLanes(m, "r1")[0]
	completeLaneLocally(lane, "a1")
	lane.State.Chunks[0].State = scheduler.StateFailed
	lane.probeGeneration, lane.finalProbeGeneration = 1, 1
	applyLaneProbeResult(multiReceiverOptions{m: m, secret: secret}, lane, finalProbe(lane, m, 1, finalizingStatus(secret, m), nil), emit)
	if lane.Status != laneStatusFailed || lane.Reason != "chunks_exhausted_attempts" {
		t.Fatalf("a lane with failed chunks waited for finalization: %s %s", lane.Status, lane.Reason)
	}
}

func TestFinalConfirmBudgetScalesWithFileSize(t *testing.T) {
	m := &manifest.Manifest{TotalFileSize: 1 << 30}
	if got, want := finalConfirmBudget(multiReceiverOptions{m: m}), time.Minute+153600*time.Millisecond; got != want {
		t.Fatalf("1 GiB budget = %s, want %s", got, want)
	}
	if got := finalConfirmBudget(multiReceiverOptions{m: &manifest.Manifest{}}); got != time.Minute {
		t.Fatalf("empty-file budget = %s", got)
	}
	if got := finalConfirmBudget(multiReceiverOptions{m: m, finalConfirmTimeout: time.Second}); got != time.Second {
		t.Fatalf("explicit budget = %s", got)
	}
}

func runCompletedLanes(t *testing.T, m *manifest.Manifest, secret []byte, specs []laneSpec, extra func(*multiReceiverOptions)) (int, map[string]transfermetrics.Event, time.Duration) {
	t.Helper()
	nc, err := nats.Connect(startTestNATS(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	recorder, eventsPath := testRecorder(t)
	o := multiReceiverOptions{lanes: specs, m: m, secret: secret, nc: nc, recorder: recorder,
		newState: func() *scheduler.State {
			lane := testLanes(m, "state")[0]
			completeLaneLocally(lane, "a1")
			return lane.State
		},
		checkpointPath: filepath.Join(t.TempDir(), "checkpoint.json"), resumeRetention: time.Hour, statusClient: &http.Client{Timeout: 5 * time.Second},
		mode: schedulingModeDualTrustAdaptive, tick: time.Millisecond, probeInterval: 5 * time.Millisecond}
	extra(&o)
	started := time.Now()
	code := runMultiReceiver(o)
	elapsed := time.Since(started)
	finals := map[string]transfermetrics.Event{}
	for _, event := range readEvents(t, eventsPath) {
		if event.Type == "receiver_lane_final" {
			finals[event.Metrics["receiver_id"].(string)] = event
		}
	}
	return code, finals, elapsed
}

func TestEndlessFinalizingFailsAtDeadlineWithoutAffectingOtherLane(t *testing.T) {
	secret := []byte("lane-secret")
	m := multiTestManifest(t, secret)
	stuck := statusServer(t, finalizingStatus(secret, m))
	good := statusServer(t, signedStatus(secret, m, nil, true))
	code, finals, elapsed := runCompletedLanes(t, m, secret, []laneSpec{{ID: "r1", URL: good.URL}, {ID: "r2", URL: stuck.URL}}, func(o *multiReceiverOptions) {
		o.finalConfirmTimeout = 300 * time.Millisecond
		o.unreachableTimeout = time.Minute
	})
	if code != 1 || finals["r1"].Status != laneStatusVerified || finals["r2"].Status != laneStatusFailed || finals["r2"].Reason != "final_verification_failed" {
		t.Fatalf("code=%d finals=%+v", code, finals)
	}
	if elapsed < 300*time.Millisecond || elapsed > 30*time.Second {
		t.Fatalf("deadline was not honoured: %s", elapsed)
	}
}

func TestUnreachableReceiverFailsWithinTimeoutDuringFinalConfirmation(t *testing.T) {
	secret := []byte("lane-secret")
	m := multiTestManifest(t, secret)
	gone := statusServer(t, finalizingStatus(secret, m))
	url := gone.URL
	gone.Close()
	good := statusServer(t, signedStatus(secret, m, nil, true))
	code, finals, elapsed := runCompletedLanes(t, m, secret, []laneSpec{{ID: "r1", URL: good.URL}, {ID: "r2", URL: url}}, func(o *multiReceiverOptions) {
		o.finalConfirmTimeout = time.Hour
		o.unreachableTimeout = 300 * time.Millisecond
	})
	if code != 1 || finals["r1"].Status != laneStatusVerified || finals["r2"].Reason != "receiver_unreachable" {
		t.Fatalf("code=%d finals=%+v", code, finals)
	}
	if elapsed > 30*time.Second {
		t.Fatalf("unreachable Receiver was not failed in time: %s", elapsed)
	}
}

func TestDisabledUnreachableTimeoutStillFailsAtFinalDeadline(t *testing.T) {
	secret := []byte("lane-secret")
	m := multiTestManifest(t, secret)
	gone := statusServer(t, finalizingStatus(secret, m))
	url := gone.URL
	gone.Close()
	code, finals, _ := runCompletedLanes(t, m, secret, []laneSpec{{ID: "r1", URL: url}}, func(o *multiReceiverOptions) {
		o.finalConfirmTimeout = 300 * time.Millisecond
		o.unreachableTimeout = 0
	})
	if code != 1 || finals["r1"].Status != laneStatusFailed || finals["r1"].Reason != "final_verification_failed" {
		t.Fatalf("code=%d finals=%+v", code, finals)
	}
}

// The observed crash: an earlier chunk exhausted its attempts on late results,
// then the last chunk's authentic receipt reports the Receiver's verified file.
// The scheduler sets its final flag, and the invariant check must end only this lane.
func TestFinalReceiptAfterFailedChunkFailsOnlyItsLane(t *testing.T) {
	secret := []byte("public-test-secret")
	m := invariantTestManifest(t, secret)
	bad := laneWithThreeLateReceipts(t, m, secret, "r2")
	good := testLanes(m, "r1")[0]
	completeLaneLocally(good, "a1")
	last := bad.State.Chunks[126]
	last.State, last.AssignedAgent, last.Attempt, last.ReceiptVerified = scheduler.StatePending, "", 0, false
	now := time.Now()
	if attempt, ok := bad.State.MarkPublishedTo(126, "a1", now); !ok || attempt != 1 {
		t.Fatalf("publication failed: attempt=%d ok=%t", attempt, ok)
	}
	result := signedLaneResult(m, secret, bad, 126, 1, "a1", protocol.ResultCompleted, "")
	receipt := result.Receipt
	receipt.FinalFileVerified, receipt.FinalFileHash = true, m.FinalFileHash
	receipt.Signature = transfercrypto.SignReceipt(secret, transfercrypto.ReceiptAuthFields{FileID: receipt.FileID, FileVersion: receipt.FileVersion, SessionID: receipt.SessionID, Index: 126, Attempt: 1, AgentID: "a1", Status: receipt.Status, Nonce: receipt.Nonce, Hash: receipt.BLAKE3Hash, FinalFileHash: receipt.FinalFileHash, FinalFileVerified: true})
	var events []transfermetrics.Event
	emit := func(lane *receiverLane, event transfermetrics.Event) {
		if event.Metrics == nil {
			event.Metrics = map[string]any{}
		}
		event.Metrics["receiver_id"] = lane.ID
		events = append(events, event)
	}
	o := multiReceiverOptions{m: m, secret: secret}
	applyLaneResult(o, bad, result, emit)
	if bad.Status != laneStatusFailed || bad.Reason != "runtime_invariant_failed" || bad.State.FinalFileVerified {
		t.Fatalf("lane was not contained: status=%s reason=%s final=%t", bad.Status, bad.Reason, bad.State.FinalFileVerified)
	}
	if err := bad.State.ValidateInvariants(m); err != nil {
		t.Fatalf("failed lane kept an invalid snapshot: %v", err)
	}
	final := events[len(events)-1]
	if final.Type != "receiver_lane_final" || final.Metrics["invariant_stage"] != "after_result" || final.Metrics["observed_final_file_verified"] != true {
		t.Fatalf("missing invariant audit event: %+v", final)
	}
	finalizeLane(o, good, signedStatus(secret, m, nil, true), nil, emit)
	if good.Status != laneStatusVerified || !good.State.FinalFileVerified {
		t.Fatal("healthy lane could not verify after the other lane failed")
	}
}

// fullScanPublish is the publication pass before lease counts were cached: every
// admission decision rescans the lane. It is the reference for the equivalence test.
func fullScanPublish(o multiReceiverOptions, lanes []*receiverLane, due map[*receiverLane][]int, now time.Time, lastSchedulerWait *time.Time, emitLane func(*receiverLane, transfermetrics.Event)) {
	for _, item := range interleaveLaneTasks(lanes, due) {
		if o.maxInFlight > 0 && activeLaneLeases(lanes) >= o.maxInFlight {
			break
		}
		logWait := now.Sub(*lastSchedulerWait) >= time.Second
		_, waited, err := publishLaneTask(o, item.lane, item.chunk, now, logWait, emitLane)
		if err != nil {
			panic(err)
		}
		if waited && logWait {
			*lastSchedulerWait = now
		}
	}
}

// assignmentDecisionSequence drives one deterministic scenario through a pass
// implementation, with completions, rejections, lease expiry and a paused lane.
func assignmentDecisionSequence(t *testing.T, nc *nats.Conn, m *manifest.Manifest, secret []byte, maxInFlight int, pass func(multiReceiverOptions, []*receiverLane, map[*receiverLane][]int, time.Time, *time.Time, func(*receiverLane, transfermetrics.Event))) []string {
	t.Helper()
	lanes := testLanes(m, "r1", "r2", "r3")
	base := time.Now().UTC().Truncate(time.Hour)
	for _, lane := range lanes {
		lane.State.LeaseTimeout = 2 * time.Second
		lane.State.ConfigurePlacement(m)
	}
	for _, agent := range []string{"a1", "a2", "a3", "a4"} {
		lanes[0].State.RegisterHeartbeat(protocol.AgentHeartbeat{AgentID: agent, Status: "ready", Capacity: 2, Timestamp: base}, base)
	}
	var sequence []string
	emit := func(lane *receiverLane, event transfermetrics.Event) {
		sequence = append(sequence, fmt.Sprintf("%s|%s|chunk=%d|attempt=%d|agent=%s|reason=%s", lane.ID, event.Type, event.ChunkIndex, event.Attempt, event.AgentID, event.Reason))
	}
	o := multiReceiverOptions{m: m, secret: secret, nc: nc, mode: schedulingModeDualTrustAdaptive, senderURL: "http://sender", strictTargeting: true,
		maxInFlightPerLane: 3, maxInFlight: maxInFlight, agentHeartbeatTTL: 24 * time.Hour}
	var lastWait time.Time
	for round := 0; round < 600; round++ {
		now := base.Add(time.Duration(round) * 500 * time.Millisecond)
		due := make(map[*receiverLane][]int, len(lanes))
		terminal := 0
		for index, lane := range lanes {
			if lane.State.TerminalCount() == m.TotalChunks {
				terminal++
				continue
			}
			if index == 1 && round >= 10 && round < 16 {
				lane.unreachableSince.Store(now.UnixNano())
			} else {
				lane.unreachableSince.Store(0)
			}
			tasks := lane.State.DueTasks(now)
			sort.Ints(tasks)
			due[lane] = tasks
		}
		if terminal == len(lanes) {
			return sequence
		}
		pass(o, lanes, due, now, &lastWait, emit)
		for laneIndex, lane := range lanes {
			indices := make([]int, 0, 3)
			for index, chunk := range lane.State.Chunks {
				if chunk.State == scheduler.StateInProgress {
					indices = append(indices, index)
				}
			}
			sort.Ints(indices)
			for _, index := range indices {
				chunk := lane.State.Chunks[index]
				status, reason := protocol.ResultCompleted, ""
				switch (round*7 + index*13 + laneIndex) % 11 {
				case 0, 1:
					continue // the lease expires
				case 2:
					status, reason = protocol.ResultRejected, string(protocol.RejectHashMismatch)
				}
				result := signedLaneResult(m, secret, lane, index, chunk.Attempt, chunk.AssignedAgent, status, reason)
				result.StartedAt, result.CompletedAt = now, now
				_ = lane.State.ApplyVerifiedResult(result, m, secret, now)
			}
		}
	}
	t.Fatal("deterministic scenario did not finish")
	return nil
}

func TestCachedLeaseCountsKeepAssignmentDecisionsIdentical(t *testing.T) {
	secret := []byte("public-test-secret")
	m := invariantTestManifest(t, secret)
	nc, err := nats.Connect(startTestNATS(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	cached := func(o multiReceiverOptions, lanes []*receiverLane, due map[*receiverLane][]int, now time.Time, lastWait *time.Time, emit func(*receiverLane, transfermetrics.Event)) {
		publishDueLaneTasks(o, lanes, due, now, lastWait, func() {}, func(*receiverLane) {}, emit)
	}
	reference := func(o multiReceiverOptions, lanes []*receiverLane, due map[*receiverLane][]int, now time.Time, lastWait *time.Time, emit func(*receiverLane, transfermetrics.Event)) {
		fullScanPublish(o, lanes, due, now, lastWait, emit)
	}
	for _, maxInFlight := range []int{0, 5} {
		t.Run(fmt.Sprintf("max-in-flight-%d", maxInFlight), func(t *testing.T) {
			want := assignmentDecisionSequence(t, nc, m, secret, maxInFlight, reference)
			got := assignmentDecisionSequence(t, nc, m, secret, maxInFlight, cached)
			retries := 0
			for _, entry := range want {
				if strings.Contains(entry, "|attempt=2|") || strings.Contains(entry, "|attempt=3|") {
					retries++
				}
			}
			if len(want) <= m.TotalChunks*3 || retries == 0 {
				t.Fatalf("scenario too weak: decisions=%d retries=%d", len(want), retries)
			}
			if !reflect.DeepEqual(got, want) {
				for i := 0; i < len(want) && i < len(got); i++ {
					if got[i] != want[i] {
						t.Fatalf("decision %d differs: cached=%q full-scan=%q", i, got[i], want[i])
					}
				}
				t.Fatalf("decision count differs: cached=%d full-scan=%d", len(got), len(want))
			}
		})
	}
}

func TestCachedLeaseCountMatchesFullScanAfterPublication(t *testing.T) {
	m := multiTestManifest(t, []byte("s"))
	lane := testLanes(m, "r1")[0]
	registerTestAgent(lane.State, "a1")
	lane.cacheActiveLeases()
	if _, ok := lane.State.MarkPublishedTo(0, "a1", time.Now()); !ok {
		t.Fatal("publication failed")
	}
	lane.cachedLeases++
	if lane.activeLeases() != activeChunkLeases(lane.State) {
		t.Fatalf("cached=%d scan=%d", lane.activeLeases(), activeChunkLeases(lane.State))
	}
}
