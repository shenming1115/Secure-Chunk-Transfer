package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

func TestParseReceiverLanes(t *testing.T) {
	lanes, err := parseReceiverLanes(" r1=http://127.0.0.1:9001, r2=https://recv-2:9443 ")
	if err != nil || len(lanes) != 2 || lanes[0] != (laneSpec{"r1", "http://127.0.0.1:9001"}) || lanes[1] != (laneSpec{"r2", "https://recv-2:9443"}) {
		t.Fatalf("unexpected lanes %+v err=%v", lanes, err)
	}
	if lanes, err := parseReceiverLanes(""); err != nil || lanes != nil {
		t.Fatalf("empty spec must mean stage0 single receiver: %+v %v", lanes, err)
	}
	for name, spec := range map[string]string{
		"missing url":   "r1=",
		"missing id":    "=http://a",
		"no separator":  "r1",
		"bad scheme":    "r1=ftp://a",
		"bad id":        "r 1=http://a",
		"duplicate id":  "r1=http://a,r1=http://b",
		"duplicate url": "r1=http://a,r2=http://a",
	} {
		if _, err := parseReceiverLanes(spec); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestValidateLanesAgainstManifestRecipients(t *testing.T) {
	m := &manifest.Manifest{Recipients: []string{"r1", "r2"}}
	if err := validateLanesAgainstManifest([]laneSpec{{"r2", "http://b"}, {"r1", "http://a"}}, m); err != nil {
		t.Fatal(err)
	}
	if err := validateLanesAgainstManifest([]laneSpec{{"r1", "http://a"}}, m); err == nil {
		t.Fatal("missing recipient lane accepted")
	}
	if err := validateLanesAgainstManifest([]laneSpec{{"r1", "http://a"}, {"r3", "http://c"}}, m); err == nil {
		t.Fatal("unlisted receiver lane accepted")
	}
	if err := validateLanesAgainstManifest([]laneSpec{{"x", "http://a"}, {"y", "http://b"}}, &manifest.Manifest{}); err != nil {
		t.Fatal("manifest without recipients must not constrain lanes")
	}
}

func multiTestManifest(t *testing.T, secret []byte) *manifest.Manifest {
	t.Helper()
	source := filepath.Join(t.TempDir(), "source.bin")
	if err := os.WriteFile(source, []byte(strings.Repeat("0123456789abcdef", 8)), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := manifest.GenerateFromFileWithOptions(context.Background(), source, 32, "", "1", "key", secret)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func testLanes(m *manifest.Manifest, ids ...string) []*receiverLane {
	specs := make([]laneSpec, len(ids))
	for i, id := range ids {
		specs[i] = laneSpec{ID: id, URL: "http://" + id}
	}
	lanes := newReceiverLanes(specs, func() *scheduler.State {
		s := scheduler.NewStateWithConfig(m.TotalChunks, 3, time.Minute, scheduler.DefaultConfig())
		_ = s.SetPolicy(scheduler.PolicyDualTrustAdaptive)
		for i, chunk := range m.Chunks {
			s.Chunks[i].ExpectedSize = chunk.Size
		}
		return s
	}, "")
	return lanes
}

func signedLaneResult(m *manifest.Manifest, secret []byte, lane *receiverLane, index, attempt int, agentID string, status protocol.ChunkResultStatus, reason string) protocol.ChunkResult {
	chunk := m.Chunks[index]
	receiptStatus := string(protocol.ResultAccepted)
	if status == protocol.ResultRejected {
		receiptStatus = string(protocol.ResultRejected)
	}
	receipt := &protocol.Receipt{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ChunkIndex: index, Attempt: attempt, AgentID: agentID, Status: receiptStatus, Reason: reason, Nonce: chunk.Nonce, BLAKE3Hash: chunk.BLAKE3Hash}
	receipt.Signature = transfercrypto.SignReceipt(secret, transfercrypto.ReceiptAuthFields{FileID: receipt.FileID, FileVersion: receipt.FileVersion, SessionID: receipt.SessionID, Index: index, Attempt: attempt, AgentID: agentID, Status: receipt.Status, Reason: reason, Nonce: receipt.Nonce, Hash: receipt.BLAKE3Hash})
	now := time.Now().UTC()
	return protocol.ChunkResult{FileID: m.FileID, SessionID: m.SessionID, ChunkIndex: index, Attempt: attempt, AgentID: agentID, Status: status, ReceiverReason: reason, Receipt: receipt, ReceiverID: lane.ID, StartedAt: now, CompletedAt: now, DurationMS: 5}
}

func registerTestAgent(state *scheduler.State, agentID string) {
	state.RegisterHeartbeat(protocol.AgentHeartbeat{AgentID: agentID, Status: "ready", Capacity: 8, Timestamp: time.Now()}, time.Now())
}

func TestLanesShareOneAgentLedger(t *testing.T) {
	secret := []byte("lane-secret")
	m := multiTestManifest(t, secret)
	lanes := testLanes(m, "r1", "r2", "r3")
	registerTestAgent(lanes[0].State, "a1")
	for _, lane := range lanes {
		if lane.State.Agents["a1"] != lanes[0].State.Agents["a1"] {
			t.Fatalf("lane %s does not share the Agent ledger", lane.ID)
		}
		if _, ok := lane.State.MarkPublishedTo(0, "a1", time.Now()); !ok {
			t.Fatalf("lane %s could not publish chunk 0", lane.ID)
		}
	}
	stats := lanes[0].State.Agents["a1"]
	if stats.ActiveAssignments != 3 {
		t.Fatalf("shared ledger should count one lease per lane, got %d", stats.ActiveAssignments)
	}
	for _, lane := range lanes {
		if err := lane.State.ApplyVerifiedResult(signedLaneResult(m, secret, lane, 0, 1, "a1", protocol.ResultCompleted, ""), m, secret, time.Now()); err != nil {
			t.Fatalf("lane %s: %v", lane.ID, err)
		}
	}
	if stats.Completed != 3 || stats.ActiveAssignments != 0 {
		t.Fatalf("each receiver receipt must update the one Agent ledger: completed=%d active=%d", stats.Completed, stats.ActiveAssignments)
	}
	for _, lane := range lanes {
		if lane.State.Chunks[0].State != scheduler.StateCompleted || lane.State.Chunks[1].State != scheduler.StatePending {
			t.Fatalf("lane %s chunk state is not independent", lane.ID)
		}
	}
}

// A receipt from one receiver reaches the shared Security Trust through the
// unchanged scheduler logic. This is also the lying-receiver exposure that
// DESIGN.md section 5 documents as a limitation.
func TestRejectingReceiptFromOneLaneLowersSharedSecurityTrust(t *testing.T) {
	secret := []byte("lane-secret")
	m := multiTestManifest(t, secret)
	lanes := testLanes(m, "r1", "r2")
	registerTestAgent(lanes[0].State, "a1")
	reference := scheduler.NewStateWithConfig(m.TotalChunks, 3, time.Minute, scheduler.DefaultConfig())
	_ = reference.SetPolicy(scheduler.PolicyDualTrustAdaptive)
	registerTestAgent(reference, "a1")
	lanes[1].State.MarkPublishedTo(0, "a1", time.Now())
	reference.MarkPublishedTo(0, "a1", time.Now())
	if err := lanes[1].State.ApplyVerifiedResult(signedLaneResult(m, secret, lanes[1], 0, 1, "a1", protocol.ResultRejected, string(protocol.RejectHashMismatch)), m, secret, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := reference.ApplyVerifiedResult(signedLaneResult(m, secret, lanes[1], 0, 1, "a1", protocol.ResultRejected, string(protocol.RejectHashMismatch)), m, secret, time.Now()); err != nil {
		t.Fatal(err)
	}
	shared, single := lanes[0].State.Agents["a1"], reference.Agents["a1"]
	if shared.SecurityTrust >= 1 || shared.SecurityTrust != single.SecurityTrust || shared.OperationalReliability != single.OperationalReliability {
		t.Fatalf("lane receipt must update trust exactly like a single-receiver receipt: shared S=%v O=%v single S=%v O=%v", shared.SecurityTrust, shared.OperationalReliability, single.SecurityTrust, single.OperationalReliability)
	}
	if lanes[0].State.Chunks[0].Attempt != 0 {
		t.Fatal("a rejection on r2 changed r1's chunk state")
	}
}

func TestRouteLaneResult(t *testing.T) {
	lanes := map[string]*receiverLane{"r1": {ID: "r1", Status: laneStatusActive}, "r2": {ID: "r2", Status: laneStatusVerified}}
	cases := []struct {
		result protocol.ChunkResult
		lane   string
		reason string
	}{
		{protocol.ChunkResult{ReceiverID: "r1"}, "r1", ""},
		{protocol.ChunkResult{}, "", "missing_receiver_id"},
		{protocol.ChunkResult{ReceiverID: "r9"}, "", "unknown_receiver_id"},
		{protocol.ChunkResult{ReceiverID: "r1", Receipt: &protocol.Receipt{DestinationID: "r2"}}, "", "receipt_destination_mismatch"},
		{protocol.ChunkResult{ReceiverID: "r1", Receipt: &protocol.Receipt{DestinationID: "r1"}}, "r1", ""},
		{protocol.ChunkResult{ReceiverID: "r2"}, "", "lane_already_verified"},
	}
	for i, c := range cases {
		lane, reason := routeLaneResult(lanes, c.result)
		got := ""
		if lane != nil {
			got = lane.ID
		}
		if got != c.lane || reason != c.reason {
			t.Fatalf("case %d: lane=%q reason=%q want lane=%q reason=%q", i, got, reason, c.lane, c.reason)
		}
	}
}

func TestFailLaneReleasesLeasesWithoutAffectingOtherLanes(t *testing.T) {
	m := multiTestManifest(t, []byte("s"))
	lanes := testLanes(m, "r1", "r2")
	registerTestAgent(lanes[0].State, "a1")
	lanes[0].State.MarkPublishedTo(0, "a1", time.Now())
	lanes[1].State.MarkPublishedTo(0, "a1", time.Now())
	lanes[1].State.MarkPublishedTo(1, "a1", time.Now())
	stats := lanes[0].State.Agents["a1"]
	trustBefore, reliabilityBefore := stats.SecurityTrust, stats.OperationalReliability
	failLane(lanes[1], "receiver_unreachable")
	if lanes[1].Status != laneStatusFailed || !lanes[1].done() || lanes[0].done() {
		t.Fatal("only the failed lane may end")
	}
	if stats.ActiveAssignments != 1 || activeLaneLeases(lanes) != 1 {
		t.Fatalf("failed lane leases not released: active=%d leases=%d", stats.ActiveAssignments, activeLaneLeases(lanes))
	}
	if stats.SecurityTrust != trustBefore || stats.OperationalReliability != reliabilityBefore {
		t.Fatal("failing a lane must not change Agent trust")
	}
	if lanes[0].State.Chunks[0].State != scheduler.StateInProgress {
		t.Fatal("other lane's lease was disturbed")
	}
	failLane(lanes[1], "again")
	if lanes[1].Reason != "receiver_unreachable" {
		t.Fatal("failLane is not idempotent")
	}
	if allLanesDone(lanes) {
		t.Fatal("allLanesDone with an active lane")
	}
}

func TestBuildLaneTaskTargetsLaneReceiver(t *testing.T) {
	secret := []byte("s")
	m := multiTestManifest(t, secret)
	lane := &receiverLane{ID: "r2", URL: "http://127.0.0.1:9002"}
	task := buildLaneTask(m, secret, lane, 1, 2, "http://sender", "a1")
	if task.ReceiverURL != lane.URL || task.ReceiverID != "r2" || task.SenderURL != "http://sender" || task.AgentHint != "a1" || task.Attempt != 2 || task.Chunk.Index != 1 {
		t.Fatalf("unexpected lane task %+v", task)
	}
	if !transfercrypto.VerifyAssignmentSignature(secret, transfercrypto.AssignmentAuthFields{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ChunkIndex: 1, Attempt: 2, AssignedAgent: "a1"}, task.AssignmentSignature) {
		t.Fatal("lane task assignment signature must use the stage0 fields")
	}
	encoded, _ := json.Marshal(task)
	if !strings.Contains(string(encoded), `"receiver_id":"r2"`) {
		t.Fatalf("lane task does not carry receiver_id: %s", encoded)
	}
	if laneMessageID("task:f:s:1:2", "r2") != "task:f:s:1:2:rcv:r2" || laneCheckpointPath("", "r2") != "" || laneCheckpointPath("/tmp/cp.json", "r2") != "/tmp/cp.json.r2" {
		t.Fatal("lane naming changed")
	}
}

func TestProbeLanePausesAndResumes(t *testing.T) {
	var healthy atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !healthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	lane := &receiverLane{ID: "r1", URL: server.URL, Status: laneStatusActive}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	results := make(chan laneProbeResult, 1)
	worker := newLaneProbeWorker(ctx, lane.ID, lane.URL, "session", server.Client(), 10*time.Millisecond, results)
	done := make(chan struct{})
	go func() { defer close(done); worker.run() }()
	o := multiReceiverOptions{m: &manifest.Manifest{SessionID: "session"}}
	select {
	case result := <-results:
		applyLaneProbeResult(o, lane, result, nil)
	case <-time.After(time.Second):
		t.Fatal("initial asynchronous probe did not return")
	}
	if !lane.paused() {
		t.Fatal("failed status probe did not pause its lane")
	}
	healthy.Store(true)
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	for lane.paused() {
		select {
		case result := <-results:
			applyLaneProbeResult(o, lane, result, nil)
		case <-deadline.C:
			t.Fatal("successful status probe did not resume its lane")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("probe worker leaked on session shutdown")
	}
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

func TestInterleaveLaneTasksAlternatesReceivers(t *testing.T) {
	r1, r2, r3 := &receiverLane{ID: "r1"}, &receiverLane{ID: "r2"}, &receiverLane{ID: "r3"}
	got := interleaveLaneTasks([]*receiverLane{r1, r2, r3}, map[*receiverLane][]int{r1: {0, 1, 2}, r2: {5}, r3: {0, 3}})
	want := []string{"r1:0", "r2:5", "r3:0", "r1:1", "r3:3", "r1:2"}
	if len(got) != len(want) {
		t.Fatalf("got %d tasks, want %d", len(got), len(want))
	}
	for i, item := range got {
		if s := item.lane.ID + ":" + strconv.Itoa(item.chunk); s != want[i] {
			t.Fatalf("position %d: got %s want %s", i, s, want[i])
		}
	}
	if len(interleaveLaneTasks([]*receiverLane{r1}, nil)) != 0 {
		t.Fatal("no due work must produce no tasks")
	}
}
