package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	transfermetrics "github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/reload"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/nats-io/nats.go"
)

func signedStatus(secret []byte, m *manifest.Manifest, verified []int, final bool) receiver.SessionStatus {
	status := receiver.SessionStatus{Version: 2, SessionID: m.SessionID, CompletedChunks: len(verified), TotalChunks: m.TotalChunks, ExpectedFinalFileHash: m.FinalFileHash, ManifestDigest: manifest.IdentityDigest(m), Lifecycle: "active", VerifiedChunks: verified, ExpiresAt: time.Now().UTC().Add(time.Hour)}
	if final {
		status.ActualFinalFileHash = m.FinalFileHash
		status.FinalFileVerified = true
		status.Lifecycle = "completed"
	}
	status.Signature = transfercrypto.SignStatus(secret, status.AuthFields())
	return status
}

func statusServer(t *testing.T, status receiver.SessionStatus) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/status" || r.URL.Query().Get("session_id") != status.SessionID {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(status)
	}))
	t.Cleanup(server.Close)
	return server
}

func testRecorder(t *testing.T) (*transfermetrics.Recorder, string) {
	t.Helper()
	path := t.TempDir() + "/events.jsonl"
	recorder, err := transfermetrics.NewRecorderWithKey(path, []byte("audit"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recorder.Close() })
	return recorder, path
}

func readEvents(t *testing.T, path string) []transfermetrics.Event {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var events []transfermetrics.Event
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	for scanner.Scan() {
		var event transfermetrics.Event
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	return events
}

func completeLaneLocally(lane *receiverLane, agentID string) {
	for _, chunk := range lane.State.Chunks {
		chunk.State = scheduler.StateCompleted
		chunk.ReceiptVerified = true
		chunk.AssignedAgent = agentID
		chunk.Attempt = 1
	}
}

func TestFinalizeLaneVerifiesEachReceiverIndependently(t *testing.T) {
	secret := []byte("lane-secret")
	m := multiTestManifest(t, secret)
	lanes := testLanes(m, "r1", "r2")
	good := statusServer(t, signedStatus(secret, m, nil, true))
	bad := statusServer(t, signedStatus(secret, m, nil, false))
	lanes[0].URL, lanes[1].URL = good.URL, bad.URL
	recorder, eventsPath := testRecorder(t)
	o := multiReceiverOptions{m: m, secret: secret, statusClient: http.DefaultClient, recorder: recorder}
	emit := func(lane *receiverLane, event transfermetrics.Event) {
		event.Metrics = map[string]any{"receiver_id": lane.ID}
		_ = recorder.Emit(event)
	}
	for _, lane := range lanes {
		completeLaneLocally(lane, "a1")
		status, err := fetchReceiverStatus(o.statusClient, lane.URL, m.SessionID)
		finalizeLane(o, lane, status, err, emit)
	}
	if lanes[0].Status != laneStatusVerified || lanes[0].FinalHash != m.FinalFileHash || !lanes[0].State.FinalFileVerified {
		t.Fatalf("r1 should verify: %+v", lanes[0])
	}
	if lanes[1].Status != laneStatusFailed || lanes[1].Reason != "final_verification_failed" || lanes[1].State.FinalFileVerified {
		t.Fatalf("r2 should fail on its own: status=%s reason=%s", lanes[1].Status, lanes[1].Reason)
	}
	forged := signedStatus([]byte("wrong-secret"), m, nil, true)
	lanes2 := testLanes(m, "r3")
	lanes2[0].URL = statusServer(t, forged).URL
	completeLaneLocally(lanes2[0], "a1")
	status, err := fetchReceiverStatus(o.statusClient, lanes2[0].URL, m.SessionID)
	finalizeLane(o, lanes2[0], status, err, emit)
	if lanes2[0].Status != laneStatusFailed {
		t.Fatal("status signed with the wrong secret verified a lane")
	}
	finals := 0
	for _, event := range readEvents(t, eventsPath) {
		if event.Type == "receiver_lane_final" {
			finals++
		}
	}
	if finals != 3 {
		t.Fatalf("expected one receiver_lane_final event per lane, got %d", finals)
	}
}

func TestApplyLaneResultRecordsLaneAndUpdatesSharedAgent(t *testing.T) {
	secret := []byte("lane-secret")
	m := multiTestManifest(t, secret)
	lanes := testLanes(m, "r1", "r2")
	registerTestAgent(lanes[0].State, "a1")
	recorder, eventsPath := testRecorder(t)
	o := multiReceiverOptions{m: m, secret: secret, recorder: recorder}
	emit := func(lane *receiverLane, event transfermetrics.Event) {
		if event.Metrics == nil {
			event.Metrics = map[string]any{}
		}
		event.Metrics["receiver_id"] = lane.ID
		_ = recorder.Emit(event)
	}
	lanes[1].State.MarkPublishedTo(2, "a1", time.Now())
	applyLaneResult(o, lanes[1], signedLaneResult(m, secret, lanes[1], 2, 1, "a1", protocol.ResultCompleted, ""), emit)
	if lanes[1].State.Chunks[2].State != scheduler.StateCompleted || lanes[0].State.Chunks[2].State != scheduler.StatePending {
		t.Fatal("result was not applied to exactly its own lane")
	}
	if lanes[0].State.Agents["a1"].Completed != 1 {
		t.Fatal("shared Agent ledger did not record the completion")
	}
	// A duplicate is ignored by the unchanged scheduler logic.
	applyLaneResult(o, lanes[1], signedLaneResult(m, secret, lanes[1], 2, 1, "a1", protocol.ResultCompleted, ""), emit)
	var results []transfermetrics.Event
	for _, event := range readEvents(t, eventsPath) {
		if event.Type == "result" {
			results = append(results, event)
		}
	}
	if len(results) != 2 || results[0].Status != string(protocol.ResultCompleted) || results[1].Status != "ignored" {
		t.Fatalf("unexpected result events %+v", results)
	}
	if results[0].Metrics["receiver_id"] != "r2" || !strings.HasSuffix(results[0].AssignmentID, ":rcv:r2") {
		t.Fatalf("result event is not attributed to its lane: %+v", results[0])
	}
}

func TestDecodeLaneResultAppliesStage0MessageChecks(t *testing.T) {
	secret := []byte("lane-secret")
	m := multiTestManifest(t, secret)
	recorder, _ := testRecorder(t)
	o := multiReceiverOptions{m: m, secret: secret, recorder: recorder, agentReplay: identity.NewReplayVerifier(time.Minute, 100)}
	encode := func(result protocol.ChunkResult) *nats.Msg {
		data, _ := json.Marshal(result)
		return &nats.Msg{Subject: protocol.SubjectChunkResults, Data: data}
	}
	lane := &receiverLane{ID: "r1"}
	valid := signedLaneResult(m, secret, lane, 0, 1, "a1", protocol.ResultCompleted, "")
	if got, ok := decodeLaneResult(o, encode(valid)); !ok || got.ReceiverID != "r1" {
		t.Fatalf("valid lane result rejected: %+v", got)
	}
	wrongSession := valid
	wrongSession.SessionID = "other"
	if _, ok := decodeLaneResult(o, encode(wrongSession)); ok {
		t.Fatal("result for another session accepted")
	}
	if _, ok := decodeLaneResult(o, &nats.Msg{Data: []byte("{not json")}); ok {
		t.Fatal("malformed result accepted")
	}
	strict := o
	strict.requireAgentSignatures = true
	if _, ok := decodeLaneResult(strict, encode(valid)); ok {
		t.Fatal("unsigned result accepted under strict Agent signatures")
	}
	capabilities := o
	capabilities.requireCapabilities = true
	if _, ok := decodeLaneResult(capabilities, encode(valid)); ok {
		t.Fatal("result without capability accepted under strict capabilities")
	}
}

func TestDecodeLaneHeartbeatChecksIdentityAndFreshness(t *testing.T) {
	now := time.Now().UTC()
	ring, private := testAgentRing(t, now)
	o := multiReceiverOptions{agentPublicKeyring: ring, agentReplay: identity.NewReplayVerifier(time.Minute, 100), requireAgentSignatures: true, agentHeartbeatTTL: 5 * time.Second}
	encode := func(heartbeat protocol.AgentHeartbeat) *nats.Msg {
		data, _ := json.Marshal(heartbeat)
		return &nats.Msg{Data: data}
	}
	signed := func(requestID string, at time.Time) protocol.AgentHeartbeat {
		heartbeat := protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "agent", AgentKeyID: "key", RequestID: requestID, Timestamp: at, Capacity: 2, Status: "ready"}
		heartbeat.AgentSignature = transfercrypto.SignAgentHeartbeat(private, heartbeat)
		return heartbeat
	}
	if _, ok := decodeLaneHeartbeat(o, encode(signed("fresh", now))); !ok {
		t.Fatal("fresh signed heartbeat rejected")
	}
	if _, ok := decodeLaneHeartbeat(o, encode(signed("fresh", now))); ok {
		t.Fatal("replayed heartbeat accepted")
	}
	if _, ok := decodeLaneHeartbeat(o, encode(protocol.AgentHeartbeat{AgentID: "agent", Timestamp: now})); ok {
		t.Fatal("unsigned heartbeat accepted under strict signatures")
	}
	if _, ok := decodeLaneHeartbeat(o, &nats.Msg{Data: []byte("{")}); ok {
		t.Fatal("malformed heartbeat accepted")
	}
	loose := multiReceiverOptions{agentReplay: identity.NewReplayVerifier(time.Minute, 100), agentHeartbeatTTL: 5 * time.Second}
	if _, ok := decodeLaneHeartbeat(loose, encode(protocol.AgentHeartbeat{AgentID: "agent", Timestamp: now.Add(-time.Minute)})); ok {
		t.Fatal("stale heartbeat accepted")
	}
	loose.requireAuthenticatedHeartbeats = true
	if _, ok := decodeLaneHeartbeat(loose, encode(protocol.AgentHeartbeat{AgentID: "agent", Timestamp: now})); ok {
		t.Fatal("heartbeat without required MAC accepted")
	}
}

func TestKeyringRevocationReleasesLeasesInEveryLane(t *testing.T) {
	now := time.Now().UTC()
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	record := identity.PublicKeyRecord{KeyID: "key", AgentID: "agent", PublicKey: base64.RawStdEncoding.EncodeToString(public), ActivatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Status: identity.KeyActive}
	ring, err := identity.New(identity.File{Version: identity.KeyringVersion, Generation: 1, Keys: []identity.PublicKeyRecord{record}})
	if err != nil {
		t.Fatal(err)
	}
	m := multiTestManifest(t, []byte("s"))
	lanes := testLanes(m, "r1", "r2", "r3")
	lanes[0].State.RegisterHeartbeat(protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "agent", AgentKeyID: "key", Timestamp: now, Status: "ready", Capacity: 8}, now)
	for _, lane := range lanes {
		lane.State.MarkPublishedTo(0, "agent", now)
	}
	record.Status = identity.KeyRevoked
	record.RevokedAt = now.Add(-time.Second)
	b, _ := json.Marshal(identity.File{Version: identity.KeyringVersion, Generation: 2, Keys: []identity.PublicKeyRecord{record}})
	path := t.TempDir() + "/agents.json"
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	recorder, _ := testRecorder(t)
	changes := make(chan reload.FileChange, 1)
	changes <- reload.FileChange{Path: path, Digest: "d", ObservedAt: now}
	drainLaneKeyringReloads(changes, ring, lanes, recorder)
	for _, lane := range lanes {
		if lane.State.Chunks[0].State != scheduler.StatePending || lane.State.Chunks[0].AssignedAgent != "" {
			t.Fatalf("lane %s kept a revoked Agent's lease", lane.ID)
		}
	}
	stats := lanes[0].State.Agents["agent"]
	if !stats.Revoked || stats.ActiveAssignments != 0 {
		t.Fatalf("revocation not reflected in shared ledger: revoked=%t active=%d", stats.Revoked, stats.ActiveAssignments)
	}
}

func TestExpiredAgentKeyIsRevokedInEveryLane(t *testing.T) {
	now := time.Now().UTC()
	ring, _ := testAgentRing(t, now)
	m := multiTestManifest(t, []byte("s"))
	lanes := testLanes(m, "r1", "r2")
	lanes[0].State.RegisterHeartbeat(protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "agent", AgentKeyID: "key", Timestamp: now, Status: "ready", Capacity: 8}, now)
	for _, lane := range lanes {
		lane.State.MarkPublishedTo(1, "agent", now)
	}
	recorder, _ := testRecorder(t)
	enforceExpiredLaneAgentKeys(ring, lanes, now.Add(2*time.Hour), recorder)
	for _, lane := range lanes {
		if lane.State.Chunks[1].State != scheduler.StatePending {
			t.Fatalf("lane %s kept an expired Agent's lease", lane.ID)
		}
	}
	enforceExpiredLaneAgentKeys(nil, lanes, now, recorder)
}

func TestResumeLanesReconcilesEachReceiverIndependently(t *testing.T) {
	secret := []byte("lane-secret")
	m := multiTestManifest(t, secret)
	base := t.TempDir() + "/checkpoint.json"
	specs := []laneSpec{{"r1", ""}, {"r2", ""}, {"r3", ""}}
	newState := func() *scheduler.State {
		return scheduler.NewStateWithConfig(m.TotalChunks, 3, time.Minute, scheduler.DefaultConfig())
	}
	// r1 has a saved checkpoint whose shared ledger knows Agent a1.
	saved := newReceiverLanes(specs[:1], newState, base)[0]
	registerTestAgent(saved.State, "a1")
	saved.State.Agents["a1"].Completed = 7
	if err := scheduler.SaveCheckpointWithMetadata(saved.CheckpointPath, m.FileID, m.SessionID, saved.State, scheduler.CheckpointMetadata{ManifestDigest: manifest.IdentityDigest(m), Lifecycle: "active", ExpiresAt: time.Now().Add(time.Hour), AuthKey: secret}); err != nil {
		t.Fatal(err)
	}
	r1 := statusServer(t, signedStatus(secret, m, []int{0, 1}, false))
	r2 := statusServer(t, signedStatus(secret, m, []int{2}, false))
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	specs[0].URL, specs[1].URL, specs[2].URL = r1.URL, r2.URL, down.URL
	lanes := newReceiverLanes(specs, newState, base)
	recorder, _ := testRecorder(t)
	resumeLanes(multiReceiverOptions{m: m, secret: secret, statusClient: http.DefaultClient, recorder: recorder, maxAttempts: 3}, lanes)
	if lanes[0].done() || lanes[0].State.Chunks[0].State != scheduler.StateCompleted || lanes[0].State.Chunks[1].State != scheduler.StateCompleted || lanes[0].State.Chunks[2].State == scheduler.StateCompleted {
		t.Fatal("r1 did not resume from its own checkpoint and receiver")
	}
	if lanes[1].done() || lanes[1].State.Chunks[2].State != scheduler.StateCompleted || lanes[1].State.Chunks[0].State == scheduler.StateCompleted {
		t.Fatal("r2 did not reconcile its own receiver progress")
	}
	if lanes[2].Status != laneStatusFailed || lanes[2].Reason != "receiver_resume_unreachable" {
		t.Fatalf("unreachable r3 should fail alone: %s %s", lanes[2].Status, lanes[2].Reason)
	}
	for _, lane := range lanes {
		if stats := lane.State.Agents["a1"]; stats == nil || stats.Completed != 7 {
			t.Fatalf("lane %s did not adopt the restored shared Agent ledger", lane.ID)
		}
	}
}
