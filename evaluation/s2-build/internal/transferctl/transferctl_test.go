package transferctl

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

func TestRedactionAndRenderNeverExposeSensitiveValues(t *testing.T) {
	input := map[string]any{"secret": "LEAK", "nested": map[string]any{"capability_token": "LEAK2", "score": 0.9}, "signature": "LEAK3"}
	redacted := RedactMap(input)
	data, _ := json.Marshal(redacted)
	if strings.Contains(string(data), "LEAK") || redacted["nested"].(map[string]any)["score"] != 0.9 {
		t.Fatalf("redaction failed: %s", data)
	}
	snapshot := Snapshot{GeneratedAt: time.Now(), State: Connected, SessionID: "0123456789abcdefSECRET", Events: []EventView{{Type: "assignment", Details: redacted}}}
	rendered := Render(snapshot, UIState{View: EventsView}, 120, 30, true)
	if strings.Contains(rendered, "0123456789abcdefSECRET") || strings.Contains(rendered, "LEAK") {
		t.Fatalf("sensitive value rendered: %s", rendered)
	}
}

func TestEvidencePolicyLabelIsExplicitAndReadOnly(t *testing.T) {
	s := Snapshot{Overview: Overview{Policy: "dual-trust-provenance-v2", EvidenceMode: "provenance-enforced", ReceiptProtocol: 4, ContentClaimProtocol: 3}}
	before, _ := json.Marshal(s)
	view := Render(s, UIState{View: OverviewView}, 120, 40, true)
	after, _ := json.Marshal(s)
	if !bytes.Equal(before, after) || !strings.Contains(view, "dual-trust-provenance-v2") || !strings.Contains(view, "receipt=v4 content-claim=v3") {
		t.Fatal("missing policy/protocol label or monitoring mutation")
	}
}

func TestAuthenticatedReceiverStatusMapping(t *testing.T) {
	dir := t.TempDir()
	secret := []byte("correct horse battery staple")
	input := filepath.Join(dir, "input.bin")
	if err := os.WriteFile(input, []byte("abcdefgh"), 0o600); err != nil {
		t.Fatal(err)
	}
	mf, err := manifest.GenerateFromFile(context.Background(), input, 4, "session-authenticated", secret)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := manifest.Save(manifestPath, mf); err != nil {
		t.Fatal(err)
	}
	status := receiver.SessionStatus{Version: 1, SessionID: mf.SessionID, CompletedChunks: 1, TotalChunks: mf.TotalChunks, ManifestDigest: manifest.IdentityDigest(mf), Lifecycle: "active", VerifiedChunks: []int{0}}
	fields := transfercrypto.StatusAuthFields{Version: status.Version, SessionID: status.SessionID, CompletedChunks: status.CompletedChunks, TotalChunks: status.TotalChunks, ManifestDigest: status.ManifestDigest, Lifecycle: status.Lifecycle, VerifiedChunks: status.VerifiedChunks}
	status.Signature = transfercrypto.SignStatus(secret, fields)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(status) }))
	defer server.Close()
	mon, err := NewMonitor(Options{ReceiverURL: server.URL, ManifestPath: manifestPath, Secret: string(secret)})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := mon.Refresh(context.Background())
	if snapshot.State != Connected || snapshot.Overview.CompletedChunks != 1 || snapshot.Overview.Progress != .5 {
		t.Fatalf("status mapping failed: %+v", snapshot)
	}
	encoded, _ := json.Marshal(snapshot)
	if strings.Contains(string(encoded), status.Signature) || strings.Contains(string(encoded), mf.FinalFileHash) {
		t.Fatal("JSON fallback leaked signature or full file hash")
	}
	server.Close()
	stale := mon.Refresh(context.Background())
	if stale.State != Stale || stale.Overview.CompletedChunks != 1 {
		t.Fatalf("last authenticated status was not retained with explicit stale state: %+v", stale)
	}
}

func TestDisconnectedSourceIsExplicit(t *testing.T) {
	mon, err := NewMonitor(Options{ReceiverURL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := mon.Refresh(context.Background())
	if snapshot.State != Disconnected || snapshot.Sources["receiver"].Error == "" {
		t.Fatalf("unexpected health: %+v", snapshot.Sources)
	}
}

func TestCheckpointMappingTraceAndNoMutation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "checkpoint.json")
	state := scheduler.NewState(3)
	state.Policy = scheduler.PolicyDualTrustAdaptive
	state.SharedNetworkDegraded = true
	state.Agents["agent-very-long-identity"] = &scheduler.AgentStats{Registered: true, AgentKeyID: "kid", AgentState: scheduler.AgentProbation, SecurityTrust: .7, OperationalReliability: .8, PerformanceScore: .9, Capacity: 4, AvailableSlots: 3}
	state.LastDecisionTrace = scheduler.CausalDecisionTrace{Timestamp: time.Now(), PolicyVersion: "dual-trust-v1", ConfigDigest: strings.Repeat("a", 64), SelectedAgent: "agent-very-long-identity", Candidates: []scheduler.CandidateDecision{{AgentID: "agent-very-long-identity", Eligible: true, FinalScore: .8}}}
	envelope := map[string]any{"version": 4, "file_id": "file", "session_id": "session", "saved_at": time.Now(), "state": state}
	raw, _ := json.Marshal(envelope)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	mon, err := NewMonitor(Options{ReceiverURL: "", CheckpointPath: path})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := mon.Refresh(context.Background())
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("read-only monitor changed checkpoint")
	}
	if len(snapshot.Agents) != 1 || snapshot.Agents[0].SecurityTrust != .7 || snapshot.Trace.SelectedAgent == "" {
		t.Fatalf("mapping failed: %+v", snapshot)
	}
	if len(snapshot.Trace.ConfigDigest) >= 64 {
		t.Fatal("full config digest exposed")
	}
}

func TestValidatedEventsAreBoundedFilteredAndTraceMapped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	key := []byte("audit-secret-value")
	previous := ""
	var lines []string
	for i := 0; i < 3; i++ {
		event := metrics.Event{Timestamp: time.Now().Add(time.Duration(i) * time.Second), Type: "assignment", AgentID: "agent-long-identity-123", ChunkIndex: i, Reason: "selected"}
		if i == 2 {
			event.Metrics = map[string]any{"causal_trace": scheduler.CausalDecisionTrace{Timestamp: time.Now(), PolicyVersion: "policy", ConfigDigest: strings.Repeat("b", 64), SelectedAgent: "agent-long-identity-123"}}
		}
		event.PreviousHash = previous
		event.EventHash = metrics.ComputeEventHash(event)
		event.AuditMAC = metrics.ComputeEventMAC(event, key)
		previous = event.EventHash
		data, _ := json.Marshal(event)
		lines = append(lines, string(data))
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mon, err := NewMonitor(Options{ReceiverURL: "", Secret: string(key), EventsPath: path, EventBuffer: 2})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := mon.Refresh(context.Background())
	if len(snapshot.Events) != 2 || snapshot.Trace.SelectedAgent == "" {
		t.Fatalf("event mapping failed: %+v", snapshot)
	}
	if cap(snapshot.Events) > 2 {
		t.Fatal("snapshot window exceeded configured bound")
	}
	if snapshot.Events[1].Decision == nil {
		t.Fatal("assignment trace not retained on selected event")
	}
	if len(filteredEvents(snapshot.Events, "chunk_index\":2")) != 1 {
		t.Fatal("event filter failed")
	}
}

func TestOfflineCompletionRequiresAuthenticatedFinalEvent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	key := []byte("demo-audit-key")
	recorder, err := metrics.NewRecorderWithKey(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := recorder.Emit(metrics.Event{Timestamp: time.Now().UTC(), Type: "final", SessionID: "session-one", Status: "verified", Bytes: 4096}); err != nil {
		t.Fatal(err)
	}
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	good, err := NewMonitor(Options{EventsPath: path, Secret: string(key)})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := good.Refresh(context.Background())
	if !snapshot.Overview.FinalVerified || snapshot.Overview.VerifiedBytes != 4096 || snapshot.Overview.FinalValidation != "verified (authenticated replay)" {
		t.Fatalf("authenticated final event not reflected: %+v", snapshot.Overview)
	}
	bad, err := NewMonitor(Options{EventsPath: path, Secret: "wrong-key"})
	if err != nil {
		t.Fatal(err)
	}
	snapshot = bad.Refresh(context.Background())
	if snapshot.Overview.FinalVerified || snapshot.Overview.VerifiedBytes != 0 || snapshot.Sources["events"].State == Connected {
		t.Fatalf("unauthenticated completion was displayed: %+v", snapshot)
	}
}

func TestStage5EvidenceAndCheckpointAuthentication(t *testing.T) {
	dir := t.TempDir()
	key := []byte("demo-audit-key")
	eventsPath := filepath.Join(dir, "events.jsonl")
	recorder, err := metrics.NewRecorderWithKey(eventsPath, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := recorder.Emit(metrics.Event{Type: "final", SessionID: "session-one", Status: "verified", Bytes: 4096}); err != nil {
		t.Fatal(err)
	}
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "result.json"), []byte(`{"scenario":"normal","mode":"dual-trust-adaptive","result":"PASS","hash_match":true,"duration_ms":10}`), 0o600); err != nil {
		t.Fatal(err)
	}
	checkpoint := filepath.Join(dir, "checkpoint.json")
	state := scheduler.NewState(1)
	state.Agents["honest-agent"] = &scheduler.AgentStats{Registered: true, SecurityTrust: 1}
	if err := scheduler.SaveCheckpointWithMetadata(checkpoint, "file", "session-one", state, scheduler.CheckpointMetadata{AuthKey: key}); err != nil {
		t.Fatal(err)
	}
	mon, err := NewMonitor(Options{Secret: string(key), EventsPath: eventsPath, CheckpointPath: checkpoint, EvidencePath: dir})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := mon.Refresh(context.Background())
	if !snapshot.Overview.CheckpointAuthenticated || len(snapshot.Evidence) != 1 || snapshot.Evidence[0].Classification != "stage5_events_authenticated_result_unsealed" || snapshot.Evidence[0].Metrics["authenticated_final"] != "true" {
		t.Fatalf("authenticated evidence missing: %+v", snapshot)
	}
	data, err := os.ReadFile(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(data, []byte(`"SecurityTrust": 1`), []byte(`"SecurityTrust": 0`), 1)
	if bytes.Equal(data, tampered) {
		t.Fatal("checkpoint tamper test did not change data")
	}
	if err := os.WriteFile(checkpoint, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot = mon.Refresh(context.Background())
	if snapshot.Sources["checkpoint"].State == Connected || snapshot.Overview.CheckpointAuthenticated {
		t.Fatal("tampered checkpoint displayed as authenticated")
	}
}

func TestEvidenceClassificationAndConcurrentSnapshots(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "result.json")
	if err := os.WriteFile(legacy, []byte(`{"run_id":"legacy"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	mon, err := NewMonitor(Options{ReceiverURL: "", EvidencePath: dir})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := mon.Refresh(context.Background())
	if len(snapshot.Evidence) != 1 || snapshot.Evidence[0].Classification != "legacy_incomplete_validity_metadata" {
		t.Fatalf("classification failed: %+v", snapshot.Evidence)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				_ = mon.Snapshot()
			}
		}()
	}
	for i := 0; i < 3; i++ {
		_ = mon.Refresh(context.Background())
	}
	wg.Wait()
}

func TestArrowKeyDecoding(t *testing.T) {
	keys := make(chan byte, 4)
	go readKeys(strings.NewReader("\x1b[A\x1b[B"), keys)
	var got []byte
	for key := range keys {
		got = append(got, key)
	}
	if string(got) != "kj" {
		t.Fatalf("arrow mapping=%q, want kj", got)
	}
}

func TestSchedulerAndEvidenceRenderingShowsSafetyStates(t *testing.T) {
	snapshot := Snapshot{GeneratedAt: time.Now(), State: Connected, Trace: scheduler.CausalDecisionTrace{Timestamp: time.Now(), SelectedAgent: "healthy", DegradedDiversity: true, ConstraintRelaxation: "insufficient_domains", Candidates: []scheduler.CandidateDecision{{AgentID: "revoked", State: scheduler.AgentQuarantined, Eligible: false, Exclusion: "trusted_key_revoked", FailureDomain: "zone-a"}, {AgentID: "healthy", State: scheduler.AgentHealthy, Eligible: true, FinalScore: .9, AvailabilityScore: .8, PredictionFactor: .95, FailureDomain: "zone-b"}}}}
	rendered := Render(snapshot, UIState{View: SchedulerView}, 140, 35, true)
	for _, want := range []string{"trusted_key_revoked", "insufficient_domains", "zone-a", "healthy"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("scheduler rendering omitted %q: %s", want, rendered)
		}
	}
	snapshot.Evidence = []EvidenceView{{Classification: "valid_fully_verifiable", Scenario: "scenario-a", Seed: 42, Validity: "valid", EvidenceClass: "local controlled experiment", Metrics: map[string]string{"verified_throughput": "12.3 Mbit/s"}}}
	rendered = Render(snapshot, UIState{View: EvidenceViewTab}, 140, 35, true)
	for _, want := range []string{"local controlled experiment", "verified_throughput", "12.3 Mbit/s"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("evidence rendering omitted %q", want)
		}
	}
}
