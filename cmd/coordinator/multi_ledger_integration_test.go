//go:build !race

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
	"github.com/capstone/secure-transfer/internal/manifest"
	transfermetrics "github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/sender"
	"github.com/nats-io/nats.go"
)

// The encrypted, root-only matrix complements the historical legacy-HMAC
// harness. Temporary X25519 private keys and the data key exist only in memory;
// evidence contains public envelopes, never a serialized private keyring.
// Run the before-R1 archive with TRANSFER_FIX4B_EXPECT_OLD_LEDGER=1 to retain
// its actual outcomes. That diagnostic mode cannot satisfy fixed assertions.
func TestMultiReceiverV3LedgerMatrixFix4b(t *testing.T) {
	control := os.Getenv("TRANSFER_FIX4_CONTROL") == "1"
	before := os.Getenv("TRANSFER_FIX4B_EXPECT_OLD_LEDGER") == "1"
	selected := os.Getenv("TRANSFER_FIX4B_SCENARIO")
	root := t.TempDir()
	if directory := os.Getenv("TRANSFER_FIX4B_EVIDENCE_DIR"); directory != "" {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		var err error
		root, err = os.MkdirTemp(directory, "multi-ledger-")
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("V3_LEDGER_EVIDENCE=%s control=%t before_r1=%t", root, control, before)
	natsURL := isolationStartNATS(t, root)
	type scenario struct {
		name      string
		chunks    int
		blackhole bool
		lease     time.Duration
		// Run only when selected: these exceed go test's default timeout and need
		// about 4.1 GiB of temporary storage.
		selectedOnly bool
	}
	// normal-1024 uses a longer lease so a slow local disk cannot exhaust attempts
	// through checkpoint backlog; it exercises finalization at 1 GiB scale.
	// normal-1024-lease5 keeps the deployed lease to measure that backlog.
	cases := []scenario{{name: "normal-128", chunks: 128, lease: 5 * time.Second}, {name: "blackhole-128", chunks: 128, blackhole: true, lease: 5 * time.Second}, {name: "normal-512", chunks: 512, lease: 5 * time.Second},
		{name: "normal-1024", chunks: 1024, lease: 30 * time.Second, selectedOnly: true}, {name: "normal-1024-lease5", chunks: 1024, lease: 5 * time.Second, selectedOnly: true}}
	if control && selected == "" {
		selected = "blackhole-128"
	}
	reports := make(map[string]ledgerIntegrationReport)
	matched := 0
	for _, item := range cases {
		if selected != "" && selected != item.name || selected == "" && item.selectedOnly {
			continue
		}
		matched++
		t.Run(item.name, func(t *testing.T) {
			report := ledgerIntegrationSession(t, natsURL, filepath.Join(root, item.name), item.chunks, item.blackhole, control, item.lease)
			reports[item.name] = report
			if before {
				t.Logf("BEFORE_R1_OBSERVATION chunks=%d finals=%v write_failed=%v", item.chunks, report.Finals, report.ReceiverObservations)
				return
			}
			ids := []string{"r1", "r2", "r3"}
			if item.blackhole {
				ids = []string{"r1", "r2"}
			}
			if !control {
				// 2 s next-probe wait + 5 s status timeout + 30 s outage grace,
				// with 53 s additional allowance for healthy work and persistence.
				if item.blackhole && report.ElapsedSeconds > 90 {
					t.Errorf("fixed v3 blackhole session exceeded 90 s: %.3f s", report.ElapsedSeconds)
				}
				for _, id := range ids {
					if report.Finals[id].Status != laneStatusVerified || report.OutputSHA256[id] != report.SourceSHA256 {
						t.Errorf("fixed v3 lane %s did not verify/hash-match: %+v", id, report.Finals[id])
					}
					if report.ReceiverObservations[id].WriteFailed != 0 {
						t.Errorf("fixed v3 lane %s emitted write_failed", id)
					}
					// Below the Coordinator's 5 s status timeout, including while
					// the Receiver hashes and publishes the whole file.
					if latency := report.ReceiverObservations[id].MaximumStatusMS; latency >= 5000 {
						t.Errorf("fixed v3 lane %s status took %d ms", id, latency)
					}
				}
			}
			if item.blackhole {
				if report.FaultAt.IsZero() || report.Finals["r3"].Status != laneStatusFailed || report.Finals["r3"].Reason != "receiver_unreachable" {
					t.Errorf("blackhole r3 was not effective/receiver_unreachable: %+v", report.Finals["r3"])
				}
			}
			if control {
				t.Logf("F123_OFF_CONTROL actual outcomes=%v", report.Finals)
			}
		})
	}
	if matched == 0 {
		t.Fatalf("unknown TRANSFER_FIX4B_SCENARIO=%q", selected)
	}
	isolationWriteJSON(t, filepath.Join(root, "matrix-report.json"), reports)
}

type ledgerReceiverObservation struct {
	AllowedLedgerBytes            uint64 `json:"allowed_ledger_bytes"`
	MaximumLedgerBytes            int64  `json:"maximum_ledger_file_bytes"`
	FinalLedgerBytes              int64  `json:"final_ledger_file_bytes"`
	AcceptedUnique                int    `json:"accepted_unique_chunks"`
	WriteFailed                   int    `json:"write_failed_responses"`
	FirstWriteFailedAfterAccepted int    `json:"first_write_failed_after_accepted_unique"`
	MaximumStatusCompleted        int    `json:"maximum_status_completed_chunks"`
	MaximumStatusMS               int64  `json:"maximum_status_milliseconds"`
}

type ledgerIntegrationReport struct {
	isolationReport
	ManifestFormat        int                                  `json:"manifest_format"`
	VerificationMode      string                               `json:"verification_mode"`
	EncryptionEnabled     bool                                 `json:"encryption_enabled"`
	EnvelopeCount         int                                  `json:"receiver_envelope_count"`
	PrivateKeysMemoryOnly bool                                 `json:"private_keys_memory_only"`
	PlainSourceBytes      int64                                `json:"plaintext_source_bytes"`
	ReceiverObservations  map[string]ledgerReceiverObservation `json:"receiver_observations"`
}

type ledgerResponseCapture struct {
	http.ResponseWriter
	body bytes.Buffer
}

func (w *ledgerResponseCapture) Write(data []byte) (int, error) {
	_, _ = w.body.Write(data)
	return w.ResponseWriter.Write(data)
}

type ledgerResponseObserver struct {
	mu                   sync.Mutex
	value                ledgerReceiverObservation
	accepted             map[int]bool
	ledgerPath           string
	firstFailureEvidence string
	t                    *testing.T
}

func (o *ledgerResponseObserver) wrap(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capture := &ledgerResponseCapture{ResponseWriter: w}
		started := time.Now()
		handler.ServeHTTP(capture, r)
		elapsed := time.Since(started).Milliseconds()
		o.mu.Lock()
		defer o.mu.Unlock()
		if r.URL.Path == "/status" && elapsed > o.value.MaximumStatusMS {
			o.value.MaximumStatusMS = elapsed
		}
		firstFailure := false
		if r.URL.Path == "/upload-chunk" {
			var response receiver.UploadResponse
			if json.Unmarshal(capture.body.Bytes(), &response) == nil {
				if response.Status == protocol.ResultAccepted {
					o.accepted[response.ChunkIndex] = true
				}
				if response.Reason == string(protocol.RejectWriteFailed) {
					if o.value.WriteFailed == 0 {
						o.value.FirstWriteFailedAfterAccepted = len(o.accepted)
						firstFailure = true
					}
					o.value.WriteFailed++
				}
			}
		}
		if r.URL.Path == "/status" {
			var status receiver.SessionStatus
			if json.Unmarshal(capture.body.Bytes(), &status) == nil && status.CompletedChunks > o.value.MaximumStatusCompleted {
				o.value.MaximumStatusCompleted = status.CompletedChunks
			}
		}
		if info, err := os.Stat(o.ledgerPath); err == nil && info.Size() > o.value.MaximumLedgerBytes {
			o.value.MaximumLedgerBytes = info.Size()
		}
		o.value.AcceptedUnique = len(o.accepted)
		if firstFailure {
			// The archived coordinator may log.Fatal on final-state inconsistency.
			// Preserve the first ledger-bound rejection before that can bypass
			// normal test cleanup/reporting. No private material is recorded.
			data, err := json.MarshalIndent(struct {
				At          time.Time                 `json:"at"`
				Observation ledgerReceiverObservation `json:"observation"`
			}{time.Now().UTC(), o.value}, "", "  ")
			if err == nil {
				err = os.WriteFile(o.firstFailureEvidence, append(data, '\n'), 0o600)
			}
			if err != nil {
				o.t.Errorf("first write_failed evidence failed: %v", err)
			}
		}
	})
}

func ledgerFixture(t *testing.T, source string, chunkBytes int64) (*manifest.Manifest, []byte, map[string]*keyenvelope.PrivateKeyring) {
	t.Helper()
	secret := []byte("dev-secret") // public demo value
	dataKey, err := transfercrypto.GenerateDataKey()
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.GenerateV3(context.Background(), source, chunkBytes, "", "1", "demo-public-hmac", secret,
		manifest.GenerateOptions{VerificationMode: manifest.VerificationMerkleRoot, DataKey: dataKey})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rings := make(map[string]*keyenvelope.PrivateKeyring)
	var recipients []manifest.RecipientKey
	for _, id := range []string{"r1", "r2", "r3"} {
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		record := keyenvelope.PublicKeyRecord{KeyID: id + "-temporary-key", ReceiverID: id,
			PublicKey: base64.RawStdEncoding.EncodeToString(private.PublicKey().Bytes()), ActivatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), Status: keyenvelope.KeyActive}
		ring, err := keyenvelope.NewPrivate(keyenvelope.PrivateFile{Version: keyenvelope.KeyringVersion, Generation: 1,
			Keys: []keyenvelope.PrivateKeyRecord{{PublicKeyRecord: record, PrivateKey: base64.RawStdEncoding.EncodeToString(private.Bytes())}}})
		if err != nil {
			t.Fatal(err)
		}
		rings[id] = ring
		recipients = append(recipients, manifest.RecipientKey{ReceiverID: id, ReceiverKeyID: record.KeyID, PublicKey: private.PublicKey().Bytes()})
	}
	if err := manifest.AttachKeyEnvelopes(m, secret, dataKey, recipients, "temporary-sender-envelope", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	return m, dataKey, rings
}

func ledgerIntegrationSession(t *testing.T, natsURL, evidence string, chunks int, blackhole, control bool, lease time.Duration) ledgerIntegrationReport {
	t.Helper()
	if err := os.MkdirAll(evidence, 0o700); err != nil {
		t.Fatal(err)
	}
	// An immediate nested t.Run makes t.TempDir cleanup run after each scenario,
	// keeping peak public fixture/output storage below about 2.1 GiB for 512 MiB.
	work := t.TempDir()
	source := filepath.Join(work, "public-fixture.bin")
	file, err := os.OpenFile(source, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 1<<20)
	for index := 0; index < chunks; index++ {
		for i := range data {
			data[i] = byte((i*31 + index*17) % 251)
		}
		if _, err := file.Write(data); err != nil {
			_ = file.Close()
			t.Fatal(err)
		}
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	secret := []byte("dev-secret")
	m, key, rings := ledgerFixture(t, source, 1<<20)
	if m.FormatVersion != manifest.FormatVersion3 || m.VerificationMode != manifest.VerificationMerkleRoot || !m.Encryption.Enabled || len(m.Recipients) != 3 {
		t.Fatal("encrypted root-only three-recipient fixture contract failed")
	}
	isolationWriteJSON(t, filepath.Join(evidence, "manifest.public.json"), m)
	s, err := sender.NewSecureServer(source, m, key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sh := httptest.NewServer(s.Handler())
	defer sh.Close()
	var lanes []laneSpec
	outputs := make(map[string]string)
	observers := make(map[string]*ledgerResponseObserver)
	var stores []*receiver.Store
	var servers []*httptest.Server
	var hole *isolationBlackholeListener
	defer func() {
		if hole != nil {
			hole.release()
		}
		for _, srv := range servers {
			srv.CloseClientConnections()
			srv.Close()
		}
		for _, store := range stores {
			_ = store.Close()
		}
	}()
	for _, id := range []string{"r1", "r2", "r3"} {
		out := filepath.Join(work, id, "output.bin")
		if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
			t.Fatal(err)
		}
		ledgerPath := out + ".ledger.json"
		store, err := receiver.NewStoreWithOptions(out, secret, receiver.StoreOptions{LedgerPath: ledgerPath, ReceiverID: id,
			ReceiverPrivateKeyring: rings[id], RequireKeyEnvelope: true, ResourceLimits: receiver.ResourceLimits{MaxConcurrentWrites: 8}}, m)
		if err != nil {
			t.Fatal(err)
		}
		stores = append(stores, store)
		budget := reflect.ValueOf(store).Elem().FieldByName("maxLedgerBytes")
		if !budget.IsValid() || budget.Kind() != reflect.Int64 || budget.Int() < 0 {
			t.Fatal("cannot observe Store ledger budget")
		}
		observer := &ledgerResponseObserver{ledgerPath: ledgerPath, accepted: make(map[int]bool), value: ledgerReceiverObservation{AllowedLedgerBytes: uint64(budget.Int()), FirstWriteFailedAfterAccepted: -1},
			firstFailureEvidence: filepath.Join(evidence, "first-write-failed-"+id+".json"), t: t}
		observers[id] = observer
		handler := observer.wrap(store.Handler())
		var srv *httptest.Server
		if blackhole && id == "r3" {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			hole = &isolationBlackholeListener{Listener: listener, done: make(chan struct{})}
			h := hole
			srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/upload-chunk" {
					h.freeze()
				}
				if h.frozen.Load() {
					<-h.done
					return
				}
				handler.ServeHTTP(w, r)
			}))
			_ = srv.Listener.Close()
			srv.Listener = hole
			srv.Start()
		} else {
			srv = httptest.NewServer(handler)
		}
		servers = append(servers, srv)
		lanes = append(lanes, laneSpec{ID: id, URL: srv.URL})
		outputs[id] = out
	}
	trace := &isolationTrace{}
	var stopAgents []func()
	for _, id := range []string{"a1", "a2", "a3", "a4"} {
		stopAgents = append(stopAgents, isolationStartAgent(t, natsURL, id, !control, trace))
	}
	defer func() {
		for _, stop := range stopAgents {
			stop()
		}
	}()
	nc, err := nats.Connect(natsURL)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	js, err := nc.JetStream()
	if err != nil {
		t.Fatal(err)
	}
	recorder, err := transfermetrics.NewRecorderWithKey(filepath.Join(evidence, "events.jsonl"), secret)
	if err != nil {
		t.Fatal(err)
	}
	var states []*scheduler.State
	o := multiReceiverOptions{lanes: lanes, m: m, secret: secret, nc: nc, js: js, useJetStream: true, recorder: recorder,
		newState: func() *scheduler.State {
			state := scheduler.NewStateWithConfig(m.TotalChunks, 3, lease, scheduler.DefaultConfig())
			states = append(states, state)
			return state
		},
		checkpointPath: filepath.Join(evidence, "checkpoint.json"), resumeRetention: time.Hour, maxAttempts: 3,
		statusClient: &http.Client{Timeout: 5 * time.Second}, mode: schedulingModeDualTrustAdaptive,
		agentReplay: identity.NewReplayVerifier(time.Minute, 1000), agentHeartbeatTTL: 5 * time.Second,
		initialAgentWait: time.Second, tick: 50 * time.Millisecond, senderURL: sh.URL, strictTargeting: true,
		unreachableTimeout: 30 * time.Second, probeInterval: 2 * time.Second}
	if !control {
		o.maxInFlightPerLane = 3 // FIX4B_CONTROL_REMOVE_ONLY_THIS_ASSIGNMENT
	}
	report := ledgerIntegrationReport{isolationReport: isolationReport{Control: control, Blackhole: blackhole, Chunks: chunks, ChunkBytes: 1 << 20,
		AgentCount: 4, WorkersPerAgent: 2, LeaseSeconds: int(lease / time.Second), HTTPTimeoutSeconds: 30, StatusTimeoutSeconds: 5, UnreachableTimeoutSeconds: 30,
		ProbeIntervalSeconds: 2, OutputSHA256: make(map[string]string), Finals: make(map[string]isolationFinal), MinimumO: make(map[string]float64)},
		ManifestFormat: m.FormatVersion, VerificationMode: m.VerificationMode, EncryptionEnabled: true, EnvelopeCount: len(m.Recipients),
		PrivateKeysMemoryOnly: true, PlainSourceBytes: m.TotalFileSize, ReceiverObservations: make(map[string]ledgerReceiverObservation)}
	if !control {
		report.MaxInFlightPerLane, report.UploadDialSeconds, report.UploadHeaderSeconds, report.UploadTotalSeconds = 3, 3, 10, 20
	}
	report.SourceSHA256 = ledgerStreamingSHA(t, source)
	report.StartedAt = time.Now().UTC()
	report.ExitCode = runMultiReceiver(o)
	report.EndedAt = time.Now().UTC()
	report.ElapsedSeconds = report.EndedAt.Sub(report.StartedAt).Seconds()
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	for _, stop := range stopAgents {
		stop()
	}
	if hole != nil {
		hole.mu.Lock()
		report.FaultAt = hole.at
		hole.mu.Unlock()
		report.BlackholeAccepts = hole.accepted.Load()
	}
	for id, path := range outputs {
		if _, err := os.Stat(path); err == nil {
			report.OutputSHA256[id] = ledgerStreamingSHA(t, path)
		}
	}
	for id, observer := range observers {
		observer.mu.Lock()
		if info, err := os.Stat(observer.ledgerPath); err == nil {
			observer.value.FinalLedgerBytes = info.Size()
		}
		report.ReceiverObservations[id] = observer.value
		observer.mu.Unlock()
	}
	report.Agents = states[0].Agents
	for id, stats := range report.Agents {
		report.MinimumO[id] = stats.OperationalReliability
	}
	assigned := make(map[string]time.Time)
	results := make(map[string]transfermetrics.Event)
	for _, event := range readEvents(t, filepath.Join(evidence, "events.jsonl")) {
		if event.Type == "receiver_lane_final" {
			id, _ := event.Metrics["receiver_id"].(string)
			report.Finals[id] = isolationFinal{Status: event.Status, Reason: event.Reason, At: event.Timestamp}
		}
		if event.Type == "assignment" {
			assigned[event.TraceID] = event.Timestamp
			decision, _ := event.Metrics["decision"].(map[string]any)
			if value, ok := decision["operational_reliability"].(float64); ok && value < report.MinimumO[event.AgentID] {
				report.MinimumO[event.AgentID] = value
			}
		}
		if event.Type == "result" {
			results[event.TraceID] = event
		}
		if event.Type == "agent_state_transition" {
			if value, ok := event.Metrics["operational_reliability"].(float64); ok && value < report.MinimumO[event.AgentID] {
				report.MinimumO[event.AgentID] = value
			}
		}
	}
	trace.mu.Lock()
	for index := range trace.entries {
		entry := &trace.entries[index]
		if when, ok := assigned[entry.TraceID]; ok {
			entry.AssignedAt = when
			entry.DispatchToWorkerResultMS = entry.CompletedAt.Sub(when).Milliseconds()
			if result, ok := results[entry.TraceID]; ok {
				entry.CoordinatorResultAt = result.Timestamp
				entry.CoordinatorResultStatus = result.Status
				entry.DispatchToCoordinatorResultMS = result.Timestamp.Sub(when).Milliseconds()
			}
		}
	}
	sort.Slice(trace.entries, func(i, j int) bool { return trace.entries[i].StartedAt.Before(trace.entries[j].StartedAt) })
	isolationWriteJSON(t, filepath.Join(evidence, "worker-timing.json"), trace.entries)
	report.WorkerResults = len(trace.entries)
	trace.mu.Unlock()
	isolationWriteJSON(t, filepath.Join(evidence, "session-report.json"), report)
	t.Logf("V3_LEDGER_SESSION chunks=%d blackhole=%t control=%t elapsed=%.3fs outcomes=%v", chunks, blackhole, control, report.ElapsedSeconds, report.Finals)
	return report
}

func ledgerStreamingSHA(t *testing.T, path string) string {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}
