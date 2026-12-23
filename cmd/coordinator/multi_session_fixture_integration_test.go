//go:build !race

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/agent"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	transfermetrics "github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/natsutil"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/sender"
	"github.com/nats-io/nats.go"
)

// Generate genuine v3, root-only, three-lane replay evidence with a malicious
// Agent. The existing fix4b harness owns all local processes and memory-only
// test keys. Large integration is excluded under race for its real 5s leases.
func TestSessionMaliciousReplayFixture(t *testing.T) {
	root := t.TempDir()
	if path := os.Getenv("SESSION_MALICIOUS_EVIDENCE_DIR"); path != "" {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
		var err error
		root, err = os.MkdirTemp(path, "malicious-session-")
		if err != nil {
			t.Fatal(err)
		}
	}
	address := isolationStartNATS(t, root)
	report := sessionMaliciousIntegration(t, address, filepath.Join(root, "malicious-128"), 128, false, false)
	for _, id := range []string{"r1", "r2", "r3"} {
		if report.Finals[id].Status != laneStatusVerified || report.OutputSHA256[id] != report.SourceSHA256 {
			t.Fatalf("healthy lane %s: %+v", id, report.Finals[id])
		}
	}
	stats := report.Agents["a4"]
	if stats == nil || !stats.Quarantined || stats.HashMismatches < 3 {
		t.Fatalf("a4 did not produce three authenticated hash mismatches/quarantine: %+v", stats)
	}
	t.Logf("SESSION_MALICIOUS_EVIDENCE=%s a4_hash_mismatches=%d quarantined=%t", root, stats.HashMismatches, stats.Quarantined)
}

func sessionMaliciousIntegration(t *testing.T, natsURL, evidence string, chunks int, blackhole, control bool) ledgerIntegrationReport {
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
		stopAgents = append(stopAgents, sessionMaliciousAgent(t, natsURL, id, !control, trace))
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
			state := scheduler.NewStateWithConfig(m.TotalChunks, 3, 5*time.Second, scheduler.DefaultConfig())
			states = append(states, state)
			return state
		},
		checkpointPath: filepath.Join(evidence, "checkpoint.json"), resumeRetention: time.Hour, maxAttempts: 3,
		statusClient: &http.Client{Timeout: 5 * time.Second}, mode: schedulingModeDualTrustAdaptive,
		agentReplay: identity.NewReplayVerifier(time.Minute, 1000), agentHeartbeatTTL: 5 * time.Second,
		initialAgentWait: time.Second, tick: 50 * time.Millisecond, senderURL: sh.URL, strictTargeting: true,
		unreachableTimeout: 30 * time.Second, probeInterval: 2 * time.Second, trustSnapshotInterval: 100 * time.Millisecond}
	if !control {
		o.maxInFlightPerLane = 3 // FIX4B_CONTROL_REMOVE_ONLY_THIS_ASSIGNMENT
	}
	report := ledgerIntegrationReport{isolationReport: isolationReport{Control: control, Blackhole: blackhole, Chunks: chunks, ChunkBytes: 1 << 20,
		AgentCount: 4, WorkersPerAgent: 2, LeaseSeconds: 5, HTTPTimeoutSeconds: 30, StatusTimeoutSeconds: 5, UnreachableTimeoutSeconds: 30,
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

func sessionMaliciousAgent(t *testing.T, natsURL, id string, configure bool, trace *isolationTrace) func() {
	t.Helper()
	nc, err := nats.Connect(natsURL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	js, err := nc.JetStream()
	if err != nil {
		cancel()
		nc.Close()
		t.Fatal(err)
	}
	queue := make(chan isolationQueuedTask, 512)
	var occupied atomic.Int64
	var wg sync.WaitGroup
	cache := agent.NewChunkCache(64<<20, time.Minute)
	taskCache := agent.NewTaskDeduplicator(4096, 15*time.Minute)
	for workerIndex := 1; workerIndex <= 2; workerIndex++ {
		worker := agent.NewWorker(id, &http.Client{Timeout: 30 * time.Second})
		worker.ChunkCache = cache
		if id == "a4" {
			worker.Faults = agent.NewFaultInjector(agent.FaultConfig{TamperRate: 1}, 17)
		}
		if configure {
			method := reflect.ValueOf(worker).MethodByName("ConfigureUploadTimeouts")
			if !method.IsValid() {
				t.Fatal("fixed Worker has no ConfigureUploadTimeouts")
			}
			out := method.Call([]reflect.Value{reflect.ValueOf(3 * time.Second), reflect.ValueOf(10 * time.Second), reflect.ValueOf(20 * time.Second)})
			if len(out) != 1 || !out[0].IsNil() {
				t.Fatalf("ConfigureUploadTimeouts failed: %v", out)
			}
		}
		wg.Add(1)
		go func(index int, w *agent.Worker) {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case queued := <-queue:
					occupied.Add(1)
					started := time.Now().UTC()
					progressDone := make(chan struct{})
					var progress sync.WaitGroup
					progress.Add(1)
					go func() {
						defer progress.Done()
						ticker := time.NewTicker(500 * time.Millisecond)
						defer ticker.Stop()
						for {
							select {
							case <-progressDone:
								return
							case <-ticker.C:
								_ = queued.msg.InProgress()
							}
						}
					}()
					result, reused, executeErr := taskCache.Execute(ctx, id, queued.task, func() protocol.ChunkResult { return w.ProcessTask(ctx, queued.task) })
					close(progressDone)
					progress.Wait()
					completed := time.Now().UTC()
					occupied.Add(-1)
					trace.add(isolationTaskTiming{Agent: id, Worker: index, Receiver: queued.task.ReceiverID,
						Chunk: queued.task.Chunk.Index, Attempt: queued.task.Attempt, TraceID: queued.task.TraceID,
						ReceivedAt: queued.when, StartedAt: started, CompletedAt: completed,
						QueueMS: started.Sub(queued.when).Milliseconds(), OccupiedMS: completed.Sub(started).Milliseconds(),
						Status: result.Status, Error: result.Error, ReusedTerminalResult: reused})
					if executeErr != nil {
						_ = queued.msg.NakWithDelay(time.Second)
						continue
					}
					data, _ := json.Marshal(result)
					resultID := fmt.Sprintf("result:%s:%s:%d:%d:%s:rcv:%s", result.FileID, result.SessionID, result.ChunkIndex, result.Attempt, id, result.ReceiverID)
					if err := natsutil.PublishWithID(nc, js, true, protocol.SubjectChunkResults, resultID, data); err != nil {
						if ctx.Err() == nil {
							t.Errorf("Agent %s result publication failed: %v", id, err)
						}
						_ = queued.msg.NakWithDelay(time.Second)
						continue
					}
					if err := queued.msg.AckSync(); err != nil && ctx.Err() == nil {
						t.Errorf("Agent %s result ack failed: %v", id, err)
					}
				}
			}
		}(workerIndex, worker)
	}
	_, err = js.Subscribe(protocol.TargetedTaskSubject(id), func(msg *nats.Msg) {
		var task protocol.ChunkTask
		if json.Unmarshal(msg.Data, &task) != nil {
			return
		}
		select {
		case queue <- isolationQueuedTask{task: task, when: time.Now().UTC(), msg: msg}:
		case <-ctx.Done():
		}
	}, nats.Durable(fmt.Sprintf("fix4-%s-%d", id, time.Now().UnixNano())), nats.ManualAck(), nats.AckExplicit(), nats.DeliverNew(), nats.MaxDeliver(8), nats.BackOff([]time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second}))
	if err != nil {
		cancel()
		nc.Close()
		t.Fatal(err)
	}
	if err := nc.Flush(); err != nil {
		cancel()
		nc.Close()
		t.Fatal(err)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			count := int(occupied.Load())
			hb := protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: id, Timestamp: time.Now().UTC(),
				Status: "ready", InFlight: count, Capacity: 2, MaxConcurrency: 2, AvailableSlots: max(0, 2-count),
				GroundTruth: "honest"}
			data, _ := json.Marshal(hb)
			_ = nc.Publish(protocol.SubjectAgentHeartbeat, data)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { cancel(); wg.Wait(); nc.Close() }) }
}
