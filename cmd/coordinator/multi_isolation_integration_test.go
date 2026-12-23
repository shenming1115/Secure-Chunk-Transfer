//go:build !race

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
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

// This test uses real NATS, Sender, Receiver stores, Agent Workers and the
// multi-receiver coordinator. HMAC authentication uses the public demo value;
// it neither creates nor reads any private key. The fixture is 128 x 1 MiB.
// TRANSFER_FIX4_CONTROL=1 is reserved for running this same harness against the
// archived 03ba3a7 source. Only the unavailable per-lane option assignment is
// mechanically removed from that copy; its diff must accompany the evidence.
func TestMultiReceiverFaultIsolationFix4(t *testing.T) {
	control := os.Getenv("TRANSFER_FIX4_CONTROL") == "1"
	if control && reflect.ValueOf(agent.NewWorker("check", nil)).MethodByName("ConfigureUploadTimeouts").IsValid() {
		t.Fatal("control mode requires the archived baseline Worker, not the fixed implementation")
	}
	root := t.TempDir()
	if evidence := os.Getenv("TRANSFER_FIX4_EVIDENCE_DIR"); evidence != "" {
		if err := os.MkdirAll(evidence, 0o700); err != nil {
			t.Fatal(err)
		}
		var err error
		root, err = os.MkdirTemp(evidence, "multi-isolation-")
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("FIX4_EVIDENCE_DIR=%s control=%t", root, control)
	natsURL := isolationStartNATS(t, root)
	// Both sessions use the existing 5 s lease and three attempts. In particular,
	// the harness must not increase the lease to conceal pre-upload-timeout expiry.
	healthy := isolationSession(t, natsURL, filepath.Join(root, "all-healthy"), false, control)
	fault := isolationSession(t, natsURL, filepath.Join(root, "blackhole-r3"), true, control)
	comparison := map[string]any{"control": control, "all_healthy": healthy, "blackhole_r3": fault}
	impact := make(map[string]map[string]float64)
	for id, stats := range fault.Agents {
		if counterpart, ok := healthy.Agents[id]; ok {
			impact[id] = map[string]float64{
				"all_healthy_final_O":  counterpart.OperationalReliability,
				"fault_final_O":        stats.OperationalReliability,
				"fault_min_observed_O": fault.MinimumO[id],
				"final_O_difference":   stats.OperationalReliability - counterpart.OperationalReliability,
				"max_observed_O_loss":  counterpart.OperationalReliability - fault.MinimumO[id],
			}
		}
	}
	comparison["honest_agent_operational_impact"] = impact
	isolationWriteJSON(t, filepath.Join(root, "comparison.json"), comparison)
	for _, id := range []string{"r1", "r2", "r3"} {
		if healthy.Finals[id].Status != laneStatusVerified || healthy.OutputSHA256[id] != healthy.SourceSHA256 {
			t.Errorf("all-healthy counterpart %s did not verify: %+v", id, healthy.Finals[id])
		}
	}
	if fault.FaultAt.IsZero() || fault.BlackholeAccepts == 0 {
		t.Error("r3 blackhole was not triggered or accepted no connection")
	}
	if fault.Finals["r3"].Status != laneStatusFailed || fault.Finals["r3"].Reason != "receiver_unreachable" {
		t.Errorf("r3 must fail receiver_unreachable: %+v", fault.Finals["r3"])
	}
	if !control {
		for _, id := range []string{"r1", "r2"} {
			if fault.Finals[id].Status != laneStatusVerified || fault.OutputSHA256[id] != fault.SourceSHA256 {
				t.Errorf("healthy lane %s did not verify against the source: %+v", id, fault.Finals[id])
			}
		}
		// 2 s probe interval + 5 s failed probe + 30 s outage grace = 37 s.
		// 90 s additionally allows 53 s for local healthy-lane transfer, persistence,
		// heartbeat startup and terminal signed-status verification. Measured time
		// is recorded, including the entire coordinator session, not only the grace.
		if fault.ElapsedSeconds > 90 {
			t.Errorf("fixed session exceeded the documented 90 s bound: %.3f s", fault.ElapsedSeconds)
		}
		if fault.ExitCode != 1 {
			t.Errorf("expected partial-success exit 1, got %d", fault.ExitCode)
		}
	} else {
		// This is a measured control, not an assertion that the old code isolates
		// faults. Every actual lane outcome (including healthy failures) is retained.
		t.Logf("BASELINE_CONTROL outcomes=%+v elapsed=%.3fs", fault.Finals, fault.ElapsedSeconds)
	}
	t.Logf("HONEST_AGENT_O_IMPACT=%v", impact)
}

// Keep the real broker's startup output: a failed readiness check must not
// collapse a process or environment error into an unexplained connection error.
func isolationStartNATS(t *testing.T, evidence string) string {
	t.Helper()
	path := os.Getenv("TRANSFER_SMOKE_NATS")
	if path == "" {
		var err error
		path, err = exec.LookPath("nats-server")
		if err != nil {
			t.Fatal("real nats-server is required for fix4 integration")
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	stdout, err := os.OpenFile(filepath.Join(evidence, "nats.stdout.txt"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := os.OpenFile(filepath.Join(evidence, "nats.stderr.txt"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		_ = stdout.Close()
		t.Fatal(err)
	}
	cmd := exec.Command(path, "-a", "127.0.0.1", "-p", strconv.Itoa(port), "-js", "-sd", filepath.Join(evidence, "nats-store"))
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Start(); err != nil {
		_ = stdout.Close()
		_ = stderr.Close()
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		select {
		case <-waited:
		case <-time.After(5 * time.Second):
			t.Error("NATS did not exit after cleanup kill")
		}
		_ = stdout.Close()
		_ = stderr.Close()
	})
	address := "127.0.0.1:" + strconv.Itoa(port)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond); err == nil {
			_ = conn.Close()
			nc, err := nats.Connect("nats://" + address)
			if err != nil {
				t.Fatal(err)
			}
			js, err := nc.JetStream()
			if err == nil {
				err = natsutil.EnsureTransferStream(js)
			}
			nc.Close()
			if err != nil {
				t.Fatal(err)
			}
			return "nats://" + address
		}
		select {
		case err := <-waited:
			waited <- err // cleanup owns the final receive
			t.Fatalf("NATS exited before readiness: %v; see nats.stderr.txt", err)
		default:
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("real NATS did not become ready within 10 s; startup logs preserved")
	return ""
}

type isolationFinal struct {
	Status string    `json:"status"`
	Reason string    `json:"reason,omitempty"`
	At     time.Time `json:"ended_at"`
}

type isolationReport struct {
	Control                   bool                             `json:"control"`
	Blackhole                 bool                             `json:"blackhole"`
	StartedAt                 time.Time                        `json:"started_at"`
	EndedAt                   time.Time                        `json:"ended_at"`
	FaultAt                   time.Time                        `json:"fault_triggered_at,omitempty"`
	ElapsedSeconds            float64                          `json:"elapsed_seconds"`
	ExitCode                  int                              `json:"exit_code"`
	Chunks                    int                              `json:"chunks"`
	ChunkBytes                int64                            `json:"chunk_bytes"`
	AgentCount                int                              `json:"agent_count"`
	WorkersPerAgent           int                              `json:"workers_per_agent"`
	LeaseSeconds              int                              `json:"lease_seconds"`
	HTTPTimeoutSeconds        int                              `json:"http_timeout_seconds"`
	StatusTimeoutSeconds      int                              `json:"status_timeout_seconds"`
	UnreachableTimeoutSeconds int                              `json:"unreachable_timeout_seconds"`
	ProbeIntervalSeconds      int                              `json:"probe_interval_seconds"`
	MaxInFlightPerLane        int                              `json:"max_in_flight_per_lane"`
	UploadDialSeconds         int                              `json:"upload_dial_seconds"`
	UploadHeaderSeconds       int                              `json:"upload_header_seconds"`
	UploadTotalSeconds        int                              `json:"upload_total_seconds"`
	BlackholeAccepts          int64                            `json:"blackhole_accepts_without_reading"`
	SourceSHA256              string                           `json:"source_sha256"`
	OutputSHA256              map[string]string                `json:"output_sha256"`
	Finals                    map[string]isolationFinal        `json:"lane_finals"`
	Agents                    map[string]*scheduler.AgentStats `json:"agents_final_raw"`
	MinimumO                  map[string]float64               `json:"minimum_observed_O"`
	WorkerResults             int                              `json:"worker_results"`
}

type isolationTaskTiming struct {
	Agent                         string                     `json:"agent"`
	Worker                        int                        `json:"worker"`
	Receiver                      string                     `json:"receiver"`
	Chunk                         int                        `json:"chunk"`
	Attempt                       int                        `json:"attempt"`
	TraceID                       string                     `json:"trace_id"`
	ReceivedAt                    time.Time                  `json:"received_at"`
	StartedAt                     time.Time                  `json:"started_at"`
	CompletedAt                   time.Time                  `json:"completed_at"`
	QueueMS                       int64                      `json:"worker_queue_ms"`
	OccupiedMS                    int64                      `json:"worker_occupied_ms"`
	Status                        protocol.ChunkResultStatus `json:"status"`
	Error                         string                     `json:"error,omitempty"`
	AssignedAt                    time.Time                  `json:"coordinator_assignment_at"`
	CoordinatorResultAt           time.Time                  `json:"coordinator_result_at"`
	DispatchToWorkerResultMS      int64                      `json:"dispatch_to_worker_result_ms"`
	DispatchToCoordinatorResultMS int64                      `json:"dispatch_to_coordinator_result_ms"`
	CoordinatorResultStatus       string                     `json:"coordinator_result_status,omitempty"`
	ReusedTerminalResult          bool                       `json:"reused_terminal_result"`
}

type isolationTrace struct {
	mu      sync.Mutex
	entries []isolationTaskTiming
}

func (tr *isolationTrace) add(entry isolationTaskTiming) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.entries = append(tr.entries, entry)
}

type isolationQueuedTask struct {
	task protocol.ChunkTask
	when time.Time
	msg  *nats.Msg
}

// Exactly two goroutines per Agent consume a bounded queue. The NATS callback
// does not spawn an unbounded goroutine per task, so worker starvation is real.
func isolationStartAgent(t *testing.T, natsURL, id string, configure bool, trace *isolationTrace) func() {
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

// After the first upload's headers are accepted, its body is never read and
// no response is sent. Later TCP connections are accepted here but never read
// or handed to net/http. This requires no firewall changes or privilege.
type isolationBlackholeListener struct {
	net.Listener
	frozen   atomic.Bool
	accepted atomic.Int64
	mu       sync.Mutex
	held     []net.Conn
	done     chan struct{}
	once     sync.Once
	at       time.Time
}

func (l *isolationBlackholeListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if !l.frozen.Load() {
			return conn, nil
		}
		l.mu.Lock()
		select {
		case <-l.done:
			_ = conn.Close()
		default:
			l.held = append(l.held, conn)
		}
		l.mu.Unlock()
		l.accepted.Add(1)
	}
}

func (l *isolationBlackholeListener) freeze() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.frozen.Load() {
		l.at = time.Now().UTC()
		l.frozen.Store(true)
	}
}

func (l *isolationBlackholeListener) release() {
	l.once.Do(func() {
		close(l.done)
		_ = l.Listener.Close()
		l.mu.Lock()
		defer l.mu.Unlock()
		for _, conn := range l.held {
			_ = conn.Close()
		}
	})
}

func isolationSession(t *testing.T, natsURL, evidence string, blackhole, control bool) isolationReport {
	t.Helper()
	if err := os.MkdirAll(evidence, 0o700); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	secret := []byte("dev-secret") // public demo value, not a deployment secret
	source := filepath.Join(work, "public-fixture.bin")
	file, err := os.OpenFile(source, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 1<<20)
	for index := 0; index < 128; index++ {
		for i := range chunk {
			chunk[i] = byte((i*31 + index*17) % 251)
		}
		if _, err := file.Write(chunk); err != nil {
			_ = file.Close()
			t.Fatal(err)
		}
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	m, err := manifest.GenerateFromFileWithOptions(context.Background(), source, 1<<20, "", "1", "demo-public-hmac", secret)
	if err != nil {
		t.Fatal(err)
	}
	if m.TotalChunks != 128 {
		t.Fatalf("fixture has %d chunks, want 128", m.TotalChunks)
	}
	isolationWriteJSON(t, filepath.Join(evidence, "manifest.json"), m)
	s, err := sender.NewServer(source)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	senderHTTP := httptest.NewServer(s.Handler())
	defer senderHTTP.Close()
	var lanes []laneSpec
	outputs := make(map[string]string)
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
		store, err := receiver.NewStoreWithOptions(out, secret, receiver.StoreOptions{
			LedgerPath: out + ".ledger.json", ReceiverID: id,
			ResourceLimits: receiver.ResourceLimits{MaxConcurrentWrites: 8}}, m)
		if err != nil {
			t.Fatal(err)
		}
		stores = append(stores, store)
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
				store.Handler().ServeHTTP(w, r)
			}))
			_ = srv.Listener.Close()
			srv.Listener = hole
			srv.Start()
		} else {
			srv = httptest.NewServer(store.Handler())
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
	eventsPath := filepath.Join(evidence, "events.jsonl")
	recorder, err := transfermetrics.NewRecorderWithKey(eventsPath, secret)
	if err != nil {
		t.Fatal(err)
	}
	var states []*scheduler.State
	o := multiReceiverOptions{
		lanes: lanes, m: m, secret: secret, nc: nc, js: js, useJetStream: true, recorder: recorder,
		newState: func() *scheduler.State {
			state := scheduler.NewStateWithConfig(m.TotalChunks, 3, 5*time.Second, scheduler.DefaultConfig())
			states = append(states, state)
			return state
		},
		checkpointPath: filepath.Join(evidence, "checkpoint.json"), resumeRetention: time.Hour, maxAttempts: 3,
		statusClient: &http.Client{Timeout: 5 * time.Second}, mode: schedulingModeDualTrustAdaptive,
		agentReplay: identity.NewReplayVerifier(time.Minute, 1000), agentHeartbeatTTL: 5 * time.Second,
		initialAgentWait: time.Second, tick: 50 * time.Millisecond, senderURL: senderHTTP.URL,
		strictTargeting: true, unreachableTimeout: 30 * time.Second, probeInterval: 2 * time.Second,
	}
	if !control {
		o.maxInFlightPerLane = 3 // FIX4_CONTROL_REMOVE_ONLY_THIS_ASSIGNMENT
	}
	report := isolationReport{Control: control, Blackhole: blackhole, Chunks: 128, ChunkBytes: 1 << 20,
		AgentCount: 4, WorkersPerAgent: 2, LeaseSeconds: 5, HTTPTimeoutSeconds: 30, StatusTimeoutSeconds: 5,
		UnreachableTimeoutSeconds: 30, ProbeIntervalSeconds: 2, OutputSHA256: make(map[string]string),
		Finals: make(map[string]isolationFinal), MinimumO: make(map[string]float64)}
	if !control {
		report.MaxInFlightPerLane, report.UploadDialSeconds, report.UploadHeaderSeconds, report.UploadTotalSeconds = 3, 3, 10, 20
	}
	report.SourceSHA256 = isolationFileSHA(t, source)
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
			report.OutputSHA256[id] = isolationFileSHA(t, path)
		}
	}
	report.Agents = states[0].Agents
	for id, stats := range report.Agents {
		report.MinimumO[id] = stats.OperationalReliability
	}
	assignmentTimes := make(map[string]time.Time)
	resultEvents := make(map[string]transfermetrics.Event)
	for _, event := range readEvents(t, eventsPath) {
		if event.Type == "receiver_lane_final" {
			id, _ := event.Metrics["receiver_id"].(string)
			report.Finals[id] = isolationFinal{Status: event.Status, Reason: event.Reason, At: event.Timestamp}
		}
		if event.Type == "assignment" {
			assignmentTimes[event.TraceID] = event.Timestamp
			decision, _ := event.Metrics["decision"].(map[string]any)
			if observed, ok := decision["operational_reliability"].(float64); ok && observed < report.MinimumO[event.AgentID] {
				report.MinimumO[event.AgentID] = observed
			}
		}
		if event.Type == "result" {
			resultEvents[event.TraceID] = event
		}
		if event.Type == "agent_state_transition" {
			if observed, ok := event.Metrics["operational_reliability"].(float64); ok && observed < report.MinimumO[event.AgentID] {
				report.MinimumO[event.AgentID] = observed
			}
		}
	}
	trace.mu.Lock()
	for index := range trace.entries {
		entry := &trace.entries[index]
		if assigned, ok := assignmentTimes[entry.TraceID]; ok {
			entry.AssignedAt = assigned
			entry.DispatchToWorkerResultMS = entry.CompletedAt.Sub(assigned).Milliseconds()
			if result, ok := resultEvents[entry.TraceID]; ok {
				entry.CoordinatorResultAt = result.Timestamp
				entry.CoordinatorResultStatus = result.Status
				entry.DispatchToCoordinatorResultMS = result.Timestamp.Sub(assigned).Milliseconds()
			}
		}
	}
	sort.Slice(trace.entries, func(i, j int) bool { return trace.entries[i].StartedAt.Before(trace.entries[j].StartedAt) })
	isolationWriteJSON(t, filepath.Join(evidence, "worker-timing.json"), trace.entries)
	report.WorkerResults = len(trace.entries)
	trace.mu.Unlock()
	isolationWriteJSON(t, filepath.Join(evidence, "session-report.json"), report)
	t.Logf("ISOLATION_SESSION blackhole=%t control=%t elapsed=%.3fs finals=%+v", blackhole, control, report.ElapsedSeconds, report.Finals)
	return report
}

func isolationFileSHA(t *testing.T, path string) string {
	t.Helper()
	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(file)
	return hex.EncodeToString(digest[:])
}

func isolationWriteJSON(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Size() != int64(len(data)) {
		t.Fatal(fmt.Errorf("evidence write verification failed: %s (%v)", path, err))
	}
}
