package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/agent"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	transfermetrics "github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/sender"
	"github.com/nats-io/nats.go"
)

// startTestNATS runs a real nats-server when one is available (PATH or
// TRANSFER_SMOKE_NATS); otherwise the end-to-end test is skipped.
func startTestNATS(t *testing.T) string {
	t.Helper()
	path := os.Getenv("TRANSFER_SMOKE_NATS")
	if path == "" {
		var err error
		if path, err = exec.LookPath("nats-server"); err != nil {
			t.Skip("nats-server not available; multi-receiver end-to-end test skipped")
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	cmd := exec.Command(path, "-a", "127.0.0.1", "-p", strconv.Itoa(port))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	address := "127.0.0.1:" + strconv.Itoa(port)
	for i := 0; i < 100; i++ {
		if conn, err := net.Dial("tcp", address); err == nil {
			_ = conn.Close()
			return "nats://" + address
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("nats-server did not start")
	return ""
}

// startTestAgent is a minimal in-process Agent: heartbeat, targeted task
// subscription, real upload via agent.Worker, result publication.
func startTestAgent(t *testing.T, natsURL, id string) {
	t.Helper()
	nc, err := nats.Connect(natsURL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); nc.Close() })
	worker := agent.NewWorker(id, nil)
	handle := func(msg *nats.Msg) {
		var task protocol.ChunkTask
		if json.Unmarshal(msg.Data, &task) != nil {
			return
		}
		go func() {
			result := worker.ProcessTask(ctx, task)
			data, _ := json.Marshal(result)
			_ = nc.Publish(protocol.SubjectChunkResults, data)
		}()
	}
	if _, err := nc.Subscribe(protocol.TargetedTaskSubject(id), handle); err != nil {
		t.Fatal(err)
	}
	if err := nc.Flush(); err != nil {
		t.Fatal(err)
	}
	go func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			data, _ := json.Marshal(protocol.AgentHeartbeat{AgentID: id, Timestamp: time.Now().UTC(), Status: "ready", Capacity: 4})
			_ = nc.Publish(protocol.SubjectAgentHeartbeat, data)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func TestRunMultiReceiverEndToEndIsolatesUnreachableReceiver(t *testing.T) {
	natsURL := startTestNATS(t)
	dir := t.TempDir()
	secret := []byte("multi-receiver-e2e-secret")
	payload := make([]byte, 96*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(dir, "source.bin")
	if err := os.WriteFile(source, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := manifest.GenerateFromFileWithOptions(context.Background(), source, 8*1024, "", "1", "key", secret)
	if err != nil {
		t.Fatal(err)
	}
	senderServer, err := sender.NewServer(source)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = senderServer.Close() })
	senderHTTP := httptest.NewServer(senderServer.Handler())
	t.Cleanup(senderHTTP.Close)

	var specs []laneSpec
	outputs := map[string]string{}
	for _, id := range []string{"r1", "r2", "r3"} {
		out := filepath.Join(dir, id, "output.bin")
		if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
			t.Fatal(err)
		}
		store, err := receiver.NewStoreWithOptions(out, secret, receiver.StoreOptions{LedgerPath: out + ".ledger.json"}, m)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		server := httptest.NewServer(store.Handler())
		t.Cleanup(server.Close)
		if id == "r3" {
			server.Close() // r3 is unreachable for the whole session
		}
		specs = append(specs, laneSpec{ID: id, URL: server.URL})
		outputs[id] = out
	}
	for _, id := range []string{"a1", "a2"} {
		startTestAgent(t, natsURL, id)
	}
	nc, err := nats.Connect(natsURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	eventsPath := filepath.Join(dir, "events.jsonl")
	recorder, err := transfermetrics.NewRecorderWithKey(eventsPath, secret)
	if err != nil {
		t.Fatal(err)
	}
	code := runMultiReceiver(multiReceiverOptions{
		lanes: specs, m: m, secret: secret, nc: nc, recorder: recorder,
		newState: func() *scheduler.State {
			return scheduler.NewStateWithConfig(m.TotalChunks, 3, 5*time.Second, scheduler.DefaultConfig())
		},
		checkpointPath: filepath.Join(dir, "checkpoint.json"), resumeRetention: time.Hour, maxAttempts: 3,
		statusClient: &http.Client{Timeout: time.Second}, mode: schedulingModeDualTrustAdaptive,
		agentReplay: identity.NewReplayVerifier(time.Minute, 1000), agentHeartbeatTTL: 5 * time.Second,
		initialAgentWait: 3 * time.Second, tick: 50 * time.Millisecond, senderURL: senderHTTP.URL, strictTargeting: true,
		unreachableTimeout: 500 * time.Millisecond, probeInterval: 50 * time.Millisecond,
	})
	_ = recorder.Close()
	if code != 1 {
		t.Fatalf("expected partial success exit code 1, got %d", code)
	}
	for _, id := range []string{"r1", "r2"} {
		got, err := os.ReadFile(outputs[id])
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("receiver %s output does not match the source: %v", id, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "checkpoint.json."+id)); err != nil {
			t.Fatalf("receiver %s has no per-lane checkpoint: %v", id, err)
		}
	}
	if _, err := os.Stat(outputs["r3"]); err == nil {
		t.Fatal("unreachable receiver unexpectedly has output")
	}
	finals := map[string]string{}
	for _, event := range readEvents(t, eventsPath) {
		if event.Type == "receiver_lane_final" {
			finals[event.Metrics["receiver_id"].(string)] = event.Status
		}
		if event.Type == "assignment" && event.Metrics["receiver_id"] == "r3" {
			t.Fatal("tasks were published to an unreachable receiver lane")
		}
	}
	if finals["r1"] != laneStatusVerified || finals["r2"] != laneStatusVerified || finals["r3"] != laneStatusFailed {
		t.Fatalf("unexpected per-receiver outcomes %v", finals)
	}
}
