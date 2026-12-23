// Package liveexperiment contains opt-in, localhost-only experiment processes.
// It is deliberately test-only: no injector is linked into production binaries.
package liveexperiment

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/agent"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/evidence"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/natsutil"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/nats-io/nats.go"
)

const AdapterRevision = "live-provenance2-adapter-r2-async-injection"

type cell struct {
	Root         string            `json:"root"`
	Output       string            `json:"output"`
	Runtime      string            `json:"runtime"`
	Path         string            `json:"path"`
	Policy       string            `json:"policy"`
	Scenario     string            `json:"scenario"`
	Seed         int64             `json:"seed"`
	Config       string            `json:"config"`
	ConfigSHA256 string            `json:"config_sha256"`
	BinarySHA256 map[string]string `json:"binary_sha256"`
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, e := os.ReadFile(path)
	must(t, e)
	must(t, json.Unmarshal(b, v))
}
func writeNew(t *testing.T, path string, v any) {
	t.Helper()
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	must(t, e)
	defer f.Close()
	must(t, json.NewEncoder(f).Encode(v))
}
func hashFile(t *testing.T, path string) string {
	t.Helper()
	b, e := os.ReadFile(path)
	must(t, e)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
func freeAddress(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	must(t, e)
	addr := l.Addr().String()
	must(t, l.Close())
	return addr
}
func waitTCP(t *testing.T, addr string) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); {
		c, e := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if e == nil {
			c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("listener did not start: %s", addr)
}

type child struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error
}

func start(t *testing.T, out, name, exe string, args []string, env []string) *child {
	t.Helper()
	f, e := os.OpenFile(filepath.Join(out, name+".log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(t, e)
	c := exec.Command(exe, args...)
	c.Env = append(os.Environ(), env...)
	c.Stdout = f
	c.Stderr = f
	must(t, c.Start())
	p := &child{cmd: c, done: make(chan struct{})}
	go func() { p.err = c.Wait(); f.Close(); close(p.done) }()
	// Command records contain paths, never the contents of key files or wire data.
	writeNew(t, filepath.Join(out, name+"-command.json"), map[string]any{"executable": exe, "arguments": args})
	t.Cleanup(func() {
		resources := processResources(c.Process.Pid)
		_ = c.Process.Kill()
		<-p.done
		if c.ProcessState != nil {
			resources["cpu_ms"] = float64((c.ProcessState.UserTime() + c.ProcessState.SystemTime()).Microseconds()) / 1000
		}
		writeNew(t, filepath.Join(out, name+"-resources.json"), resources)
	})
	return p
}
func stop(p *child) { _ = p.cmd.Process.Kill(); <-p.done }
func run(t *testing.T, out, name, exe string, args []string) {
	t.Helper()
	p := start(t, out, name, exe, args, nil)
	select {
	case <-p.done:
		must(t, p.err)
	case <-time.After(30 * time.Second):
		t.Fatal("command deadline: " + name)
	}
}

// TestLiveAgentProcess is an isolated adapter around the production Worker.
// Ground truth is never put in heartbeats, tasks, results or scheduler config.
func TestLiveAgentProcess(t *testing.T) {
	if os.Getenv("CP2_LIVE_AGENT") == "" {
		t.Skip("test-only subprocess")
	}
	var c cell
	readJSON(t, os.Getenv("CP2_LIVE_CELL"), &c)
	id := os.Getenv("CP2_LIVE_AGENT")
	strict := c.Policy == string(scheduler.PolicyDualTrustProvenanceV2)
	nc, e := nats.Connect(os.Getenv("CP2_LIVE_NATS"))
	must(t, e)
	defer nc.Close()
	js, e := nc.JetStream()
	must(t, e)
	var key ed25519.PrivateKey
	if strict {
		key, e = transfercrypto.LoadAgentPrivateKey(filepath.Join(c.Runtime, id+".key"))
		must(t, e)
	}
	var busy atomic.Bool
	heartbeat := func() {
		h := protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: id, Timestamp: time.Now(), Status: "ready", Capacity: 1, MaxConcurrency: 1, AvailableSlots: 1, MaxChunkBytes: 128 << 20, Capabilities: []string{"chunk-transfer"}}
		if busy.Load() {
			h.InFlight = 1
			h.AvailableSlots = 0
		}
		if strict {
			h.AgentKeyID = id + "-key"
			h.RequestID, _ = transfercrypto.NewRequestID()
			h.AgentSignature = transfercrypto.SignAgentHeartbeat(key, h)
		}
		b, _ := json.Marshal(h)
		must(t, nc.Publish(protocol.SubjectAgentHeartbeat, b))
	}
	sub, e := js.SubscribeSync(protocol.TargetedTaskSubject(id), nats.Durable("live-test-"+id), nats.ManualAck(), nats.AckExplicit(), nats.DeliverNew(), nats.AckWait(30*time.Second))
	must(t, e)
	must(t, nc.Flush())
	heartbeat()
	writeNew(t, filepath.Join(c.Runtime, id+".ready"), map[string]any{"ready": true})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				heartbeat()
			}
		}
	}()
	oracle, e := os.OpenFile(filepath.Join(c.Output, id+"-oracle.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(t, e)
	defer oracle.Close()
	enc := json.NewEncoder(oracle)
	raw, e := os.OpenFile(filepath.Join(c.Runtime, id+"-wire.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(t, e)
	defer raw.Close()
	wire := json.NewEncoder(raw)
	ordinal := 0
	for {
		msg, e := sub.NextMsg(time.Second)
		if e == nats.ErrTimeout {
			continue
		}
		must(t, e)
		var task protocol.ChunkTask
		must(t, json.Unmarshal(msg.Data, &task))
		meta, e := msg.Metadata()
		must(t, e)
		ordinal++
		busy.Store(true)
		if task.AgentHint != id || strict != (task.EvidenceProtocol == 2) {
			t.Fatal("effective task identity/protocol mismatch")
		}
		fault := agent.FaultConfig{}
		injected := false
		if c.Scenario == "slow-honest" && id == "a1" {
			fault.Slow = 250 * time.Millisecond
		}
		if (c.Scenario == "authenticated-intermittent-malicious" && id == "a4" && (ordinal-1)%5 == 0) || (c.Scenario == "gate-corruption" && id == "a4") {
			fault.TamperRate = 1
			injected = true
		}
		meter := &bodyMeter{base: http.DefaultTransport}
		client := &http.Client{Timeout: 30 * time.Second, Transport: meter}
		held := c.Scenario == "temporary-network-fault" && (id == "a1" || id == "a2") && ordinal == 2
		if held {
			meter.base = holdResponse{until: meta.Timestamp.Add(2100 * time.Millisecond)}
		}
		w := agent.NewWorkerWithFaults(id, client, agent.NewFaultInjector(fault, c.Seed))
		w.EvidenceProvenanceV2 = strict
		if strict {
			w.SetAgentIdentity(id+"-key", key)
		}
		result := w.ProcessTask(context.Background(), task)
		if (c.Scenario == "gate-restart" || c.Scenario == "gate-rotation") && ordinal == 1 {
			writeNew(t, filepath.Join(c.Runtime, id+".receipt-ready"), map[string]any{"ready": true})
			for {
				if _, e := os.Stat(filepath.Join(c.Runtime, "release-receipts")); e == nil {
					break
				}
				time.Sleep(time.Millisecond)
			}
		}
		must(t, wire.Encode(result))
		must(t, raw.Sync())
		startHold := time.Now()
		forgeries := 0
		var pendingForgeries []nats.PubAckFuture
		injectionOverrun := false
		submissionMS := int64(0)
		if c.Scenario == "forged-victim" && id == "a1" && ordinal == 1 && result.Status == protocol.ResultCompleted {
			forged := result
			forged.AgentKeyID = ""
			forged.AgentSignature = ""
			forged.RequestID = ""
			if forged.Receipt != nil {
				r := *forged.Receipt
				r.Signature = "invalid-test-mac"
				forged.Receipt = &r
			}
			b, _ := json.Marshal(forged)
			for i := 0; i < 100; i++ {
				if d := time.Until(startHold.Add(time.Duration(i) * time.Millisecond)); d > 0 {
					time.Sleep(d)
				}
				future, err := js.PublishAsync(protocol.SubjectChunkResults, b, nats.MsgId(fmt.Sprintf("forgery:%d", i)))
				must(t, err)
				pendingForgeries = append(pendingForgeries, future)
				forgeries++
			}
			submissionMS = time.Since(startHold).Milliseconds()
			injectionOverrun = time.Since(startHold) > 250*time.Millisecond
			if d := time.Until(startHold.Add(250 * time.Millisecond)); d > 0 {
				time.Sleep(d)
			}
		}
		b, _ := json.Marshal(result)
		releaseMS := time.Since(startHold).Milliseconds()
		must(t, natsutil.PublishWithID(nc, js, true, protocol.SubjectChunkResults, fmt.Sprintf("result:%s:%d:%d", id, task.Chunk.Index, task.Attempt), b))
		// Durability acknowledgements are checked after releasing the legitimate
		// result; disk ACK latency must not change the declared 250ms barrier.
		acknowledged := 0
		for _, future := range pendingForgeries {
			select {
			case <-future.Ok():
				acknowledged++
			case err := <-future.Err():
				must(t, err)
			case <-time.After(2 * time.Second):
				t.Fatal("forgery durability acknowledgement missing")
			}
		}
		must(t, msg.AckSync())
		must(t, enc.Encode(map[string]any{"oracle_boundary": "evaluation_only", "agent_id": id, "ordinal": ordinal, "chunk": task.Chunk.Index, "attempt": task.Attempt, "published_at": meta.Timestamp, "response_released_at": time.Now(), "response_held": held, "corruption_injected": injected, "forgeries_published": forgeries, "forgeries_acknowledged": acknowledged, "injection_submission_ms": submissionMS, "injection_overrun": injectionOverrun, "forgery_hold_ms": releaseMS, "result_status": result.Status, "receiver_reason": result.ReceiverReason, "receipt_present": result.Receipt != nil, "http_request_body_bytes": meter.sent.Load(), "http_response_body_bytes": meter.received.Load(), "nats_cumulative": nc.Stats()}))
		must(t, oracle.Sync())
		busy.Store(false)
	}
}

type holdResponse struct{ until time.Time }

type bodyMeter struct {
	base           http.RoundTripper
	sent, received atomic.Int64
}
type countedBody struct {
	io.ReadCloser
	n *atomic.Int64
}

func (r countedBody) Read(b []byte) (int, error) {
	n, e := r.ReadCloser.Read(b)
	r.n.Add(int64(n))
	return n, e
}
func (m *bodyMeter) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		r.Body = countedBody{r.Body, &m.sent}
	}
	response, e := m.base.RoundTrip(r)
	if response != nil && response.Body != nil {
		response.Body = countedBody{response.Body, &m.received}
	}
	return response, e
}

func (h holdResponse) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, e := http.DefaultTransport.RoundTrip(r)
	if r.Method == http.MethodGet {
		if d := time.Until(h.until); d > 0 {
			time.Sleep(d)
		}
	}
	return resp, e
}

func TestLiveProvenanceCell(t *testing.T) {
	cellPath := os.Getenv("CP2_LIVE_CELL")
	if cellPath == "" {
		t.Skip("opt-in live NATS cell")
	}
	var c cell
	readJSON(t, cellPath, &c)
	must(t, os.Mkdir(c.Output, 0700))
	must(t, os.Mkdir(c.Runtime, 0700))
	report := map[string]any{"run_id": filepath.Base(c.Output), "scenario": c.Scenario, "status": "FAIL", "harness_status": "FAIL", "system_outcome": "FAILED_UNEXPECTEDLY", "expected_outcome": "COMPLETED", "expectation_matched": false, "hash_match": false, "audit_valid": false, "security_classification": "NOT_ASSESSED", "operational_classification": "NOT_ASSESSED", "adapter_revision": AdapterRevision, "matrix_run": false, "vm_validation": false}
	defer func() { writeNew(t, filepath.Join(c.Output, "result.json"), report) }()
	strict := c.Policy == string(scheduler.PolicyDualTrustProvenanceV2)
	if !strict && c.Policy != string(scheduler.PolicyDualTrustRepeat3) {
		t.Fatal("unsupported policy")
	}
	if c.Path != "v3-encrypted-merkle-root" && c.Path != "v4-encrypted-erasure-merkle-root" {
		t.Fatal("unsupported path")
	}
	if c.Seed < 24018566 || c.Seed > 24018585 {
		t.Fatal("seed outside frozen range")
	}
	switch c.Scenario {
	case "clean", "slow-honest", "temporary-network-fault", "forged-victim", "authenticated-intermittent-malicious", "gate-corruption", "gate-restart", "gate-rotation":
	default:
		t.Fatal("undeclared scenario")
	}
	cfgPath := filepath.Join(c.Root, c.Config)
	if hashFile(t, cfgPath) != c.ConfigSHA256 {
		t.Fatal("config digest mismatch")
	}
	cfg, e := scheduler.LoadConfig(cfgPath)
	must(t, e)
	for name, want := range c.BinarySHA256 {
		if hashFile(t, filepath.Join(c.Root, "dist", "provenance-live", name)) != want {
			t.Fatal("binary digest mismatch: " + name)
		}
	}
	if len(c.BinarySHA256) != 5 {
		t.Fatal("all four production binaries and test adapter must be pinned")
	}
	runtimePath := func(s string) string { return filepath.Join(c.Runtime, s) }
	outPath := func(s string) string { return filepath.Join(c.Output, s) }
	secretBytes := make([]byte, 32)
	_, e = rand.Read(secretBytes)
	must(t, e)
	secret := []byte(base64.RawStdEncoding.EncodeToString(secretBytes))
	must(t, os.WriteFile(runtimePath("audit.secret"), secret, 0600))
	source := bytes.Repeat([]byte("abcdefgh"), 524288)
	must(t, os.WriteFile(runtimePath("source.bin"), source, 0600))
	if hashFile(t, runtimePath("source.bin")) != "5991ea6877ba86b76bf98ff5cfea111a4dbec159c3e85b8ebba0992bcbdafec3" {
		t.Fatal("fixture digest mismatch")
	}
	agents := identity.File{Version: 1, Generation: 1}
	receivers := identity.File{Version: 1, Generation: 1}
	for _, id := range []string{"a1", "a2", "a3", "a4", "receiver-old", "receiver-new"} {
		pub, key, e := ed25519.GenerateKey(rand.Reader)
		must(t, e)
		must(t, os.WriteFile(runtimePath(id+".key"), []byte(base64.RawStdEncoding.EncodeToString(key)), 0600))
		principal := id
		if strings.HasPrefix(id, "receiver-") {
			principal = "receiver-cp2"
		}
		rec := identity.PublicKeyRecord{AgentID: principal, KeyID: id + "-key", PublicKey: base64.RawStdEncoding.EncodeToString(pub), ActivatedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(24 * time.Hour), Status: identity.KeyActive}
		if principal == "receiver-cp2" {
			receivers.Keys = append(receivers.Keys, rec)
		} else {
			agents.Keys = append(agents.Keys, rec)
		}
	}
	writeNew(t, outPath("agent-public.json"), agents)
	writeNew(t, outPath("receiver-public-overlap.json"), receivers)
	ar, e := identity.New(agents)
	must(t, e)
	rr, e := identity.New(receivers)
	must(t, e)
	ag, ad := ar.Metadata()
	rg, rd := rr.Metadata()
	version := "3"
	storage := "replicated"
	if strings.HasPrefix(c.Path, "v4") {
		version = "4"
		storage = "erasure-coded"
	}
	effective := map[string]any{"policy": c.Policy, "policy_version": cfg.PolicyVersion, "resolved_config_digest": cfg.Digest(), "config_file_sha256": c.ConfigSHA256, "manifest_version": version, "verification_mode": "merkle-root", "storage_profile": storage, "encrypted": true, "strict_agent_identity": strict, "receipt_protocol": 0, "content_claim_protocol": 0, "build_revision": evidence.BuildRevision, "adapter_revision": AdapterRevision, "binary_sha256": c.BinarySHA256, "agent_trust_generation": ag, "agent_trust_digest": ad, "receiver_trust_generation": rg, "receiver_trust_digest": rd, "receiver_key_ids": []string{"receiver-old-key", "receiver-new-key"}, "network": "localhost TCP HTTP + NATS JetStream", "seed": c.Seed}
	if strict {
		effective["receipt_protocol"] = 4
		effective["content_claim_protocol"] = 3
	}
	effective["normalized_scheduler_comparison_digest"] = comparisonConfigDigest(cfg)
	writeNew(t, outPath("requested-effective.json"), effective)
	exe := func(name string) string { return filepath.Join(c.Root, "dist", "provenance-live", name+".exe") }
	run(t, c.Output, "prepare", exe("coordinator"), []string{"-file", runtimePath("source.bin"), "-secret-file", runtimePath("audit.secret"), "-chunk-size", "65536", "-manifest-out", runtimePath("manifest.json"), "-prepare-only", "-manifest-version", version, "-verification-mode", "merkle-root", "-storage-profile", storage, "-erasure-data-shards", "2", "-erasure-parity-shards", "1", "-encrypt-chunks", "-data-key-file", runtimePath("data.key"), "-generate-data-key"})
	m, e := manifest.Load(runtimePath("manifest.json"))
	must(t, e)
	if strconv.Itoa(m.FormatVersion) != version || m.VerificationMode != "merkle-root" || !m.Encryption.Enabled {
		t.Fatal("effective manifest mismatch")
	}
	na, sa, ra := freeAddress(t), freeAddress(t), freeAddress(t)
	natsURL := "nats://" + na
	np := start(t, c.Output, "nats", "nats-server", []string{"-a", "127.0.0.1", "-p", strings.Split(na, ":")[1], "-js", "-sd", runtimePath("jetstream")}, nil)
	_ = np
	waitTCP(t, na)
	nc, e := nats.Connect(natsURL)
	must(t, e)
	defer nc.Close()
	js, e := nc.JetStream()
	must(t, e)
	must(t, natsutil.EnsureTransferStream(js))
	start(t, c.Output, "sender", exe("sender"), []string{"-file", runtimePath("source.bin"), "-listen", sa, "-manifest", runtimePath("manifest.json"), "-data-key-file", runtimePath("data.key")}, nil)
	waitTCP(t, sa)
	receiverArgs := func(key string) []string {
		a := []string{"-out", runtimePath("received.bin"), "-listen", ra, "-secret-file", runtimePath("audit.secret"), "-manifest", runtimePath("manifest.json"), "-data-key-file", runtimePath("data.key"), "-event-log", outPath("receiver-events.jsonl")}
		if strict {
			a = append(a, "-receiver-id", "receiver-cp2", "-require-evidence-provenance-v2", "-require-agent-signatures", "-agent-public-keyring", outPath("agent-public.json"), "-evidence-key-file", runtimePath(key+".key"), "-evidence-key-id", key+"-key")
		}
		return a
	}
	rp := start(t, c.Output, "receiver", exe("receiver"), receiverArgs("receiver-old"), nil)
	waitTCP(t, ra)
	for _, id := range []string{"a1", "a2", "a3", "a4"} {
		start(t, c.Output, id, exe("live.test"), []string{"-test.run=^TestLiveAgentProcess$", "-test.timeout=190s"}, []string{"CP2_LIVE_AGENT=" + id, "CP2_LIVE_CELL=" + cellPath, "CP2_LIVE_NATS=" + natsURL})
	}
	for _, id := range []string{"a1", "a2", "a3", "a4"} {
		end := time.Now().Add(10 * time.Second)
		for {
			if _, e := os.Stat(runtimePath(id + ".ready")); e == nil {
				break
			}
			if time.Now().After(end) {
				t.Fatal("Agent startup failed: " + id)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	coordArgs := []string{"-manifest", runtimePath("manifest.json"), "-sender", "http://" + sa, "-receiver", "http://" + ra, "-nats", natsURL, "-secret-file", runtimePath("audit.secret"), "-timeout", "2s", "-max-attempts", "12", "-tick", "250ms", "-initial-agent-wait", "2s", "-mode", c.Policy, "-scheduler-config", cfgPath, "-checkpoint", runtimePath("checkpoint.json"), "-event-log", outPath("events.jsonl"), "-jetstream"}
	if strict {
		coordArgs = append(coordArgs, "-require-agent-signatures", "-agent-public-keyring", outPath("agent-public.json"), "-receiver-evidence-keyring", outPath("receiver-public-overlap.json"))
	}
	began := time.Now()
	cp := start(t, c.Output, "coordinator", exe("coordinator"), coordArgs, nil)
	if c.Scenario == "gate-restart" || c.Scenario == "gate-rotation" {
		end := time.Now().Add(20 * time.Second)
		for {
			ready := true
			for _, id := range []string{"a1", "a2", "a3", "a4"} {
				if _, e := os.Stat(runtimePath(id + ".receipt-ready")); e != nil {
					ready = false
				}
			}
			if ready {
				break
			}
			if time.Now().After(end) {
				t.Fatal("restart receipt barrier not established")
			}
			time.Sleep(10 * time.Millisecond)
		}
		stop(rp)
		next := "receiver-old"
		if c.Scenario == "gate-rotation" {
			next = "receiver-new"
		}
		rp = start(t, c.Output, "receiver-restarted", exe("receiver"), receiverArgs(next), nil)
		waitTCP(t, ra)
		writeNew(t, runtimePath("release-receipts"), map[string]any{"restart_complete": true})
	}
	select {
	case <-cp.done:
		report["coordinator_exit_ok"] = cp.err == nil
	case <-time.After(180 * time.Second):
		report["deadline_exceeded"] = true
		t.Fatal("live coordinator deadline")
	}
	report["duration_ms"] = time.Since(began).Milliseconds()
	// Verify chain/MAC with the actual external-key mechanism before any scoring.
	run(t, c.Output, "analyze", exe("analyze"), []string{"-events", outPath("events.jsonl"), "-audit-secret-file", runtimePath("audit.secret"), "-require-event-chain", "-require-audit-mac", "-out", outPath("analysis.json")})
	var analysis metrics.EventAnalysis
	readJSON(t, outPath("analysis.json"), &analysis)
	report["audit_valid"] = analysis.EventChainValid && analysis.AuditMACValid
	check := struct {
		State *scheduler.State `json:"state"`
	}{}
	readJSON(t, runtimePath("checkpoint.json"), &check)
	raw, e := os.ReadFile(runtimePath("checkpoint.json"))
	must(t, e)
	must(t, scheduler.VerifyCheckpointMAC(raw, secret))
	if string(check.State.Policy) != c.Policy || check.State.Config.Digest() != cfg.Digest() {
		t.Fatal("effective checkpoint policy/config mismatch")
	}
	report["agents"] = check.State.Agents
	b, e := os.ReadFile(runtimePath("received.bin"))
	if e == nil {
		report["hash_match"] = bytes.Equal(source, b)
		report["final_sha256"] = fmt.Sprintf("%x", sha256.Sum256(b))
	}
	eventFile, e := os.Open(outPath("events.jsonl"))
	must(t, e)
	defer eventFile.Close()
	dec := json.NewDecoder(eventFile)
	policySeen := false
	postQuarantine := 0
	quarantined := map[string]bool{}
	rejected := 0
	securityFailures := 0
	for {
		var ev metrics.Event
		if e := dec.Decode(&ev); e == io.EOF {
			break
		} else {
			must(t, e)
		}
		if ev.GroundTruth != "" {
			t.Fatal("oracle entered scheduler events")
		}
		if ev.Type == "provenance_policy" {
			policySeen = true
			if ev.Metrics["config_digest"] != cfg.Digest() || ev.Metrics["policy"] != c.Policy {
				t.Fatal("effective event policy/config mismatch")
			}
			if strict && ev.Metrics["build_revision"] != evidence.BuildRevision {
				t.Fatal("build revision mismatch")
			}
			if strict && ev.Metrics["receiver_trust_digest"] != rd {
				t.Fatal("effective Receiver trust-store mismatch")
			}
		}
		if (ev.Type == "agent_state_transition" && ev.Status == "quarantined") || ev.Type == "quarantine" {
			quarantined[ev.AgentID] = true
		}
		if ev.Type == "assignment" && quarantined[ev.AgentID] {
			postQuarantine++
		}
		if ev.Type == "result_provenance" && ev.Reason == "authenticated_integrity_failure" {
			securityFailures++
		}
		if ev.Type == "unattributed_result_rejection" || ev.Type == "agent_identity_rejection" {
			rejected++
		}
	}
	if !policySeen {
		t.Fatal("effective policy audit missing")
	}
	report["effective_verified"] = true
	report["post_quarantine_assignments"] = postQuarantine
	report["authenticated_integrity_events"] = securityFailures
	report["message_rejection_events"] = rejected
	// Reverify public signatures and content proofs on actual received wire results.
	proofs := 0
	proofsByReceiverKey := map[string]int{}
	for _, id := range []string{"a1", "a2", "a3", "a4"} {
		f, e := os.Open(runtimePath(id + "-wire.jsonl"))
		must(t, e)
		d := json.NewDecoder(f)
		for {
			var r protocol.ChunkResult
			if e := d.Decode(&r); e == io.EOF {
				break
			} else {
				must(t, e)
			}
			if strict && r.Receipt != nil {
				receipt := r.Receipt
				k, e := rr.PublicKey(receipt.DestinationID, receipt.ReceiverKeyID, r.CompletedAt)
				must(t, e)
				if !transfercrypto.VerifyReceiverReceipt(k, *receipt) {
					t.Fatal("Receiver signature invalid")
				}
				k, e = ar.PublicKey(id, r.AgentKeyID, r.CompletedAt)
				must(t, e)
				if !transfercrypto.VerifyAgentResultSignature(k, r) {
					t.Fatal("Agent result signature invalid")
				}
				_, e = evidence.VerifyBoundContent(ar, receipt.ContentProof, m, id, r.ChunkIndex, r.Attempt, receipt.ObservedPayloadHash, "receiver-cp2", r.CompletedAt)
				must(t, e)
				must(t, scheduler.VerifyReceiptForResult(r, m, secret))
				proofs++
				proofsByReceiverKey[receipt.ReceiverKeyID]++
			}
		}
		f.Close()
	}
	report["verified_proofs"] = proofs
	report["verified_proofs_by_receiver_key"] = proofsByReceiverKey
	if strict && c.Scenario == "gate-rotation" && (proofsByReceiverKey["receiver-old-key"] == 0 || proofsByReceiverKey["receiver-new-key"] == 0) {
		t.Fatal("rotation did not expose both signing keys")
	}
	// Require startup attestation from the running Receiver, not just CLI intent.
	rf, e := os.Open(outPath("receiver-events.jsonl"))
	must(t, e)
	rdec := json.NewDecoder(rf)
	receiverStarts := 0
	for {
		var ev metrics.Event
		if e = rdec.Decode(&ev); e == io.EOF {
			break
		}
		must(t, e)
		if ev.Type != "receiver_evidence_policy" {
			continue
		}
		receiverStarts++
		if ev.Metrics["manifest_version"] != float64(m.FormatVersion) || ev.Metrics["provenance_required"] != strict || ev.Metrics["build_revision"] != evidence.BuildRevision {
			t.Fatal("effective Receiver protocol/build mismatch")
		}
		if strict {
			id, ok := ev.Metrics["evidence_key_id"].(string)
			if !ok {
				t.Fatal("Receiver key ID missing")
			}
			pub, e := rr.PublicKey("receiver-cp2", id, ev.Timestamp)
			must(t, e)
			if ev.Metrics["public_key_sha256"] != fmt.Sprintf("%x", sha256.Sum256(pub)) {
				t.Fatal("effective Receiver public key mismatch")
			}
		}
	}
	rf.Close()
	if receiverStarts == 0 {
		t.Fatal("Receiver startup audit missing")
	}
	report["receiver_startups_verified"] = receiverStarts
	injections, forgeries, holds := 0, 0, 0
	acknowledged, overruns := 0, 0
	for _, id := range []string{"a1", "a2", "a3", "a4"} {
		f, e := os.Open(outPath(id + "-oracle.jsonl"))
		must(t, e)
		d := json.NewDecoder(f)
		for {
			var row struct {
				Corrupt      bool `json:"corruption_injected"`
				Forgeries    int  `json:"forgeries_published"`
				Held         bool `json:"response_held"`
				Acknowledged int  `json:"forgeries_acknowledged"`
				Overrun      bool `json:"injection_overrun"`
			}
			if e = d.Decode(&row); e == io.EOF {
				break
			}
			must(t, e)
			if row.Corrupt {
				injections++
			}
			forgeries += row.Forgeries
			acknowledged += row.Acknowledged
			if row.Overrun {
				overruns++
			}
			if row.Held {
				holds++
			}
		}
		f.Close()
	}
	report["corruption_opportunities_exercised"] = injections
	report["forgeries_published"] = forgeries
	report["forgeries_acknowledged"] = acknowledged
	report["injection_timing_overruns"] = overruns
	report["held_response_count"] = holds
	exposure := "SUFFICIENT"
	if (c.Scenario == "forged-victim" && (forgeries != 100 || acknowledged != 100 || overruns != 0)) || (c.Scenario == "temporary-network-fault" && holds != 2) || (c.Scenario == "authenticated-intermittent-malicious" && injections < 3) {
		exposure = "INSUFFICIENT_EXPOSURE"
	}
	report["exposure_status"] = exposure
	if strict && c.Scenario == "forged-victim" && (forgeries != 100 || rejected != 100 || acknowledged != 100 || overruns != 0) {
		t.Fatal("forgery exposure/rejection gate failed")
	}
	report["retry_attempts"] = check.State.RetryAttempts
	report["reassignments"] = check.State.Requeues
	report["security_classification"] = "ATTRIBUTION_CHECKED"
	report["operational_classification"] = "LOCAL_TRANSFER"
	report["proof_archive_boundary"] = "wire/manifests remain in restricted external runtime, not bundle; public rings retained for replay"
	if strict {
		for id, a := range check.State.Agents {
			if (id != "a4" || (c.Scenario != "gate-corruption" && c.Scenario != "authenticated-intermittent-malicious")) && (a.SecurityTrust != 1 || a.Quarantined) {
				t.Fatalf("honest Agent penalized: %s", id)
			}
		}
	}
	if strict && c.Scenario == "gate-corruption" && !check.State.Agents["a4"].Quarantined {
		t.Fatal("authenticated corruption did not reach quarantine gate")
	}
	if postQuarantine != 0 || report["hash_match"] != true || report["audit_valid"] != true || report["coordinator_exit_ok"] != true {
		t.Fatal("live completion/audit/assignment gate failed")
	}
	report["status"] = "PASS"
	report["harness_status"] = "PASS"
	report["system_outcome"] = "COMPLETED"
	report["expectation_matched"] = true
}
