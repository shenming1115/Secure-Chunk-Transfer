package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/qos"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/sender"
)

const s2Secret = "s2-injection-secret"

// s2Env is one real Sender and Receiver for a v2 manifest, as in the formal
// runs, plus the scheduler state the Coordinator would keep.
type s2Env struct {
	m           *manifest.Manifest
	data        []byte
	dir         string
	senderSrv   *httptest.Server
	receiverSrv *httptest.Server
	state       *scheduler.State
}

func s2Bytes(seed byte, n int) []byte {
	out := make([]byte, n)
	x := uint32(seed) + 1
	for i := range out {
		x = x*1664525 + 1013904223
		out[i] = byte(x >> 24)
	}
	return out
}

func writeS2File(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newS2Env(t *testing.T) *s2Env {
	t.Helper()
	dir := t.TempDir()
	data := s2Bytes(1, 8*1024)
	source := writeS2File(t, dir, "current.bin", data)
	m, err := manifest.GenerateFromFileWithVersion(context.Background(), source, 1024, "session-current", "2", []byte(s2Secret))
	if err != nil {
		t.Fatal(err)
	}
	store, err := receiver.NewStore(filepath.Join(dir, "out.bin"), []byte(s2Secret), m)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := sender.NewServer(source)
	if err != nil {
		t.Fatal(err)
	}
	e := &s2Env{m: m, data: data, dir: dir, senderSrv: httptest.NewServer(srv.Handler()), receiverSrv: httptest.NewServer(store.Handler())}
	e.state = scheduler.NewStateWithConfig(m.TotalChunks, 8, time.Minute, scheduler.DefaultConfig())
	if err := e.state.SetPolicy(scheduler.PolicyDualTrustAdaptive); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		e.senderSrv.Close()
		e.receiverSrv.Close()
		_ = store.Close()
		_ = srv.Close()
	})
	return e
}

// staleVersion writes the previous version (file version 1, its own session)
// and returns its path and manifest.
func (e *s2Env) staleVersion(t *testing.T) (string, *manifest.Manifest) {
	t.Helper()
	path := writeS2File(t, e.dir, "previous.bin", s2Bytes(9, len(e.data)))
	m, err := manifest.GenerateFromFileWithVersion(context.Background(), path, 1024, "session-previous", "1", []byte(s2Secret))
	if err != nil {
		t.Fatal(err)
	}
	return path, m
}

// task assigns chunk index to agentID exactly as the Coordinator does.
func (e *s2Env) task(t *testing.T, index int, agentID string) protocol.ChunkTask {
	t.Helper()
	now := time.Now()
	e.state.RegisterAgent(agentID, "ready", now)
	attempt, ok := e.state.MarkPublishedTo(index, agentID, now)
	if !ok {
		t.Fatalf("chunk %d not publishable", index)
	}
	task := protocol.ChunkTask{TraceID: "t", FileID: e.m.FileID, FileVersion: e.m.FileVersion, SessionID: e.m.SessionID, ManifestDigest: manifest.IdentityDigest(e.m), Attempt: attempt, SenderURL: e.senderSrv.URL, ReceiverURL: e.receiverSrv.URL, AgentHint: agentID, Chunk: e.m.Chunks[index]}
	task.AssignmentSignature = transfercrypto.SignAssignment([]byte(s2Secret), transfercrypto.AssignmentAuthFields{FileID: task.FileID, FileVersion: task.FileVersion, SessionID: task.SessionID, ChunkIndex: index, Attempt: attempt, AssignedAgent: agentID})
	return task
}

// apply hands the result to the scheduler, as the Coordinator does.
func (e *s2Env) apply(result protocol.ChunkResult) (error, scheduler.AgentStats) {
	err := e.state.ApplyVerifiedResult(result, e.m, []byte(s2Secret), time.Now())
	return err, *e.state.Agents[result.AgentID]
}

func openForTest(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

type securityEvidence struct{ hash, metadata, replay, invalidReceipt int }

func evidenceOf(stats scheduler.AgentStats) securityEvidence {
	return securityEvidence{stats.HashMismatches, stats.MetadataMismatches, stats.ReplayMismatches, stats.InvalidReceipts}
}

func decodeFaultLog(t *testing.T, raw []byte) []FaultLogEntry {
	t.Helper()
	var entries []FaultLogEntry
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var entry FaultLogEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			t.Fatalf("fault log line %q: %v", line, err)
		}
		entries = append(entries, entry)
	}
	return entries
}

// The outcomes below were observed against the real Receiver and scheduler and
// are pinned as observed (stage 1 rule: record the actual reason, never change
// the Receiver to make it look better). Every injection reaches the scheduler
// as authenticated security evidence; which counter it lands in depends on
// whether the Receiver's receipt still names the assigned chunk.
func TestS2InjectionOutcomesAgainstRealReceiver(t *testing.T) {
	cases := []struct {
		name           string
		config         func(t *testing.T, e *s2Env) FaultConfig
		kind, field    string
		receiverReason string
		schedulerErr   bool
		want           securityEvidence
	}{
		{"stale content", func(t *testing.T, e *s2Env) FaultConfig {
			path, _ := e.staleVersion(t)
			return FaultConfig{StaleContentRate: 1, StaleContent: openForTest(t, path)}
		}, "stale_content", "", string(protocol.RejectHashMismatch), false, securityEvidence{hash: 1}},
		{"stale bundle from the previous version's session", func(t *testing.T, e *s2Env) FaultConfig {
			path, m := e.staleVersion(t)
			return FaultConfig{StaleBundleRate: 1, StaleBundle: &StaleBundle{Manifest: m, Data: openForTest(t, path)}}
		}, "stale_bundle", "", "unknown_session", true, securityEvidence{invalidReceipt: 1}},
		{"metadata offset (formal default)", func(*testing.T, *s2Env) FaultConfig { return FaultConfig{MetadataTamperRate: 1} },
			"metadata_tamper", "offset", string(protocol.RejectInvalidHMAC), false, securityEvidence{metadata: 1}},
		{"metadata index", func(*testing.T, *s2Env) FaultConfig {
			return FaultConfig{MetadataTamperRate: 1, MetadataTamperField: "index"}
		}, "metadata_tamper", "index", string(protocol.RejectInvalidHMAC), true, securityEvidence{invalidReceipt: 1}},
		{"metadata size", func(*testing.T, *s2Env) FaultConfig {
			return FaultConfig{MetadataTamperRate: 1, MetadataTamperField: "size"}
		}, "metadata_tamper", "size", string(protocol.RejectWrongSize), false, securityEvidence{metadata: 1}},
		{"metadata file version", func(*testing.T, *s2Env) FaultConfig {
			return FaultConfig{MetadataTamperRate: 1, MetadataTamperField: "file_version"}
		}, "metadata_tamper", "file_version", string(protocol.RejectInvalidHMAC), true, securityEvidence{invalidReceipt: 1}},
		{"metadata session", func(*testing.T, *s2Env) FaultConfig {
			return FaultConfig{MetadataTamperRate: 1, MetadataTamperField: "session"}
		}, "metadata_tamper", "session", "unknown_session", true, securityEvidence{invalidReceipt: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newS2Env(t)
			var logBuf bytes.Buffer
			config := tc.config(t, e)
			config.Log = NewFaultLog(&logBuf, "agent-x")
			w := NewWorkerWithFaults("agent-x", e.senderSrv.Client(), NewFaultInjector(config, 7))
			task := e.task(t, 3, "agent-x")
			result := w.ProcessTask(context.Background(), task)
			err, stats := e.apply(result)
			if result.Status != protocol.ResultRejected || result.ReceiverReason != tc.receiverReason {
				t.Fatalf("receiver outcome = %s %q, want rejected %q", result.Status, result.ReceiverReason, tc.receiverReason)
			}
			if (err != nil) != tc.schedulerErr || evidenceOf(stats) != tc.want || stats.SecurityTrust >= 1 {
				t.Fatalf("scheduler err=%v evidence=%+v trust=%.3f, want err=%t evidence=%+v and reduced trust", err, evidenceOf(stats), stats.SecurityTrust, tc.schedulerErr, tc.want)
			}
			if tc.kind != "metadata_tamper" && result.Error != "" {
				t.Fatalf("new injection sent an oracle string to the Coordinator: %q", result.Error)
			}
			entries := decodeFaultLog(t, logBuf.Bytes())
			if len(entries) != 1 || entries[0].Kind != tc.kind || entries[0].Field != tc.field || entries[0].Chunk != 3 || entries[0].Attempt != task.Attempt || entries[0].AgentID != "agent-x" || entries[0].SessionID != e.m.SessionID {
				t.Fatalf("fault log = %+v, want one %s/%s entry for chunk 3 attempt %d", entries, tc.kind, tc.field, task.Attempt)
			}
		})
	}
}

// A replayed upload is accepted by the Receiver as an idempotent duplicate of
// the earlier chunk; the Coordinator rejects its receipt (invalid_receipt).
func TestS2ReplayIsAcceptedByReceiverAndRejectedAsInvalidReceipt(t *testing.T) {
	e := newS2Env(t)
	var logBuf bytes.Buffer
	w := NewWorkerWithFaults("agent-x", e.senderSrv.Client(), NewFaultInjector(FaultConfig{ReplayRate: 1, Log: NewFaultLog(&logBuf, "agent-x")}, 7))
	first := w.ProcessTask(context.Background(), e.task(t, 2, "agent-x"))
	if err, _ := e.apply(first); err != nil || first.Status != protocol.ResultCompleted {
		t.Fatalf("first task (nothing to replay yet) = %s err=%v", first.Status, err)
	}
	task := e.task(t, 5, "agent-x")
	result := w.ProcessTask(context.Background(), task)
	err, stats := e.apply(result)
	if result.ReceiverStatus != string(protocol.ResultAccepted) || result.Receipt == nil || result.Receipt.ChunkIndex != 2 {
		t.Fatalf("receiver outcome = %s receipt=%+v, want accepted receipt for chunk 2", result.ReceiverStatus, result.Receipt)
	}
	if err == nil || evidenceOf(stats) != (securityEvidence{invalidReceipt: 1}) || e.state.Chunks[5].State == scheduler.StateCompleted {
		t.Fatalf("scheduler err=%v evidence=%+v chunk5=%s, want invalid_receipt and chunk 5 not completed", err, evidenceOf(stats), e.state.Chunks[5].State)
	}
	entries := decodeFaultLog(t, logBuf.Bytes())
	if len(entries) != 1 || entries[0].Kind != "replay" || entries[0].Chunk != 5 || entries[0].Attempt != task.Attempt {
		t.Fatalf("fault log = %+v, want only the actual replay of chunk 5 (none for the first task)", entries)
	}
}

type agentOutcome struct {
	securityEvidence
	SecurityTrust, OperationalReliability float64
	Completed, Rejected                   int
	Quarantined                           bool
}

// Writing the fault log never changes what the Agent does: with the same seed
// and tasks, every upload outcome and the resulting trust are identical with
// the log on and off, and the log lists the injections that happened.
func TestS2FaultLogDoesNotChangeAgentDecisions(t *testing.T) {
	run := func(withLog bool) ([]string, []FaultLogEntry, agentOutcome) {
		e := newS2Env(t)
		path, _ := e.staleVersion(t)
		config := FaultConfig{TamperRate: 0.25, ReplayRate: 0.2, MetadataTamperRate: 0.2, StaleContentRate: 0.2, StaleContent: openForTest(t, path)}
		var logBuf bytes.Buffer
		if withLog {
			config.Log = NewFaultLog(&logBuf, "agent-x")
		}
		w := NewWorkerWithFaults("agent-x", e.senderSrv.Client(), NewFaultInjector(config, 26110201))
		var outcomes []string
		for round := 0; round < 3; round++ {
			for index := 0; index < e.m.TotalChunks; index++ {
				if e.state.Chunks[index].State != scheduler.StatePending {
					continue
				}
				task := e.task(t, index, "agent-x")
				result := w.ProcessTask(context.Background(), task)
				err, _ := e.apply(result)
				outcomes = append(outcomes, fmt.Sprintf("%d/%d %s %s %q err=%t", index, task.Attempt, result.Status, result.ReceiverStatus, result.ReceiverReason, err != nil))
			}
			e.state.DueTasks(time.Now().Add(2 * time.Minute)) // requeue results the scheduler did not accept
		}
		stats := e.state.Agents["agent-x"]
		return outcomes, decodeFaultLog(t, logBuf.Bytes()), agentOutcome{evidenceOf(*stats), stats.SecurityTrust, stats.OperationalReliability, stats.Completed, stats.Rejected, stats.Quarantined}
	}
	off, _, offAgent := run(false)
	on, entries, onAgent := run(true)
	if !reflect.DeepEqual(off, on) || offAgent != onAgent {
		t.Fatalf("outcomes differ with the fault log on:\noff=%v %+v\non =%v %+v", off, offAgent, on, onAgent)
	}
	rejected := 0
	for _, o := range on {
		if strings.Contains(o, " rejected ") || strings.Contains(o, "err=true") {
			rejected++
		}
	}
	if len(entries) == 0 || rejected == 0 {
		t.Fatalf("seeded run exercised no injections: entries=%d rejected=%d", len(entries), rejected)
	}
	t.Logf("%d tasks, %d logged injections, %d rejected or invalid results; agent %+v", len(on), len(entries), rejected, onAgent)
}

// A zero-rate S2 injection never draws from the fault RNG, so the formal fault
// sequence for a seed is unchanged when the new flags are off.
func TestS2ZeroRateInjectionsDoNotDrawFromRNG(t *testing.T) {
	plain := NewFaultInjector(FaultConfig{TamperRate: 0.5}, 99)
	withS2 := NewFaultInjector(FaultConfig{TamperRate: 0.5, MetadataTamperField: "index"}, 99)
	for i := 0; i < 50; i++ {
		if withS2.ShouldStaleBundle() || withS2.ShouldStaleContent() {
			t.Fatal("zero-rate S2 injection fired")
		}
		if plain.ShouldTamper() != withS2.ShouldTamper() {
			t.Fatalf("tamper decision %d diverged after zero-rate S2 checks", i)
		}
	}
}

// The token bucket slows an honest Agent's downloads without changing the
// result: every chunk still completes and the file is reproduced.
func TestS2RateLimitSlowsDownloadsOnly(t *testing.T) {
	e := newS2Env(t)
	limiter, err := qos.NewLimiter(4096, 1024)
	if err != nil {
		t.Fatal(err)
	}
	w := NewWorkerWithFaults("agent-slow", e.senderSrv.Client(), NewFaultInjector(FaultConfig{RateLimit: limiter}, 7))
	started := time.Now()
	for index := 0; index < e.m.TotalChunks; index++ {
		result := w.ProcessTask(context.Background(), e.task(t, index, "agent-slow"))
		if err, _ := e.apply(result); err != nil || result.Status != protocol.ResultCompleted {
			t.Fatalf("chunk %d = %s err=%v", index, result.Status, err)
		}
	}
	// 8 KiB at 4 KiB/s with a 1 KiB burst needs at least (8192-1024)/4096 s.
	if elapsed := time.Since(started); elapsed < 1500*time.Millisecond {
		t.Fatalf("8 KiB downloaded in %s, faster than the 4 KiB/s bucket allows", elapsed)
	}
	if got, _ := os.ReadFile(filepath.Join(e.dir, "out.bin")); !bytes.Equal(got, e.data) {
		t.Fatal("rate-limited transfer did not reproduce the file")
	}
}
