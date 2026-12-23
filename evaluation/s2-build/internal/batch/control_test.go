package batch

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/taskack"
)

func controlFixture(t *testing.T) (*ControlStore, string, string, time.Time) {
	t.Helper()
	f := newFixture(t, map[string]string{"one": "abcdefgh", "two": "12345678"})
	s, e := OpenControl(f.state, f.plan, []byte("independent-control-token-32bytes-long"))
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	owner, _, e := s.Attach(now)
	if e != nil {
		t.Fatal(e)
	}
	return s, owner, f.plan.Entries[0].TaskID, now
}
func TestControlSignedLegacyAgentCapabilityGatePreservesTrust(t *testing.T) {
	now := time.Now().UTC()
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	keys, e := identity.New(identity.File{Version: 1, Keys: []identity.PublicKeyRecord{{AgentID: "old-agent", KeyID: "key1", PublicKey: base64.RawStdEncoding.EncodeToString(pub), ActivatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Status: identity.KeyActive}}})
	if e != nil {
		t.Fatal(e)
	}
	runtime, e := NewSecurityRuntime(&Plan{Version: Version}, SecurityOptions{AgentKeys: keys})
	if e != nil {
		t.Fatal(e)
	}
	h := protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "old-agent", AgentKeyID: "key1", RequestID: "req1", Timestamp: now, Status: "ready", Capacity: 1, AvailableSlots: 1, Capabilities: []string{"chunk-transfer"}}
	h.AgentSignature = transfercrypto.SignAgentHeartbeat(priv, h)
	if e = verifyControlHeartbeat(runtime, h, now); e != nil {
		t.Fatal(e)
	}
	s := scheduler.NewStateWithConfig(1, 3, time.Second, scheduler.DefaultConfig())
	if e = s.SetPolicy(scheduler.PolicyDualTrustAdaptive); e != nil {
		t.Fatal(e)
	}
	if registerBatchHeartbeat(s, h, now, true) {
		t.Fatal("old signed Agent claimed replay-safe controls")
	}
	stats := s.Agents[h.AgentID]
	trust, failures, operational := stats.SecurityTrust, stats.SecurityFailures, stats.OperationalReliability
	if id, _, _ := s.SelectAgentForChunk(0, 4, now, time.Second); id != "" {
		t.Fatal("old Agent received control task")
	}
	if stats.SecurityTrust != trust || stats.SecurityFailures != failures || stats.OperationalReliability != operational {
		t.Fatal("capability mismatch punished Agent")
	}
	h.Capabilities = append(h.Capabilities, taskack.Capability)
	if e = verifyControlHeartbeat(runtime, h, now); e == nil {
		t.Fatal("unsigned capability modification accepted")
	}
	h.AgentSignature = transfercrypto.SignAgentHeartbeat(priv, h)
	if e = verifyControlHeartbeat(runtime, h, now); e != nil {
		t.Fatal(e)
	}
	if !registerBatchHeartbeat(s, h, now, true) {
		t.Fatal("signed compatible v2 Agent rejected")
	}
	if id, _, _ := s.SelectAgentForChunk(0, 4, now, time.Second); id != h.AgentID {
		t.Fatal("compatible signed v2 Agent not eligible")
	}
}
func TestControlTokenPrivateAndStable(t *testing.T) {
	p := filepath.Join(t.TempDir(), "console.token")
	first, e := LoadControlToken(p, true)
	if e != nil {
		t.Fatal(e)
	}
	second, e := LoadControlToken(p, false)
	if e != nil || string(first) != string(second) {
		t.Fatalf("token changed %v", e)
	}
	if len(first) != 43 {
		t.Fatalf("token length %d", len(first))
	}
}
func TestControlRequiresAgentIdentityWithoutChangingLegacyRun(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "abcd"})
	_, e := Run(context.Background(), RunOptions{StateRoot: f.state, ControlTokenFile: filepath.Join(f.root, "token")}, f.secret)
	if e == nil || e.Error() != "console control requires a trusted Agent Ed25519 keyring and signed Agents" {
		t.Fatalf("identity-less controls %v", e)
	}
}
func TestControlCompletedFileCannotBePausedAndSiblingContinues(t *testing.T) {
	s, owner, task, now := controlFixture(t)
	if e := s.CompleteTask(owner, task); e != nil {
		t.Fatal(e)
	}
	v, _ := s.Snapshot()
	if _, e := s.Command(task, "pause", v.Generation, now); !errors.Is(e, ErrControlTerminal) {
		t.Fatalf("completed file changed %v", e)
	}
	for id := range v.Tasks {
		if id != task && !v.Allows(id) {
			t.Fatal("sibling blocked")
		}
	}
	if !v.CanComplete() {
		t.Fatal("completed task blocked batch finish")
	}
	if e := s.Finish(owner, func() error { return nil }); e != nil {
		t.Fatal(e)
	}
}
func TestControlCancelWinsFileCompletion(t *testing.T) {
	s, owner, task, now := controlFixture(t)
	v, _ := s.Snapshot()
	if _, e := s.Command(task, "cancel", v.Generation, now); e != nil {
		t.Fatal(e)
	}
	if e := s.CompleteTask(owner, task); !errors.Is(e, ErrControlConflict) {
		t.Fatalf("file cancel bypassed %v", e)
	}
}
func TestControlDrainSurvivesLeaseExpiryReadyHeartbeatAndCrash(t *testing.T) {
	s, owner, task, now := controlFixture(t)
	id, ok, e := s.Reserve(owner, task, now)
	if e != nil || !ok {
		t.Fatal(e)
	}
	if e = s.Bind(owner, id, "a", 0, 3, now); e != nil {
		t.Fatal(e)
	}
	v, _ := s.Snapshot()
	v, e = s.Command("", "pause", v.Generation, now)
	if e != nil || v.Batch.Phase != "draining" {
		t.Fatalf("%+v %v", v, e)
	}
	// A pulse after an idle heartbeat and a scheduler timeout is still not an
	// assignment acknowledgement: a delayed NATS callback may start it later.
	v, e = s.Pulse(owner, now.Add(2*time.Second))
	if e != nil || v.InFlight("") != 1 || v.Batch.Phase != "draining" {
		t.Fatalf("premature drain %+v %v", v, e)
	}
	owner, v, e = s.Attach(now.Add(3 * time.Second))
	if e != nil || v.Batch.Phase != "draining" || v.InFlight("") != 1 {
		t.Fatalf("lost durable outstanding %+v %v", v, e)
	}
	if _, ok, e = s.Reserve(owner, task, now.Add(3*time.Second)); e != nil || ok {
		t.Fatalf("paused admitted %v %v", ok, e)
	}
	if e = s.ConfirmResult(owner, task, protocol.ChunkResult{AgentID: "a", ChunkIndex: 0, Attempt: 2, Status: protocol.ResultCompleted}); e != nil {
		t.Fatal(e)
	}
	v, _ = s.Snapshot()
	if v.InFlight("") != 1 {
		t.Fatal("old attempt drained current assignment")
	}
	if e = s.ConfirmResult(owner, task, protocol.ChunkResult{AgentID: "a", ChunkIndex: 0, Attempt: 3, Status: protocol.ResultCompleted}); e != nil {
		t.Fatal(e)
	}
	v, _ = s.Snapshot()
	if v.Batch.Phase != "paused" || v.InFlight("") != 0 {
		t.Fatalf("did not drain %+v", v)
	}
	owner, v, e = s.Attach(now.Add(4 * time.Second))
	if e != nil || v.Batch.Phase != "paused" {
		t.Fatalf("restart resumed pause %+v %v", v, e)
	}
	v, e = s.Command("", "resume", v.Generation, now.Add(4*time.Second))
	if e != nil || !v.Allows(task) {
		t.Fatalf("resume failed %+v %v", v, e)
	}
}
func TestControlConcurrentCommandsAndCancelCompletionOrder(t *testing.T) {
	s, owner, task, now := controlFixture(t)
	v, _ := s.Snapshot()
	gen := v.Generation
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, action := range []string{"pause", "cancel"} {
		wg.Add(1)
		go func(a string) { defer wg.Done(); _, e := s.Command("", a, gen, now); errs <- e }(action)
	}
	wg.Wait()
	close(errs)
	success, conflict := 0, 0
	for e := range errs {
		if e == nil {
			success++
		} else if errors.Is(e, ErrControlConflict) {
			conflict++
		} else {
			t.Fatal(e)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatalf("success %d conflict %d", success, conflict)
	}
	v, _ = s.Snapshot()
	v, e := s.Command("", "cancel", v.Generation, now)
	if e != nil {
		t.Fatal(e)
	}
	called := false
	e = s.Finish(owner, func() error { called = true; return nil })
	if !errors.Is(e, ErrControlConflict) || called {
		t.Fatalf("accepted cancel bypassed by receipt %v %v", called, e)
	}
	// Duplicate actions are idempotent even when the first response was lost.
	v2, e := s.Command("", "cancel", gen, now)
	if e != nil || v2.Generation != v.Generation {
		t.Fatalf("duplicate changed state %+v %v", v2, e)
	}
	v, e = s.Command("", "resume", v.Generation, now)
	if e != nil || !v.Allows(task) {
		t.Fatal(e)
	}
	if e = s.Finish(owner, func() error { return nil }); e != nil {
		t.Fatal(e)
	}
	v, _ = s.Snapshot()
	if _, e = s.Command("", "resume", v.Generation, now); !errors.Is(e, ErrControlTerminal) {
		t.Fatalf("completed resumed: %v", e)
	}
}
func TestControlPerFileGateFailureAndAuthentication(t *testing.T) {
	s, owner, task, now := controlFixture(t)
	v, _ := s.Snapshot()
	v, e := s.Command(task, "pause", v.Generation, now)
	if e != nil {
		t.Fatal(e)
	}
	if v.Allows(task) || v.CanComplete() {
		t.Fatal("file pause bypassed")
	}
	for id := range v.Tasks {
		if id != task && !v.Allows(id) {
			t.Fatal("file pause leaked to sibling")
		}
	}
	if e = s.Mark(owner, task, "failed", "retry_budget_exhausted"); e != nil {
		t.Fatal(e)
	}
	v, _ = s.Snapshot()
	v, e = s.Command(task, "resume", v.Generation, now)
	if e != nil || !v.Allows(task) {
		t.Fatalf("failed not explicitly resumable %+v %v", v, e)
	}
	data, e := os.ReadFile(filepath.Join(s.root, "control.json"))
	if e != nil {
		t.Fatal(e)
	}
	data[len(data)/2] ^= 1
	if e = os.WriteFile(filepath.Join(s.root, "control.json"), data, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Snapshot(); e == nil {
		t.Fatal("tampered control accepted")
	}
}
