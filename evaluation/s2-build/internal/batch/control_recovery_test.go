package batch

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/natsutil"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/qos"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

func controlAssignment(t *testing.T, s *ControlStore, taskID string, index, attempt int) protocol.ChunkTask {
	t.Helper()
	for _, e := range s.plan.Entries {
		if e.TaskID == taskID {
			return protocol.ChunkTask{FileID: e.FileID, SessionID: e.SessionID, ManifestDigest: e.ManifestDigest, Attempt: attempt, AgentHint: "agent", Chunk: protocol.Chunk{Index: index}}
		}
	}
	t.Fatal("missing fixture task")
	return protocol.ChunkTask{}
}

func TestControlRestoredIntentOccupiesGlobalAndPerFileCapacity(t *testing.T) {
	s, owner, taskID, now := controlFixture(t)
	s.maxInFlight = 1
	id, admitted, err := s.ReserveTask(owner, taskID, controlAssignment(t, s, taskID, 0, 1), now)
	if err != nil || !admitted {
		t.Fatalf("initial intent: %v %v", admitted, err)
	}
	if err = s.Detach(owner); err != nil {
		t.Fatal(err)
	}
	owner, v, err := s.Attach(now.Add(time.Second))
	if err != nil || v.InFlight("") != 1 || v.AgentInFlight("agent") != 1 || !v.HasOutstanding(taskID, 0) {
		t.Fatalf("restored occupancy: %+v %v", v, err)
	}
	for _, e := range s.plan.Entries {
		if _, ok, err := s.ReserveTask(owner, e.TaskID, controlAssignment(t, s, e.TaskID, 0, 2), now.Add(time.Second)); err != nil || ok {
			t.Fatalf("restored intent allowed another task: %v %v", ok, err)
		}
	}
	// Even with a larger global budget, the same file retains its own limit.
	s.maxInFlight = 2
	if _, ok, err := s.ReserveTask(owner, taskID, controlAssignment(t, s, taskID, 1, 2), now.Add(time.Second)); err != nil || ok {
		t.Fatalf("restored intent bypassed file budget: %v %v", ok, err)
	}
	if err = s.Release(owner, id, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.ReserveTask(owner, taskID, controlAssignment(t, s, taskID, 0, 2), now.Add(2*time.Second)); err != nil || !ok {
		t.Fatalf("acknowledged intent did not free capacity: %v %v", ok, err)
	}
}

func TestControlGlobalReservationAdmissionIsAtomic(t *testing.T) {
	s, owner, _, now := controlFixture(t)
	s.maxInFlight = 1
	var wg sync.WaitGroup
	results := make(chan bool, len(s.plan.Entries))
	errors := make(chan error, len(s.plan.Entries))
	for _, entry := range s.plan.Entries {
		task := controlAssignment(t, s, entry.TaskID, 0, 1)
		wg.Add(1)
		go func(id string, task protocol.ChunkTask) {
			defer wg.Done()
			_, admitted, err := s.ReserveTask(owner, id, task, now)
			results <- admitted
			errors <- err
		}(entry.TaskID, task)
	}
	wg.Wait()
	close(results)
	close(errors)
	count := 0
	for ok := range results {
		if ok {
			count++
		}
	}
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	v, err := s.Snapshot()
	if err != nil || count != 1 || v.InFlight("") != 1 {
		t.Fatalf("non-atomic global admission: accepted=%d occupancy=%d error=%v", count, v.InFlight(""), err)
	}
	ctl, err := qos.New(qos.Config{})
	if err != nil || ctl.Snapshot().Maximum != 0 || ctl.Snapshot().Window != int(^uint(0)>>1) {
		t.Fatalf("empty QoS config did not retain unlimited semantics: %v", err)
	}
}

func TestControlSnapshotDoesNotCompeteWithMutationLock(t *testing.T) {
	s, _, _, _ := controlFixture(t)
	before, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := s.transaction(func(v *ControlState) error {
			close(entered)
			<-release
			v.Batch.Desired = "paused"
			return settleControl(v)
		})
		done <- err
	}()
	<-entered
	defer func() {
		close(release)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	readDone := make(chan error, 1)
	go func() {
		v, err := s.Snapshot()
		if err == nil && (v.Generation != before.Generation || v.Batch.Phase != "running") {
			err = errors.New("snapshot exposed uncommitted mutation")
		}
		readDone <- err
	}()
	select {
	case err := <-readDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("authenticated snapshot waited on a mutation lock")
	}
}

func TestControlCompletedFileReopensOnlyDuringExplicitBatchRecovery(t *testing.T) {
	s, owner, id, now := controlFixture(t)
	if err := s.CompleteTask(owner, id); err != nil {
		t.Fatal(err)
	}
	v, _ := s.Snapshot()
	if _, err := s.Command(id, "resume", v.Generation, now); !errors.Is(err, ErrControlTerminal) {
		t.Fatalf("browser reopened completed file: %v", err)
	}
	v, err := s.Command("", "pause", v.Generation, now)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ReopenTaskForRecovery(owner, id); !errors.Is(err, ErrControlConflict) {
		t.Fatalf("paused batch reopened completed file: %v", err)
	}
	if _, err = s.Command("", "resume", v.Generation, now); err != nil {
		t.Fatal(err)
	}
	if err = s.ReopenTaskForRecovery(owner, id); err != nil {
		t.Fatal(err)
	}
	v, _ = s.Snapshot()
	if !v.Allows(id) {
		t.Fatal("explicit recovery did not reopen missing file")
	}
	if err = s.Finish(owner, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err = s.ReopenTaskForRecovery(owner, id); !errors.Is(err, ErrControlConflict) {
		t.Fatalf("completed batch reopened: %v", err)
	}
}

func TestControlCompletedBatchResumeFreshVerificationWithoutAssignments(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "abcdefgh"})
	entry := f.plan.Entries[0]
	m, err := LoadFile(f.state, entry, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(f.dest, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(f.dest, entry.RelativePath)
	if err = os.WriteFile(target, []byte("abcdefgh"), 0600); err != nil {
		t.Fatal(err)
	}
	h, err := NewIncrementalHandler(IncrementalHandlerOptions{
		Plan: f.plan, Entry: entry, Manifest: m, DestinationRoot: f.dest, ReceiverID: "local-receiver", Secret: f.secret,
		Handler: http.NotFoundHandler(), Status: func(string) (receiver.SessionStatus, bool) { return completedStatus(f.plan, m, f.secret), true },
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/files/"+entry.TaskID+"/", http.StripPrefix("/files/"+entry.TaskID, h))
	server := httptest.NewServer(mux)
	defer server.Close()
	tokenPath := filepath.Join(f.root, "console.token")
	token, err := LoadControlToken(tokenPath, true)
	if err != nil {
		t.Fatal(err)
	}
	control, err := OpenControl(f.state, f.plan, token)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := control.Attach(time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err = control.Finish(owner, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err = control.Detach(owner); err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	keys, err := identity.New(identity.File{Version: 1, Keys: []identity.PublicKeyRecord{{AgentID: "agent", KeyID: "key", PublicKey: base64.RawStdEncoding.EncodeToString(pub), ActivatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Status: identity.KeyActive}}})
	if err != nil {
		t.Fatal(err)
	}
	o := RunOptions{StateRoot: f.state, SenderURL: server.URL, ReceiverURL: server.URL, Client: server.Client(), Resume: true, ControlTokenFile: tokenPath,
		Security: SecurityOptions{AgentKeys: keys}, NATS: natsutil.Config{URL: "not-a-nats-url"}, SchedulerConfig: scheduler.DefaultConfig()}
	for i := 0; i < 2; i++ {
		r, err := Run(context.Background(), o, f.secret)
		if err != nil || r == nil || len(r.Files) != 1 || r.Files[0].Verification == nil {
			t.Fatalf("completed resume tried admission or lacked fresh proof: %+v %v", r, err)
		}
		if _, err = Verify(f.state, f.dest, f.secret); err != nil {
			t.Fatal(err)
		}
	}
	if err = os.WriteFile(target, []byte("corrupt!"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Run(context.Background(), o, f.secret); err == nil || !strings.Contains(err.Error(), "prepare a new incremental snapshot") {
		t.Fatalf("changed completed content did not fail explicitly: %v", err)
	}
	v, err := control.Snapshot()
	if err != nil || v.Batch.Phase != "completed" || v.InFlight("") != 0 {
		t.Fatalf("completed restart reopened transfer: %+v %v", v, err)
	}
	o.ControlTokenFile = ""
	if _, err = Run(context.Background(), o, f.secret); err == nil || !strings.Contains(err.Error(), "cannot bypass persisted pause or cancellation") {
		t.Fatalf("persisted controls were bypassed: %v", err)
	}
}
