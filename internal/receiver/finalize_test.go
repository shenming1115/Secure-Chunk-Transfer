package receiver

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
)

// statusBound is far above an in-memory status answer and below the Coordinator's
// 5-second status timeout.
const statusBound = 2 * time.Second

func waitFinalStatus(t *testing.T, store *Store, sessionID string) SessionStatus {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		status, ok := store.SessionStatus(sessionID)
		if !ok {
			t.Fatal("unknown session")
		}
		if status.Lifecycle != lifecycleFinalizing {
			return status
		}
		if time.Now().After(deadline) {
			t.Fatalf("finalization did not finish: %+v", status)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func timedStatus(t *testing.T, store *Store, sessionID string) SessionStatus {
	t.Helper()
	started := time.Now()
	status, ok := store.SessionStatus(sessionID)
	if !ok {
		t.Fatal("unknown session")
	}
	if elapsed := time.Since(started); elapsed > statusBound {
		t.Fatalf("status took %s during finalization", elapsed)
	}
	return status
}

// finalizeGate blocks background finalization at one named stage.
type finalizeGate struct {
	stage   string
	reached chan struct{}
	release chan struct{}
}

func newFinalizeGate(store *Store, stage string, action func()) *finalizeGate {
	gate := &finalizeGate{stage: stage, reached: make(chan struct{}), release: make(chan struct{})}
	store.finalizeHook = func(current string) {
		if current != stage {
			return
		}
		if action != nil {
			action()
		}
		close(gate.reached)
		<-gate.release
	}
	return gate
}

func (g *finalizeGate) wait(t *testing.T) {
	t.Helper()
	select {
	case <-g.reached:
	case <-time.After(time.Minute):
		t.Fatalf("finalization did not reach %s", g.stage)
	}
}

func openFinalizeStore(t *testing.T, chunks int) (*Store, ledgerBudgetFixture, string) {
	t.Helper()
	f := ledgerBudgetEncryptedFixture(t, chunks, manifest.VerificationMerkleRoot, false)
	out := filepath.Join(t.TempDir(), "output")
	store, err := NewStoreWithOptions(out, []byte(testSecret), f.options, f.m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if !store.asyncFinalize {
		t.Fatal("multi-receiver fixture did not select asynchronous finalization")
	}
	return store, f, out
}

func uploadAll(t *testing.T, store *Store, f ledgerBudgetFixture) UploadResponse {
	t.Helper()
	var last UploadResponse
	for index, req := range f.requests {
		last = store.VerifyAndWrite(req)
		if last.Status != protocol.ResultAccepted {
			t.Fatalf("chunk %d refused: %s", index, last.Reason)
		}
	}
	return last
}

func TestLastUploadReturnsBeforeFinalizationAndStatusStaysBounded(t *testing.T) {
	store, f, out := openFinalizeStore(t, 16)
	gate := newFinalizeGate(store, "staging_hash", nil)
	last := uploadAll(t, store, f)
	if last.FinalFileVerified || last.Receipt == nil || last.Receipt.FinalFileVerified {
		t.Fatal("last upload claimed final verification before finalization ran")
	}
	gate.wait(t)
	status := timedStatus(t, store, f.m.SessionID)
	if status.Lifecycle != lifecycleFinalizing || status.FinalFileVerified || status.CompletedChunks != f.m.TotalChunks {
		t.Fatalf("status during finalization: %+v", status)
	}
	if !transfercrypto.VerifyStatusSignature([]byte(testSecret), status.AuthFields(), status.Signature) {
		t.Fatal("finalizing status is not authenticated")
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatalf("output visible before its whole-file hash: %v", err)
	}
	started := time.Now()
	retry := f.requests[len(f.requests)-1]
	retry.Attempt = 1
	if response := store.VerifyAndWrite(retry); response.Status != protocol.ResultAccepted || response.FinalFileVerified {
		t.Fatalf("duplicate during finalization: %+v", response)
	}
	if elapsed := time.Since(started); elapsed > statusBound {
		t.Fatalf("duplicate upload took %s during finalization", elapsed)
	}
	close(gate.release)
	status = waitFinalStatus(t, store, f.m.SessionID)
	if !status.FinalFileVerified || status.Lifecycle != "completed" || status.ActualFinalFileHash != f.m.FinalFileHash || status.FinalFileError != "" {
		t.Fatalf("finalization outcome: %+v", status)
	}
}

func TestVerifiedRequiresFreshHashAfterPublication(t *testing.T) {
	store, f, out := openFinalizeStore(t, 16)
	gate := newFinalizeGate(store, "post_publish_hash", nil)
	uploadAll(t, store, f)
	gate.wait(t)
	if _, err := os.Lstat(out); err != nil {
		t.Fatalf("file was not published: %v", err)
	}
	if status := timedStatus(t, store, f.m.SessionID); status.FinalFileVerified || status.Lifecycle != lifecycleFinalizing {
		t.Fatalf("verified without a post-publication hash: %+v", status)
	}
	close(gate.release)
	if status := waitFinalStatus(t, store, f.m.SessionID); !status.FinalFileVerified {
		t.Fatalf("fresh hash did not verify: %+v", status)
	}
}

func TestChangeBeforeFreshHashIsNeverVerified(t *testing.T) {
	store, f, out := openFinalizeStore(t, 16)
	gate := newFinalizeGate(store, "post_publish_hash", func() {
		corrupted := append([]byte(nil), f.data...)
		corrupted[0] ^= 0xff
		if err := os.WriteFile(out, corrupted, 0o600); err != nil {
			t.Error(err)
		}
	})
	uploadAll(t, store, f)
	gate.wait(t)
	close(gate.release)
	status := waitFinalStatus(t, store, f.m.SessionID)
	if status.FinalFileVerified || status.Lifecycle != "superseded" || status.FinalFileError == "" {
		t.Fatalf("changed file reached verification: %+v", status)
	}
}

func TestStagingHashMismatchIsReportedAndNotRetried(t *testing.T) {
	store, f, out := openFinalizeStore(t, 16)
	gate := newFinalizeGate(store, "staging_hash", func() {
		if _, err := store.out.WriteAt([]byte{f.data[0] ^ 0xff}, 0); err != nil {
			t.Error(err)
		}
	})
	uploadAll(t, store, f)
	gate.wait(t)
	close(gate.release)
	status := waitFinalStatus(t, store, f.m.SessionID)
	if status.FinalFileVerified || status.FinalFileError == "" || status.Lifecycle == lifecycleFinalizing {
		t.Fatalf("mismatch was not reported: %+v", status)
	}
	if status = timedStatus(t, store, f.m.SessionID); status.Lifecycle == lifecycleFinalizing {
		t.Fatal("a hash mismatch restarted finalization")
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatalf("corrupt staging file was published: %v", err)
	}
}

func TestPublishedStatusComparesIdentityAndRecheckFindsPreservedIdentity(t *testing.T) {
	t.Run("identity", func(t *testing.T) {
		store, f, out := openFinalizeStore(t, 16)
		uploadAll(t, store, f)
		if status := waitFinalStatus(t, store, f.m.SessionID); !status.FinalFileVerified {
			t.Fatalf("not verified: %+v", status)
		}
		if err := os.WriteFile(out, append(append([]byte(nil), f.data...), 0), 0o600); err != nil {
			t.Fatal(err)
		}
		if status := timedStatus(t, store, f.m.SessionID); status.FinalFileVerified || status.Lifecycle != "superseded" {
			t.Fatalf("identity change was not noticed by status: %+v", status)
		}
	})
	t.Run("preserved identity", func(t *testing.T) {
		store, f, out := openFinalizeStore(t, 16)
		store.finalRecheckInterval = 20 * time.Millisecond
		uploadAll(t, store, f)
		if status := waitFinalStatus(t, store, f.m.SessionID); !status.FinalFileVerified {
			t.Fatalf("not verified: %+v", status)
		}
		info, err := os.Stat(out)
		if err != nil {
			t.Fatal(err)
		}
		corrupted := append([]byte(nil), f.data...)
		corrupted[0] ^= 0xff
		if err := os.WriteFile(out, corrupted, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(out, info.ModTime(), info.ModTime()); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(time.Minute)
		for {
			status := timedStatus(t, store, f.m.SessionID)
			if status.Lifecycle == "superseded" && !status.FinalFileVerified {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("background recheck did not find the change: %+v", status)
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
}

func TestRestartDuringFinalizationStillRequiresFreshHash(t *testing.T) {
	store, f, out := openFinalizeStore(t, 16)
	gate := newFinalizeGate(store, "staging_hash", nil)
	uploadAll(t, store, f)
	gate.wait(t)
	closed := make(chan error, 1)
	go func() { closed <- store.Close() }()
	close(gate.release)
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Minute):
		t.Fatal("Close did not stop background finalization")
	}
	reopened, err := NewStoreWithOptions(out, []byte(testSecret), f.options, f.m)
	if err != nil {
		t.Fatalf("restart during finalization: %v", err)
	}
	defer reopened.Close()
	gate = newFinalizeGate(reopened, "post_publish_hash", nil)
	timedStatus(t, reopened, f.m.SessionID)
	gate.wait(t)
	if status := timedStatus(t, reopened, f.m.SessionID); status.FinalFileVerified {
		t.Fatalf("restart reported verified without a fresh hash: %+v", status)
	}
	close(gate.release)
	if status := waitFinalStatus(t, reopened, f.m.SessionID); !status.FinalFileVerified || status.CompletedChunks != f.m.TotalChunks {
		t.Fatalf("restart did not finish finalization: %+v", status)
	}
}

func TestAsyncFinalizeSelection(t *testing.T) {
	base := manifest.Manifest{FormatVersion: manifest.FormatVersion3, Recipients: []string{"r1", "r2"}}
	single := base
	single.Recipients = []string{"r1"}
	coded := base
	coded.StorageProfile = manifest.StorageProfileErasureCoded
	legacy := base
	legacy.FormatVersion = 2
	for m, want := range map[*manifest.Manifest]bool{&base: true, &single: false, &coded: false, &legacy: false} {
		if got := usesAsyncFinalize([]*manifest.Manifest{m}, StoreOptions{}); got != want {
			t.Fatalf("selection for %+v = %t", m, got)
		}
	}
}
