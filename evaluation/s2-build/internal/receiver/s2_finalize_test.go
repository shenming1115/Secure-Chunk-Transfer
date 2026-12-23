package receiver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
)

func TestAsyncFinalizeIsOffByDefault(t *testing.T) {
	m, _ := testManifest(t, []byte("abcdefghijklmnopqrstuvwxyz"), 8)
	store, err := NewStoreWithOptions(filepath.Join(t.TempDir(), "out.bin"), []byte(testSecret), StoreOptions{LedgerPath: filepath.Join(t.TempDir(), "ledger.json")}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if store.asyncFinalize {
		t.Fatal("single-receiver store finalizes asynchronously without opting in")
	}
}

// With the S2 opt-in, the last v2 upload (through the HTTP handler, as Agents
// send it) returns before the whole-file hash, /status reports a signed
// "finalizing" lifecycle, and FinalFileVerified is reported only after the
// background hash and post-publication check succeed.
func TestAsyncFinalizeSingleReceiverV2(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 64)
	m, data := testManifest(t, data, 128)
	dir := t.TempDir()
	outPath := filepath.Join(dir, "out.bin")
	store, err := NewStoreWithOptions(outPath, []byte(testSecret), StoreOptions{LedgerPath: filepath.Join(dir, "ledger.json"), AsyncFinalize: true}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	release := make(chan struct{})
	store.finalizeHook = func(stage string) {
		if stage == "staging_hash" {
			<-release
		}
	}

	last := len(m.Chunks) - 1
	for i := 0; i < last; i++ {
		if resp := store.VerifyAndWrite(uploadFromManifest(m, data, i)); resp.Status != protocol.ResultAccepted {
			t.Fatalf("chunk %d response = %+v", i, resp)
		}
	}
	body, contentType := multipartUpload(t, uploadFromManifest(m, data, last))
	req := httptest.NewRequest(http.MethodPost, "/upload-chunk", body)
	req.Header.Set("Content-Type", contentType)
	rec := httptest.NewRecorder()
	store.Handler().ServeHTTP(rec, req)
	var resp UploadResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &resp) != nil || resp.Status != protocol.ResultAccepted {
		t.Fatalf("last upload = %d %s", rec.Code, rec.Body.String())
	}
	if resp.FinalFileVerified {
		t.Fatal("last upload reported a verified file before the background hash ran")
	}

	status, ok := store.SessionStatus(m.SessionID)
	if !ok || status.Lifecycle != lifecycleFinalizing || status.FinalFileVerified {
		t.Fatalf("status while hashing = %+v ok=%t", status, ok)
	}
	close(release)

	deadline := time.Now().Add(10 * time.Second)
	for !status.FinalFileVerified && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		status, _ = store.SessionStatus(m.SessionID)
	}
	if !status.FinalFileVerified || status.ActualFinalFileHash != m.FinalFileHash || status.Lifecycle != "completed" {
		t.Fatalf("final status = %+v", status)
	}
	got, err := os.ReadFile(outPath)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("published file differs from source (err=%v)", err)
	}
}

// While the whole-file hash runs, /status and duplicate uploads do not wait for
// it: both return within a bound far below the Coordinator's 5 s status timeout
// and the 2 s lease.
func TestAsyncFinalizeStatusStaysBoundedWhileHashing(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 64)
	m, data := testManifest(t, data, 128)
	dir := t.TempDir()
	store, err := NewStoreWithOptions(filepath.Join(dir, "out.bin"), []byte(testSecret), StoreOptions{LedgerPath: filepath.Join(dir, "ledger.json"), AsyncFinalize: true}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	hashing := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	store.finalizeHook = func(stage string) {
		if stage == "staging_hash" {
			close(hashing)
			<-release
		}
	}
	for i := range m.Chunks {
		if resp := store.VerifyAndWrite(uploadFromManifest(m, data, i)); resp.Status != protocol.ResultAccepted {
			t.Fatalf("chunk %d response = %+v", i, resp)
		}
	}
	<-hashing
	const bound = 250 * time.Millisecond
	for i := 0; i < 20; i++ {
		started := time.Now()
		status, _ := store.SessionStatus(m.SessionID)
		if elapsed := time.Since(started); elapsed > bound || status.Lifecycle != lifecycleFinalizing || status.FinalFileVerified {
			t.Fatalf("status during hashing took %s: %+v", elapsed, status)
		}
		started = time.Now()
		resp := store.VerifyAndWrite(uploadFromManifest(m, data, i%len(m.Chunks)))
		if elapsed := time.Since(started); elapsed > bound || resp.Status != protocol.ResultAccepted || resp.FinalFileVerified {
			t.Fatalf("duplicate upload during hashing took %s: %+v", elapsed, resp)
		}
	}
}

// Review B5: when the ledger write after the post-publication hash fails,
// the verified mark is withdrawn before Store.mu is released; /status never
// reports FinalFileVerified for that attempt.
func TestAsyncFinalizeLedgerFailureNeverReportsVerified(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 64)
	m, data := testManifest(t, data, 128)
	dir := t.TempDir()
	store, err := NewStoreWithOptions(filepath.Join(dir, "out.bin"), []byte(testSecret), StoreOptions{LedgerPath: filepath.Join(dir, "ledger.json"), AsyncFinalize: true}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.mu.Lock()
	store.finalizeRunning = true // keep the background job out; finalizeOnce runs here
	store.mu.Unlock()
	for i := range m.Chunks {
		if resp := store.VerifyAndWrite(uploadFromManifest(m, data, i)); resp.Status != protocol.ResultAccepted {
			t.Fatalf("chunk %d response = %+v", i, resp)
		}
	}
	store.mu.Lock()
	store.ledgerWrite = func(string, receiverLedger) error { return os.ErrPermission }
	store.mu.Unlock()
	if err := store.finalizeOnce(m.SessionID, m); err == nil {
		t.Fatal("finalizeOnce succeeded although the ledger write failed")
	}
	store.mu.Lock()
	verified, identity := store.finalVerified[m.SessionID], store.verifiedIdentity
	store.mu.Unlock()
	if verified || identity != nil {
		t.Fatalf("after a failed ledger write: finalVerified=%t identity=%v", verified, identity)
	}
	if status, _ := store.SessionStatus(m.SessionID); status.FinalFileVerified {
		t.Fatalf("status reports a verified file: %+v", status)
	}
}

// Review B5: while the whole-file hash reads the output outside Store.mu, a
// streaming upload of an already completed chunk (same or different bytes)
// never writes to the output.
func TestAsyncFinalizeStreamingDuplicateNeverWritesWhileHashing(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 64)
	m, data := testManifest(t, data, 128)
	dir := t.TempDir()
	outPath := filepath.Join(dir, "out.bin")
	store, err := NewStoreWithOptions(outPath, []byte(testSecret), StoreOptions{LedgerPath: filepath.Join(dir, "ledger.json"), AsyncFinalize: true}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	hashing := make(chan struct{})
	release := make(chan struct{})
	store.finalizeHook = func(stage string) {
		if stage == "staging_hash" {
			close(hashing)
			<-release
		}
	}
	for i := range m.Chunks {
		if resp := store.VerifyAndWrite(uploadFromManifest(m, data, i)); resp.Status != protocol.ResultAccepted {
			t.Fatalf("chunk %d response = %+v", i, resp)
		}
	}
	<-hashing
	before, err := os.ReadFile(store.partialPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := range m.Chunks {
		req := uploadFromManifest(m, data, i)
		if resp := store.VerifyAndWriteStream(req, bytes.NewReader(req.Data)); resp.Status != protocol.ResultAccepted {
			t.Fatalf("duplicate stream %d = %+v", i, resp)
		}
		tampered := uploadFromManifest(m, data, i)
		if resp := store.VerifyAndWriteStream(tampered, bytes.NewReader(bytes.Repeat([]byte("X"), len(tampered.Data)))); resp.Status == protocol.ResultAccepted {
			t.Fatalf("tampered duplicate stream %d accepted", i)
		}
	}
	after, err := os.ReadFile(store.partialPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("the output changed while the whole-file hash was reading it")
	}
	close(release)
	deadline := time.Now().Add(10 * time.Second)
	status, _ := store.SessionStatus(m.SessionID)
	for !status.FinalFileVerified && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		status, _ = store.SessionStatus(m.SessionID)
	}
	if !status.FinalFileVerified {
		t.Fatalf("final status = %+v", status)
	}
	if got, _ := os.ReadFile(outPath); !bytes.Equal(got, data) {
		t.Fatal("published file differs from source")
	}
}

// A staging file that no longer matches the manifest is never reported as
// verified; the session leaves "finalizing" with a final error, so a polling
// Coordinator stops and fails closed.
func TestAsyncFinalizeHashMismatchFailsClosed(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 64)
	m, data := testManifest(t, data, 128)
	dir := t.TempDir()
	store, err := NewStoreWithOptions(filepath.Join(dir, "out.bin"), []byte(testSecret), StoreOptions{LedgerPath: filepath.Join(dir, "ledger.json"), AsyncFinalize: true}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.finalizeHook = func(stage string) {
		if stage == "staging_hash" {
			if _, err := store.out.WriteAt([]byte("X"), 0); err != nil {
				t.Error(err)
			}
		}
	}
	for i := range m.Chunks {
		if resp := store.VerifyAndWrite(uploadFromManifest(m, data, i)); resp.Status != protocol.ResultAccepted {
			t.Fatalf("chunk %d response = %+v", i, resp)
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	status, _ := store.SessionStatus(m.SessionID)
	for status.Lifecycle == lifecycleFinalizing && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		status, _ = store.SessionStatus(m.SessionID)
	}
	if status.FinalFileVerified || status.Lifecycle == lifecycleFinalizing || status.FinalFileError == "" {
		t.Fatalf("mismatched file status = %+v", status)
	}
	for i := 0; i < 3; i++ {
		time.Sleep(20 * time.Millisecond)
		if again, _ := store.SessionStatus(m.SessionID); again.FinalFileVerified || again.Lifecycle == lifecycleFinalizing {
			t.Fatalf("mismatch was retried or cleared: %+v", again)
		}
	}
}
