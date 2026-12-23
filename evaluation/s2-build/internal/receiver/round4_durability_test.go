package receiver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/sender"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

var round4DurabilityModes = []string{"v2", "v2-stream", "v3", "v3-encrypted-stream", "v4"}

type round4DurabilityFixture struct {
	store    *Store
	manifest *manifest.Manifest
	data     []byte
	requests []UploadRequest
	options  StoreOptions
	stream   bool
}

func round4ReceiverFixture(t *testing.T, mode string) round4DurabilityFixture {
	t.Helper()
	if mode == "v4" {
		store, m, data, requests := erasureRetryFixture(t)
		return round4DurabilityFixture{store: store, manifest: m, data: data, requests: requests, options: StoreOptions{DataKey: bytes.Repeat([]byte{3}, transfercrypto.DataKeySize)}}
	}
	data := []byte("0123456789abcdef")
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	if err := os.WriteFile(source, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var m *manifest.Manifest
	var err error
	var options StoreOptions
	if strings.HasPrefix(mode, "v2") {
		m, err = manifest.GenerateFromFile(context.Background(), source, 8, "round4-durability", []byte(testSecret))
	} else {
		if strings.Contains(mode, "encrypted") {
			// Reuse the fixed local unit-test key pattern; no external credentials.
			options.DataKey = bytes.Repeat([]byte{3}, transfercrypto.DataKeySize)
		}
		m, err = manifest.GenerateV3(context.Background(), source, 8, "round4-durability", "1", "hmac-default", []byte(testSecret), manifest.GenerateOptions{VerificationMode: manifest.VerificationFullList, DataKey: options.DataKey})
	}
	if err != nil {
		t.Fatal(err)
	}
	requests := make([]UploadRequest, len(m.Chunks))
	if m.FormatVersion == 2 {
		for i := range requests {
			requests[i] = uploadFromManifest(m, data, i)
		}
	} else {
		server, err := sender.NewSecureServer(source, m, options.DataKey)
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		for i := range requests {
			w := httptest.NewRecorder()
			server.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/chunk?chunk_index="+strconv.Itoa(i), nil))
			if w.Code != http.StatusOK {
				t.Fatalf("source chunk %d: %s", i, w.Body.String())
			}
			encoded, err := base64.RawURLEncoding.DecodeString(w.Header().Get(protocol.ChunkMetadataHeader))
			if err != nil {
				t.Fatal(err)
			}
			var chunk protocol.Chunk
			if err := json.Unmarshal(encoded, &chunk); err != nil {
				t.Fatal(err)
			}
			req := UploadRequest{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ChunkIndex: i, Attempt: 1, AgentID: "test-agent", AssignedAgent: "test-agent", Offset: chunk.Offset, Size: chunk.Size, BLAKE3Hash: chunk.BLAKE3Hash, Nonce: chunk.Nonce, HMACSignature: chunk.HMACSignature, PlaintextSize: chunk.PlaintextSize, PlaintextHash: chunk.PlaintextHash, PayloadHash: chunk.PayloadHash, AEADNonce: chunk.AEADNonce, MerkleProof: chunk.MerkleProof, Data: append([]byte(nil), w.Body.Bytes()...)}
			req.AssignmentSignature = signTestAssignment(req)
			requests[i] = req
		}
	}
	store, err := NewStoreWithOptions(filepath.Join(dir, "output"), []byte(testSecret), options, m)
	if err != nil {
		t.Fatal(err)
	}
	return round4DurabilityFixture{store: store, manifest: m, data: data, requests: requests, options: options, stream: strings.Contains(mode, "stream")}
}

func (f round4DurabilityFixture) upload(req UploadRequest) UploadResponse {
	if f.stream {
		return f.store.VerifyAndWriteStream(req, bytes.NewReader(req.Data))
	}
	return f.store.VerifyAndWrite(req)
}

func round4ReadLedger(t *testing.T, path string) receiverLedger {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ledger receiverLedger
	if err := json.Unmarshal(data, &ledger); err != nil {
		t.Fatal(err)
	}
	return ledger
}

// Drop process-local state without Close's ledger commit. Reopening must rely
// exclusively on the durable evidence established before an accepted receipt.
func round4CrashReceiver(t *testing.T, store *Store) {
	t.Helper()
	store.mu.Lock()
	defer store.mu.Unlock()
	store.closed = true
	if err := store.out.Close(); err != nil {
		t.Fatal(err)
	}
	if store.writer != nil {
		if err := store.writer.Close(); err != nil {
			t.Fatal(err)
		}
		store.writer = nil
	}
}

func TestRound4ReceiverSingleDurableCommitAndCrashRestore(t *testing.T) {
	for _, mode := range round4DurabilityModes {
		t.Run(mode, func(t *testing.T) {
			f := round4ReceiverFixture(t, mode)
			defer f.store.Close()
			commits, syncs := 0, 0
			f.store.outputSync = func(file *os.File) error {
				syncs++
				return file.Sync()
			}
			f.store.ledgerWrite = func(path string, ledger receiverLedger) error {
				commits++
				if syncs == 0 {
					t.Fatal("ledger reached before staging sync")
				}
				if ledger.Sessions[f.manifest.SessionID].FinalVerified && (f.store.staged || f.store.publishPending) {
					t.Fatal("final ledger preceded publication durability")
				}
				return storageutil.WriteJSON(path, ".receiver-ledger-*", ledger)
			}
			for i, req := range f.requests {
				beforeCommits, beforeSyncs := commits, syncs
				response := f.upload(req)
				if response.Status != protocol.ResultAccepted || response.Receipt == nil {
					t.Fatalf("chunk %d: %+v", i, response)
				}
				if commits-beforeCommits != 1 {
					t.Fatalf("chunk %d committed ledger %d times, want one receipt boundary", i, commits-beforeCommits)
				}
				wantSyncs := 1
				if f.manifest.FormatVersion == 3 && i == len(f.requests)-1 {
					// The final truncate has its own mandatory publication sync.
					wantSyncs = 2
				}
				if syncs-beforeSyncs != wantSyncs {
					t.Fatalf("chunk %d synchronized output %d times, want %d", i, syncs-beforeSyncs, wantSyncs)
				}
				saved := round4ReadLedger(t, f.store.ledgerPath).Sessions[f.manifest.SessionID]
				if len(saved.Completed) != i+1 || len(saved.UsedNonces) != i+1 || saved.FinalVerified != response.FinalFileVerified {
					t.Fatalf("receipt preceded matching durable evidence: %+v", saved)
				}
			}
			round4CrashReceiver(t, f.store)
			restored, err := NewStoreWithOptions(f.store.outPath, []byte(testSecret), f.options, f.manifest)
			if err != nil {
				t.Fatal(err)
			}
			defer restored.Close()
			status, _ := restored.SessionStatus(f.manifest.SessionID)
			published, err := os.ReadFile(restored.outPath)
			if err != nil || !bytes.Equal(published, f.data) || !status.FinalFileVerified || status.ActualFinalFileHash != f.manifest.FinalFileHash {
				t.Fatalf("accepted final evidence did not survive crash: %+v bytes=%q err=%v", status, published, err)
			}
		})
	}
}

func TestRound4ReceiverLedgerFailureAlwaysRetriesCommit(t *testing.T) {
	for _, mode := range round4DurabilityModes {
		for _, final := range []bool{false, true} {
			t.Run(mode+"/final="+strconv.FormatBool(final), func(t *testing.T) {
				f := round4ReceiverFixture(t, mode)
				defer f.store.Close()
				index := 0
				if final {
					index = len(f.requests) - 1
					for _, req := range f.requests[:index] {
						if response := f.upload(req); response.Status != protocol.ResultAccepted {
							t.Fatalf("prerequisite delivery: %+v", response)
						}
					}
				}
				fail := true
				commits, syncs := 0, 0
				f.store.outputSync = func(file *os.File) error {
					syncs++
					return file.Sync()
				}
				f.store.ledgerWrite = func(path string, ledger receiverLedger) error {
					commits++
					if fail {
						return errors.New("injected ledger durability failure")
					}
					return storageutil.WriteJSON(path, ".receiver-ledger-*", ledger)
				}
				req := f.requests[index]
				for attempt := 0; attempt < 2; attempt++ {
					response := f.upload(req)
					if response.Status != protocol.ResultRejected || response.Reason != string(protocol.RejectWriteFailed) || response.FinalFileVerified || response.Receipt == nil || response.Receipt.FinalFileVerified {
						t.Fatalf("ledger failure advertised accepted/durable completion: %+v", response)
					}
					if commits != attempt+1 {
						t.Fatalf("failed commit cached as durable: commits=%d", commits)
					}
				}
				if len(f.store.completed[f.manifest.SessionID]) != index+1 || len(f.store.usedNonce[f.manifest.SessionID]) != index+1 {
					t.Fatal("ledger failure lost verified retry evidence or nonce reservation")
				}
				fail = false
				beforeSyncs := syncs
				response := f.upload(req)
				if response.Status != protocol.ResultAccepted || commits != 3 || response.FinalFileVerified != final {
					t.Fatalf("ledger recovery: %+v commits=%d", response, commits)
				}
				if !final && syncs == beforeSyncs {
					t.Fatal("duplicate ledger retry bypassed fresh staging sync")
				}
				saved := round4ReadLedger(t, f.store.ledgerPath).Sessions[f.manifest.SessionID]
				if len(saved.Completed) != index+1 || saved.FinalVerified != final {
					t.Fatalf("accepted retry lacks durable ledger: %+v", saved)
				}
			})
		}
	}
}

func TestRound4ReceiverV3SyncFailureKeepsCompletionUnadvertised(t *testing.T) {
	for _, mode := range []string{"v3", "v3-encrypted-stream"} {
		t.Run(mode, func(t *testing.T) {
			f := round4ReceiverFixture(t, mode)
			defer f.store.Close()
			commits := 0
			f.store.outputSync = func(*os.File) error { return errors.New("injected staging sync failure") }
			f.store.ledgerWrite = func(path string, ledger receiverLedger) error {
				commits++
				return storageutil.WriteJSON(path, ".receiver-ledger-*", ledger)
			}
			response := f.upload(f.requests[0])
			status, _ := f.store.SessionStatus(f.manifest.SessionID)
			if response.Status != protocol.ResultRejected || response.Reason != string(protocol.RejectWriteFailed) || commits != 0 || status.CompletedChunks != 0 || len(status.VerifiedChunks) != 0 || len(f.store.usedNonce[f.manifest.SessionID]) != 0 {
				t.Fatalf("failed first Sync supplied completion evidence: response=%+v status=%+v commits=%d", response, status, commits)
			}
			f.store.outputSync = nil
			if response := f.upload(f.requests[0]); response.Status != protocol.ResultAccepted || commits != 1 {
				t.Fatalf("failed Sync retry: %+v commits=%d", response, commits)
			}
		})
	}
}

func TestRound4ReceiverMalformedReceiptConcurrentWithCompletion(t *testing.T) {
	m, data := testManifest(t, bytes.Repeat([]byte("concurrent"), 16), 8)
	store, _ := testStore(t, m)
	defer store.Close()
	var workers sync.WaitGroup
	start := make(chan struct{})
	for _, invalid := range []string{"attempt", "index", "offset", "size"} {
		workers.Add(1)
		go func(invalid string) {
			defer workers.Done()
			<-start
			for i := 0; i < 100; i++ {
				req := uploadFromManifest(m, data, 0)
				switch invalid {
				case "attempt":
					req.Attempt = 0
				case "index":
					req.ChunkIndex = -1
				case "offset":
					req.Offset = -1
				case "size":
					req.Size = 0
				}
				if response := store.VerifyAndWrite(req); response.Status != protocol.ResultRejected || response.Receipt == nil {
					t.Errorf("malformed delivery: %+v", response)
				}
			}
		}(invalid)
	}
	close(start)
	for i := range m.Chunks {
		if response := store.VerifyAndWrite(uploadFromManifest(m, data, i)); response.Status != protocol.ResultAccepted {
			t.Errorf("valid concurrent delivery: %+v", response)
		}
	}
	workers.Wait()
}
