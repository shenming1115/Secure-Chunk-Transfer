package receiver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
)

const testSecret = "dev-secret"

func TestReceiverAcceptsValidChunk(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefghijklmnopqrstuvwxyz"), 8)
	store, outPath := testStore(t, m)
	defer store.Close()

	req := uploadFromManifest(m, data, 0)
	resp := store.VerifyAndWrite(req)

	if resp.Status != protocol.ResultAccepted {
		t.Fatalf("status = %s, reason = %s", resp.Status, resp.Reason)
	}
	assertValidReceipt(t, resp.Receipt, req, protocol.ResultAccepted, "")
	assertFileRange(t, outPath, req.Offset, req.Data)
}

func TestV2StreamingCryptoTimingIsSigned(t *testing.T) {
	m, data := testManifest(t, bytes.Repeat([]byte("z"), 1<<20), 1<<18)
	store, _ := testStore(t, m)
	defer store.Close()
	for i := range m.Chunks {
		req := uploadFromManifest(m, data, i)
		if resp := store.VerifyAndWriteStream(req, bytes.NewReader(req.Data)); resp.Status != protocol.ResultAccepted {
			t.Fatalf("chunk %d: %+v", i, resp)
		}
	}
	status, ok := store.SessionStatus(m.SessionID)
	// On Windows the clock can report zero for a short hash operation. A zero
	// duration is still a collected, signed measurement, not a missing one.
	if !ok || status.Version != 5 || !status.CryptoTimingComplete || status.ChunkHashNS < 0 || status.FinalHashNS < 0 {
		t.Fatalf("missing v2 crypto measurements: %+v", status)
	}
	if !transfercrypto.VerifyStatusSignature([]byte(testSecret), status.AuthFields(), status.Signature) {
		t.Fatal("timed status signature rejected")
	}
	tampered := status.AuthFields()
	tampered.ChunkHashNS++
	if transfercrypto.VerifyStatusSignature([]byte(testSecret), tampered, status.Signature) {
		t.Fatal("status signature accepted tampered crypto timing")
	}
}

func TestReceiverVerifiesFinalReconstructedFile(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefghijklmnopqrstuvwxyz"), 8)
	store, _ := testStore(t, m)
	defer store.Close()

	var last UploadResponse
	for i := range m.Chunks {
		last = store.VerifyAndWrite(uploadFromManifest(m, data, i))
		if last.Status != protocol.ResultAccepted {
			t.Fatalf("chunk %d response = %+v", i, last)
		}
	}
	if !last.FinalFileVerified || last.FinalFileHash != m.FinalFileHash {
		t.Fatalf("final response = %+v, want verified hash %s", last, m.FinalFileHash)
	}
	status, ok := store.SessionStatus(m.SessionID)
	if !ok || !status.FinalFileVerified || status.CompletedChunks != m.TotalChunks {
		t.Fatalf("status = %+v ok=%t", status, ok)
	}
	if last.Receipt == nil || !last.Receipt.FinalFileVerified || last.Receipt.FinalFileHash != m.FinalFileHash {
		t.Fatalf("final receipt = %+v", last.Receipt)
	}
}

func TestReceiverRejectsAuthenticatedWrongFileVersion(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefghijklmnopqrstuvwxyz"), 8)
	store, _ := testStore(t, m)
	defer store.Close()

	req := uploadFromManifest(m, data, 0)
	req.FileVersion = "stale-version"
	req.HMACSignature = transfercrypto.SignChunk([]byte(testSecret), transfercrypto.ChunkAuthFields{
		FileID: req.FileID, FileVersion: req.FileVersion, SessionID: req.SessionID,
		Index: req.ChunkIndex, Offset: req.Offset, Size: req.Size, Hash: req.BLAKE3Hash, Nonce: req.Nonce,
	})
	req.AssignmentSignature = signTestAssignment(req)
	resp := store.VerifyAndWrite(req)
	if resp.Status != protocol.ResultRejected || resp.Reason != string(protocol.RejectWrongFileVersion) {
		t.Fatalf("response = %+v, want wrong file version rejection", resp)
	}
}

func TestReceiverRejectsInvalidHMAC(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefghijklmnopqrstuvwxyz"), 8)
	store, outPath := testStore(t, m)
	defer store.Close()

	req := uploadFromManifest(m, data, 0)
	req.HMACSignature = "bad-signature"
	resp := store.VerifyAndWrite(req)

	if resp.Status != protocol.ResultRejected || resp.Reason != string(protocol.RejectInvalidHMAC) {
		t.Fatalf("response = %+v, want invalid_hmac rejection", resp)
	}
	assertValidReceipt(t, resp.Receipt, req, protocol.ResultRejected, string(protocol.RejectInvalidHMAC))
	assertOutputEmpty(t, outPath)
}

func TestReceiverRejectsAgentClaimThatDoesNotMatchSignedAssignment(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefghijklmnopqrstuvwxyz"), 8)
	store, _ := testStore(t, m)
	defer store.Close()
	req := uploadFromManifest(m, data, 0)
	req.AgentID = "framing-agent"
	resp := store.VerifyAndWrite(req)
	if resp.Status != protocol.ResultRejected || resp.Reason != string(protocol.RejectInvalidHMAC) {
		t.Fatalf("response = %+v, want invalid signed assignment rejection", resp)
	}
}

func TestReceiverRejectedResponseIncludesValidReceipt(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefghijklmnopqrstuvwxyz"), 8)
	store, _ := testStore(t, m)
	defer store.Close()

	req := uploadFromManifest(m, data, 0)
	req.Data[0] ^= 0xff
	resp := store.VerifyAndWrite(req)

	if resp.Status != protocol.ResultRejected {
		t.Fatalf("status = %s, want rejected", resp.Status)
	}
	assertValidReceipt(t, resp.Receipt, req, protocol.ResultRejected, string(protocol.RejectHashMismatch))
}

func TestReceiverRejectsTamperedChunkBytes(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefghijklmnopqrstuvwxyz"), 8)
	store, outPath := testStore(t, m)
	defer store.Close()

	req := uploadFromManifest(m, data, 0)
	req.Data[0] ^= 0xff
	resp := store.VerifyAndWrite(req)

	if resp.Status != protocol.ResultRejected || resp.Reason != string(protocol.RejectHashMismatch) {
		t.Fatalf("response = %+v, want hash_mismatch rejection", resp)
	}
	assertOutputEmpty(t, outPath)
}

func TestReceiverRejectsWrongChunkSize(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefghijklmnopqrstuvwxyz"), 8)
	store, outPath := testStore(t, m)
	defer store.Close()

	req := uploadFromManifest(m, data, 0)
	req.Data = req.Data[:len(req.Data)-1]
	resp := store.VerifyAndWrite(req)

	if resp.Status != protocol.ResultRejected || resp.Reason != string(protocol.RejectWrongSize) {
		t.Fatalf("response = %+v, want wrong_chunk_size rejection", resp)
	}
	assertOutputEmpty(t, outPath)
}

func TestReceiverRejectsReplayedNonce(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefghijklmnopqrstuvwxyz"), 8)
	store, _ := testStore(t, m)
	defer store.Close()

	first := uploadFromManifest(m, data, 0)
	if resp := store.VerifyAndWrite(first); resp.Status != protocol.ResultAccepted {
		t.Fatalf("first upload response = %+v", resp)
	}

	replay := uploadFromManifest(m, data, 1)
	replay.Nonce = first.Nonce
	fields := transfercrypto.ChunkAuthFields{
		FileID:      replay.FileID,
		FileVersion: replay.FileVersion,
		SessionID:   replay.SessionID,
		Index:       replay.ChunkIndex,
		Offset:      replay.Offset,
		Size:        replay.Size,
		Hash:        replay.BLAKE3Hash,
		Nonce:       replay.Nonce,
	}
	replay.HMACSignature = transfercrypto.SignChunk([]byte(testSecret), fields)

	resp := store.VerifyAndWrite(replay)
	if resp.Status != protocol.ResultRejected || resp.Reason != string(protocol.RejectReplayNonce) {
		t.Fatalf("response = %+v, want replay_nonce rejection", resp)
	}
}

func TestReceiverValidDuplicateUploadIsIdempotent(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefghijklmnopqrstuvwxyz"), 8)
	store, outPath := testStore(t, m)
	defer store.Close()

	req := uploadFromManifest(m, data, 0)
	if resp := store.VerifyAndWrite(req); resp.Status != protocol.ResultAccepted {
		t.Fatalf("first upload response = %+v", resp)
	}
	if resp := store.VerifyAndWrite(req); resp.Status != protocol.ResultAccepted {
		t.Fatalf("duplicate upload response = %+v", resp)
	}
	assertFileRange(t, outPath, req.Offset, req.Data)
}

func TestReceiverCompletedChunkWithInvalidDataIsRejected(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefghijklmnopqrstuvwxyz"), 8)
	store, outPath := testStore(t, m)
	defer store.Close()

	req := uploadFromManifest(m, data, 0)
	if resp := store.VerifyAndWrite(req); resp.Status != protocol.ResultAccepted {
		t.Fatalf("first upload response = %+v", resp)
	}

	bad := uploadFromManifest(m, data, 0)
	bad.Data[0] ^= 0xff
	resp := store.VerifyAndWrite(bad)
	if resp.Status != protocol.ResultRejected || resp.Reason != string(protocol.RejectHashMismatch) {
		t.Fatalf("response = %+v, want hash_mismatch rejection", resp)
	}
	assertFileRange(t, outPath, req.Offset, req.Data)
}

func TestReceiverInvalidUploadDoesNotMarkChunkCompleted(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefghijklmnopqrstuvwxyz"), 8)
	store, outPath := testStore(t, m)
	defer store.Close()

	bad := uploadFromManifest(m, data, 0)
	bad.Data[0] ^= 0xff
	if resp := store.VerifyAndWrite(bad); resp.Status != protocol.ResultRejected {
		t.Fatalf("bad upload response = %+v, want rejection", resp)
	}

	good := uploadFromManifest(m, data, 0)
	if resp := store.VerifyAndWrite(good); resp.Status != protocol.ResultAccepted {
		t.Fatalf("good upload response = %+v, want accepted", resp)
	}
	assertFileRange(t, outPath, good.Offset, good.Data)
}

func TestReceiverRejectsMetadataMismatchAgainstManifest(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefghijklmnopqrstuvwxyz"), 8)
	store, outPath := testStore(t, m)
	defer store.Close()

	req := uploadFromManifest(m, data, 0)
	req.Offset = m.Chunks[1].Offset
	fields := transfercrypto.ChunkAuthFields{
		FileID:      req.FileID,
		FileVersion: req.FileVersion,
		SessionID:   req.SessionID,
		Index:       req.ChunkIndex,
		Offset:      req.Offset,
		Size:        req.Size,
		Hash:        req.BLAKE3Hash,
		Nonce:       req.Nonce,
	}
	req.HMACSignature = transfercrypto.SignChunk([]byte(testSecret), fields)

	resp := store.VerifyAndWrite(req)
	if resp.Status != protocol.ResultRejected || resp.Reason != string(protocol.RejectWrongOffset) {
		t.Fatalf("response = %+v, want wrong_chunk_offset rejection", resp)
	}
	assertOutputEmpty(t, outPath)
}

func TestReceiverWritesChunksOutOfOrderUsingWriteAt(t *testing.T) {
	source := []byte("abcdefghijklmnopqrstuvwxyz")
	m, data := testManifest(t, source, 8)
	store, outPath := testStore(t, m)
	defer store.Close()

	if resp := store.VerifyAndWrite(uploadFromManifest(m, data, 2)); resp.Status != protocol.ResultAccepted {
		t.Fatalf("chunk 2 response = %+v", resp)
	}
	if resp := store.VerifyAndWrite(uploadFromManifest(m, data, 0)); resp.Status != protocol.ResultAccepted {
		t.Fatalf("chunk 0 response = %+v", resp)
	}
	if resp := store.VerifyAndWrite(uploadFromManifest(m, data, 1)); resp.Status != protocol.ResultAccepted {
		t.Fatalf("chunk 1 response = %+v", resp)
	}
	if resp := store.VerifyAndWrite(uploadFromManifest(m, data, 3)); resp.Status != protocol.ResultAccepted {
		t.Fatalf("chunk 3 response = %+v", resp)
	}

	got, err := os.ReadFile(receiverDataPath(outPath))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(source) {
		t.Fatalf("output = %q, want %q", got, source)
	}
}

func TestReceiverConcurrentValidUploadsOfDifferentChunks(t *testing.T) {
	source := []byte("abcdefghijklmnopqrstuvwxyz")
	m, data := testManifest(t, source, 8)
	store, outPath := testStore(t, m)
	defer store.Close()

	var wg sync.WaitGroup
	errCh := make(chan string, len(m.Chunks))
	for idx := range m.Chunks {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			if resp := store.VerifyAndWrite(uploadFromManifest(m, data, index)); resp.Status != protocol.ResultAccepted {
				errCh <- "chunk " + strconv.Itoa(index) + ": " + resp.Reason
			}
		}(idx)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	got, err := os.ReadFile(receiverDataPath(outPath))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(source) {
		t.Fatalf("output = %q, want %q", got, source)
	}
}

func TestReceiverConcurrentDuplicateUploadOfSameChunkIsSafe(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefghijklmnopqrstuvwxyz"), 8)
	outPath := filepath.Join(t.TempDir(), "out.bin")
	store, err := NewStoreWithOptions(outPath, []byte(testSecret), StoreOptions{ResourceLimits: ResourceLimits{MaxConcurrentWrites: 8}}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	req := uploadFromManifest(m, data, 0)
	var wg sync.WaitGroup
	errCh := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if resp := store.VerifyAndWrite(req); resp.Status != protocol.ResultAccepted {
				errCh <- resp.Reason
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("duplicate upload rejected: %s", err)
	}
	assertFileRange(t, outPath, req.Offset, req.Data)
}

func TestReceiverHTTPUploadAcceptsMultipartChunk(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefghijklmnopqrstuvwxyz"), 8)
	store, _ := testStore(t, m)
	defer store.Close()

	reqBody, contentType := multipartUpload(t, uploadFromManifest(m, data, 0))
	req := httptest.NewRequest(http.MethodPost, "/upload-chunk", reqBody)
	req.Header.Set("Content-Type", contentType)
	rec := httptest.NewRecorder()

	store.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestReceiverHTTPUploadRejectsMalformedRequestWithJSON(t *testing.T) {
	m, _ := testManifest(t, []byte("abcdefghijklmnopqrstuvwxyz"), 8)
	store, _ := testStore(t, m)
	defer store.Close()

	req := httptest.NewRequest(http.MethodPost, "/upload-chunk", bytes.NewBufferString("not multipart"))
	req.Header.Set("Content-Type", "multipart/form-data")
	rec := httptest.NewRecorder()

	store.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if got := rec.Body.String(); !bytes.Contains([]byte(got), []byte(protocol.RejectMalformed)) {
		t.Fatalf("body = %q, want malformed_request JSON", got)
	}
}

func testManifest(t *testing.T, data []byte, chunkSize int64) (*manifest.Manifest, []byte) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "source.bin")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	m, err := manifest.GenerateFromFile(context.Background(), path, chunkSize, "session-1", []byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	return m, data
}

func testStore(t *testing.T, m *manifest.Manifest) (*Store, string) {
	t.Helper()

	outPath := filepath.Join(t.TempDir(), "out.bin")
	store, err := NewStore(outPath, []byte(testSecret), m)
	if err != nil {
		t.Fatal(err)
	}
	return store, outPath
}

func uploadFromManifest(m *manifest.Manifest, data []byte, index int) UploadRequest {
	chunk := m.Chunks[index]
	start := int(chunk.Offset)
	end := start + int(chunk.Size)

	return UploadRequest{
		FileID:              m.FileID,
		FileVersion:         m.FileVersion,
		SessionID:           m.SessionID,
		ChunkIndex:          chunk.Index,
		Attempt:             1,
		AgentID:             "test-agent",
		AssignedAgent:       "test-agent",
		Offset:              chunk.Offset,
		Size:                chunk.Size,
		BLAKE3Hash:          chunk.BLAKE3Hash,
		Nonce:               chunk.Nonce,
		HMACSignature:       chunk.HMACSignature,
		Data:                append([]byte(nil), data[start:end]...),
		AssignmentSignature: transfercrypto.SignAssignment([]byte(testSecret), transfercrypto.AssignmentAuthFields{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ChunkIndex: chunk.Index, Attempt: 1, AssignedAgent: "test-agent"}),
	}
}

func signTestAssignment(req UploadRequest) string {
	return transfercrypto.SignAssignment([]byte(testSecret), transfercrypto.AssignmentAuthFields{FileID: req.FileID, FileVersion: req.FileVersion, SessionID: req.SessionID, ChunkIndex: req.ChunkIndex, Attempt: req.Attempt, AssignedAgent: req.AssignedAgent})
}

func assertOutputEmpty(t *testing.T, path string) {
	t.Helper()

	info, err := os.Stat(receiverDataPath(path))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 {
		t.Fatalf("output size = %d, want 0", info.Size())
	}
}

func assertFileRange(t *testing.T, path string, offset int64, want []byte) {
	t.Helper()

	f, err := os.Open(receiverDataPath(path))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	got := make([]byte, len(want))
	if _, err := f.ReadAt(got, offset); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("range = %q, want %q", got, want)
	}
}

func multipartUpload(t *testing.T, req UploadRequest) (io.Reader, string) {
	t.Helper()

	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	fields := map[string]string{
		"file_id":              req.FileID,
		"file_version":         req.FileVersion,
		"session_id":           req.SessionID,
		"chunk_index":          strconv.Itoa(req.ChunkIndex),
		"attempt":              strconv.Itoa(req.Attempt),
		"agent_id":             req.AgentID,
		"assigned_agent":       req.AssignedAgent,
		"assignment_signature": req.AssignmentSignature,
		"offset":               strconv.FormatInt(req.Offset, 10),
		"size":                 strconv.FormatInt(req.Size, 10),
		"blake3_hash":          req.BLAKE3Hash,
		"nonce":                req.Nonce,
		"hmac_signature":       req.HMACSignature,
	}
	for key, value := range fields {
		if err := writer.WriteField(key, value); err != nil {
			t.Fatal(err)
		}
	}
	part, err := writer.CreateFormFile(uploadFieldChunk, "chunk.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(req.Data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	return body, writer.FormDataContentType()
}

func assertValidReceipt(t *testing.T, receipt *protocol.Receipt, req UploadRequest, status protocol.ChunkResultStatus, reason string) {
	t.Helper()

	if receipt == nil {
		t.Fatal("expected receipt")
	}
	if receipt.FileID != req.FileID ||
		receipt.FileVersion != req.FileVersion ||
		receipt.SessionID != req.SessionID ||
		receipt.ChunkIndex != req.ChunkIndex ||
		receipt.Attempt != req.Attempt ||
		receipt.AgentID != req.AgentID ||
		receipt.Status != string(status) ||
		receipt.Reason != reason ||
		receipt.Nonce != req.Nonce ||
		receipt.BLAKE3Hash != req.BLAKE3Hash {
		t.Fatalf("receipt = %+v, request = %+v", receipt, req)
	}

	fields := transfercrypto.ReceiptAuthFields{
		FileID:            receipt.FileID,
		FileVersion:       receipt.FileVersion,
		SessionID:         receipt.SessionID,
		Index:             receipt.ChunkIndex,
		Attempt:           receipt.Attempt,
		AgentID:           receipt.AgentID,
		Status:            receipt.Status,
		Reason:            receipt.Reason,
		Nonce:             receipt.Nonce,
		Hash:              receipt.BLAKE3Hash,
		FinalFileHash:     receipt.FinalFileHash,
		FinalFileVerified: receipt.FinalFileVerified,
	}
	if !transfercrypto.VerifyReceiptSignature([]byte(testSecret), fields, receipt.Signature) {
		t.Fatal("receipt signature did not verify")
	}
}

func TestReceiverRestoresVerifiedChunksAndNonceLedgerAfterRestart(t *testing.T) {
	m, data := testManifest(t, []byte("persistent receiver recovery across restart"), 8)
	dir := t.TempDir()
	outPath := filepath.Join(dir, "received.bin")
	ledgerPath := filepath.Join(dir, "receiver-ledger.json")
	store, err := NewStoreWithOptions(outPath, []byte(testSecret), StoreOptions{MaxChunkBytes: 1 << 20, LedgerPath: ledgerPath}, m)
	if err != nil {
		t.Fatal(err)
	}
	first := uploadFromManifest(m, data, 0)
	if response := store.VerifyAndWrite(first); response.Status != protocol.ResultAccepted {
		t.Fatalf("first upload: %+v", response)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	restored, err := NewStoreWithOptions(outPath, []byte(testSecret), StoreOptions{MaxChunkBytes: 1 << 20, LedgerPath: ledgerPath}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	status, ok := restored.SessionStatus(m.SessionID)
	if !ok || status.CompletedChunks != 1 {
		t.Fatalf("restored status: %+v ok=%t", status, ok)
	}
	if response := restored.VerifyAndWrite(first); response.Status != protocol.ResultAccepted {
		t.Fatalf("idempotent retry after restart: %+v", response)
	}
}

func TestReceiverRepairsTamperedPersistentOutputOnRestart(t *testing.T) {
	m, data := testManifest(t, []byte("persistent tamper detection"), 8)
	dir := t.TempDir()
	outPath := filepath.Join(dir, "received.bin")
	ledgerPath := filepath.Join(dir, "receiver-ledger.json")
	store, err := NewStoreWithOptions(outPath, []byte(testSecret), StoreOptions{LedgerPath: ledgerPath}, m)
	if err != nil {
		t.Fatal(err)
	}
	if response := store.VerifyAndWrite(uploadFromManifest(m, data, 0)); response.Status != protocol.ResultAccepted {
		t.Fatal(response.Reason)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(receiverDataPath(outPath), os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{0xff}, 0); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	restored, err := NewStoreWithOptions(outPath, []byte(testSecret), StoreOptions{LedgerPath: ledgerPath}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	status, _ := restored.SessionStatus(m.SessionID)
	if status.CompletedChunks != 0 {
		t.Fatalf("corrupt chunk remained completed: %+v", status)
	}
	request := uploadFromManifest(m, data, 0)
	request.Attempt = 2
	request.AssignmentSignature = signTestAssignment(request)
	if response := restored.VerifyAndWrite(request); response.Status != protocol.ResultAccepted {
		t.Fatalf("repair retry: %+v", response)
	}
}

func TestPeerCertificateMustMatchClaimedAgent(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "https://receiver/upload-chunk", nil)
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "agent-a"}, DNSNames: []string{"agent-a"}}}}
	if !peerCertificateMatchesAgent(request, "agent-a") {
		t.Fatal("matching peer identity rejected")
	}
	if peerCertificateMatchesAgent(request, "agent-b") {
		t.Fatal("mismatched peer identity accepted")
	}
}

func TestReceiverKeyringRejectsUnknownRevokedAndIncorrectKeys(t *testing.T) {
	m, _ := testManifest(t, []byte("key rotation manifest"), 4)
	tests := map[string]map[string][]byte{
		"unknown_or_revoked": {"replacement-key": []byte(testSecret)},
		"incorrect_key":      {m.KeyID: []byte("incorrect-secret")},
	}
	for name, keyring := range tests {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "received.bin")
			if _, err := NewStoreWithOptions(out, []byte(testSecret), StoreOptions{Keyring: keyring}, m); err == nil {
				t.Fatal("receiver accepted an unknown, revoked, or incorrect manifest key")
			}
		})
	}
	out := filepath.Join(t.TempDir(), "received.bin")
	store, err := NewStoreWithOptions(out, []byte("fallback-not-used"), StoreOptions{Keyring: map[string][]byte{m.KeyID: []byte(testSecret)}}, m)
	if err != nil {
		t.Fatalf("valid rotated key was rejected: %v", err)
	}
	_ = store.Close()
}
