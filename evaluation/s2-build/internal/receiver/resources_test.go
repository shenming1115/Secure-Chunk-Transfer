package receiver

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

type resourceGateReader struct {
	once             sync.Once
	entered, release chan struct{}
	data             *bytes.Reader
}

func (r *resourceGateReader) Read(p []byte) (int, error) {
	r.once.Do(func() { close(r.entered); <-r.release })
	return r.data.Read(p)
}

type resourceUnreadReader struct{ reads int }

func (r *resourceUnreadReader) Read([]byte) (int, error) {
	r.reads++
	return 0, errors.New("body must not be read")
}

type resourceErrorReader struct{}

type resourceHeaderOnlyReader struct {
	header       *bytes.Reader
	payloadReads int
}

func (r *resourceHeaderOnlyReader) Read(p []byte) (int, error) {
	if r.header.Len() > 0 {
		return r.header.Read(p)
	}
	r.payloadReads++
	return 0, errors.New("payload must remain unread")
}

func (resourceErrorReader) Read([]byte) (int, error) { return 0, errors.New("injected read failure") }
func resourceWait(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("blocked stream did not enter bounded reader")
	}
}
func resourceResponse(t *testing.T, done <-chan UploadResponse) UploadResponse {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(5 * time.Second):
		t.Fatal("bounded upload did not finish")
		return UploadResponse{}
	}
}
func resourceAssertOld(t *testing.T, out string, old []byte) {
	t.Helper()
	b, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(b, old) {
		t.Fatalf("published output changed: %q %v", b, err)
	}
}

func TestRound5ResourceManifestAndConfigurationBounds(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefgh"), 4)
	out := filepath.Join(t.TempDir(), "out")
	old := []byte("previous valid file")
	if err := os.WriteFile(out, old, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStoreWithOptions(out, []byte(testSecret), StoreOptions{ResourceLimits: ResourceLimits{MaxTransferBytes: 7}}, m); !errors.Is(err, ErrTransferLimit) {
		t.Fatalf("oversize transfer: %v", err)
	}
	resourceAssertOld(t, out, old)
	for _, path := range []string{out + ".partial", out + ".ledger.json"} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("refusal created %s: %v", path, err)
		}
	}
	for _, limits := range []ResourceLimits{{MaxTransferBytes: -1}, {MaxTemporaryBytes: -1}, {MaxConcurrentWrites: -1}, {MinFreeDiskBytes: -1}, {MaxTransferBytes: math.MaxInt64}} {
		if _, err := NewResourceBudget(limits); err == nil {
			t.Fatalf("unsafe limits accepted: %+v", limits)
		}
	}
	if _, err := NewStoreWithOptions(out, []byte(testSecret), StoreOptions{MaxChunkBytes: math.MaxInt64}, m); err == nil {
		t.Fatal("overflowing request bound accepted")
	}
	store, err := NewStore(out, []byte(testSecret), m)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	req := uploadFromManifest(m, data, 0)
	m.TotalFileSize = math.MaxInt64
	m.Chunks[0].Offset = math.MaxInt64 - 1
	if r := store.VerifyAndWrite(req); r.Status != protocol.ResultAccepted {
		t.Fatalf("caller mutation changed owned manifest: %+v", r)
	}
	tooBig := req
	tooBig.Size = store.maxChunkBytes + 1
	if r := store.VerifyAndWrite(tooBig); r.Reason != string(protocol.RejectWrongSize) {
		t.Fatalf("direct chunk cap: %+v", r)
	}
}

func TestRound5ResourceErasureBudgetExactBoundary(t *testing.T) {
	original, m, data, requests := erasureRetryFixture(t)
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var excessive manifest.Manifest
	if err := json.Unmarshal(encoded, &excessive); err != nil {
		t.Fatal(err)
	}
	excessive.ErasureCoding.ParityShards = 1_000_000_000
	for i := range excessive.Chunks {
		excessive.Chunks[i].ParityShards = excessive.ErasureCoding.ParityShards
	}
	excessive.ManifestSignature = transfercrypto.SignManifest([]byte(testSecret), manifest.AuthFields(&excessive))
	if _, err := NewStoreWithOptions(filepath.Join(t.TempDir(), "excessive"), []byte(testSecret), StoreOptions{DataKey: bytes.Repeat([]byte{3}, transfercrypto.DataKeySize)}, &excessive); err == nil {
		t.Fatal("excessive signed erasure profile accepted")
	}
	base, stream, err := manifestResources(m, DefaultMaxTransferBytes, 128<<20)
	if err != nil || base != 23 || stream != 21 {
		t.Fatalf("plaintext/shard/scratch/payload accounting: base=%d stream=%d err=%v", base, stream, err)
	}
	metadata, err := estimateLedgerBytes(m)
	if err != nil {
		t.Fatal(err)
	}
	cap := int64(base + stream + 3*metadata)
	for _, delta := range []int64{-1, 0} {
		t.Run(string(rune('1'+delta)), func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out")
			old := []byte("old publication")
			if err := os.WriteFile(out, old, 0600); err != nil {
				t.Fatal(err)
			}
			store, err := NewStoreWithOptions(out, []byte(testSecret), StoreOptions{DataKey: bytes.Repeat([]byte{3}, transfercrypto.DataKeySize), ResourceLimits: ResourceLimits{MaxTemporaryBytes: cap + delta}}, m)
			if delta < 0 {
				if !errors.Is(err, ErrTemporaryLimit) {
					t.Fatalf("below budget: %v", err)
				}
				resourceAssertOld(t, out, old)
				if _, err := os.Stat(out + ".partial"); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("quota refusal created staging")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			for _, req := range requests {
				if r := store.VerifyAndWriteStream(req, bytes.NewReader(req.Data)); r.Status != protocol.ResultAccepted {
					t.Fatalf("exact budget: %+v", r)
				}
			}
			b, err := os.ReadFile(out)
			if err != nil || !bytes.Equal(b, data) {
				t.Fatalf("output: %q %v", b, err)
			}
			store.resources.mu.Lock()
			retained := store.resourceReservation.bytes
			store.resources.mu.Unlock()
			if retained < 12+3*metadata {
				t.Fatalf("retained shards released at publish: %d", retained)
			}
		})
	}
}

func TestRound5ResourceSharedAdmissionBeforeBodyRead(t *testing.T) {
	for _, mode := range []string{"concurrency", "temporary-bytes"} {
		t.Run(mode, func(t *testing.T) {
			m, data := testManifest(t, []byte("abcdefgh"), 4)
			metadata, _ := estimateLedgerBytes(m)
			limits := ResourceLimits{MaxConcurrentWrites: 1}
			if mode == "temporary-bytes" {
				limits.MaxConcurrentWrites = 2
				limits.MaxTemporaryBytes = int64(16 + 6*metadata + 5)
			}
			budget, err := NewResourceBudget(limits)
			if err != nil {
				t.Fatal(err)
			}
			stores := make([]*Store, 2)
			for i := range stores {
				stores[i], err = NewStoreWithOptions(filepath.Join(t.TempDir(), "out"), []byte(testSecret), StoreOptions{ResourceBudget: budget}, m)
				if err != nil {
					t.Fatal(err)
				}
				defer stores[i].Close()
			}
			req := uploadFromManifest(m, data, 0)
			gate := &resourceGateReader{entered: make(chan struct{}), release: make(chan struct{}), data: bytes.NewReader(req.Data)}
			var release sync.Once
			defer release.Do(func() { close(gate.release) })
			done := make(chan UploadResponse, 1)
			go func() { done <- stores[0].VerifyAndWriteStream(req, gate) }()
			resourceWait(t, gate.entered)
			unread := new(resourceUnreadReader)
			if r := stores[1].VerifyAndWriteStream(req, unread); r.Reason != string(protocol.RejectWriteFailed) || unread.reads != 0 {
				t.Fatalf("exhausted shared admission read body: %+v reads=%d", r, unread.reads)
			}
			status, _ := stores[1].SessionStatus(m.SessionID)
			if status.CompletedChunks != 0 || len(stores[1].usedNonce[m.SessionID]) != 0 {
				t.Fatal("admission failure supplied completion/nonce evidence")
			}
			release.Do(func() { close(gate.release) })
			if r := resourceResponse(t, done); r.Status != protocol.ResultAccepted {
				t.Fatalf("first upload: %+v", r)
			}
			if r := stores[1].VerifyAndWriteStream(req, bytes.NewReader(req.Data)); r.Status != protocol.ResultAccepted {
				t.Fatalf("capacity did not return: %+v", r)
			}
			budget.mu.Lock()
			writes, temporary := budget.writes, budget.temporary
			budget.mu.Unlock()
			if writes != 0 || temporary != 0 {
				t.Fatalf("admission leak writes=%d bytes=%d", writes, temporary)
			}
		})
	}
}

func TestRound5ResourceFailureCleanupAndCloseDuringStream(t *testing.T) {
	for _, mode := range []string{"short", "long", "hash", "read-error", "close"} {
		t.Run(mode, func(t *testing.T) {
			m, data := testManifest(t, []byte("abcdefgh"), 4)
			store, err := NewStoreWithOptions(filepath.Join(t.TempDir(), "out"), []byte(testSecret), StoreOptions{ResourceLimits: ResourceLimits{MaxConcurrentWrites: 1}}, m)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			req := uploadFromManifest(m, data, 0)
			var reader io.Reader
			switch mode {
			case "short":
				reader = bytes.NewReader(req.Data[:3])
			case "long":
				reader = bytes.NewReader(append(append([]byte(nil), req.Data...), 1))
			case "hash":
				reader = bytes.NewReader([]byte("xxxx"))
			case "read-error":
				reader = resourceErrorReader{}
			}
			if mode == "close" {
				gate := &resourceGateReader{entered: make(chan struct{}), release: make(chan struct{}), data: bytes.NewReader(req.Data)}
				var once sync.Once
				defer once.Do(func() { close(gate.release) })
				done := make(chan UploadResponse, 1)
				go func() { done <- store.VerifyAndWriteStream(req, gate) }()
				resourceWait(t, gate.entered)
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
				once.Do(func() { close(gate.release) })
				if r := resourceResponse(t, done); r.Status != protocol.ResultRejected {
					t.Fatalf("closed stream accepted: %+v", r)
				}
				actual, err := store.existingResourceFootprint()
				if err != nil || actual != store.resourceReservation.bytes {
					t.Fatalf("closed stream left stale retained charge: actual=%d reserved=%d err=%v", actual, store.resourceReservation.bytes, err)
				}
			} else {
				if r := store.VerifyAndWriteStream(req, reader); r.Status != protocol.ResultRejected {
					t.Fatalf("invalid body accepted: %+v", r)
				}
				if r := store.VerifyAndWriteStream(req, bytes.NewReader(req.Data)); r.Status != protocol.ResultAccepted {
					t.Fatalf("valid retry: %+v", r)
				}
			}
			store.resources.mu.Lock()
			writes, temp := store.resources.writes, store.resources.temporary
			store.resources.mu.Unlock()
			files, err := filepath.Glob(filepath.Join(filepath.Dir(store.outPath), store.streamTemporaryPrefix()+"*"))
			if err != nil || len(files) != 0 || writes != 0 || temp != 0 {
				t.Fatalf("temporary/slot leak files=%v writes=%d bytes=%d err=%v", files, writes, temp, err)
			}
		})
	}
}

func TestRound5ResourceDiskAndLedgerVolumeRefusalRecovery(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefgh"), 4)
	for _, kind := range []string{"payload", "ledger"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			out := filepath.Join(dir, "out")
			state := filepath.Join(dir, "state")
			if err := os.Mkdir(state, 0700); err != nil {
				t.Fatal(err)
			}
			old := []byte("previous final")
			if err := os.WriteFile(out, old, 0600); err != nil {
				t.Fatal(err)
			}
			var deny atomic.Bool
			var observed atomic.Uint64
			check := func(path string, required uint64) error {
				observed.Store(required)
				if deny.Load() && (kind == "payload" && path == dir || kind == "ledger" && path == state) {
					return &storageutil.InsufficientSpaceError{Path: path, Required: required, Available: 0}
				}
				return nil
			}
			store, err := NewStoreWithOptions(out, []byte(testSecret), StoreOptions{LedgerPath: filepath.Join(state, "ledger.json"), SpaceCheck: check, ResourceLimits: ResourceLimits{MinFreeDiskBytes: 17}}, m)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			if kind == "ledger" {
				if r := store.VerifyAndWrite(uploadFromManifest(m, data, 0)); r.Status != protocol.ResultAccepted {
					t.Fatal(r)
				}
			}
			deny.Store(true)
			index := 0
			if kind == "ledger" {
				index = 1
			}
			req := uploadFromManifest(m, data, index)
			unread := new(resourceUnreadReader)
			var response UploadResponse
			if kind == "payload" {
				response = store.VerifyAndWriteStream(req, unread)
			} else {
				response = store.VerifyAndWrite(req)
			}
			if response.Reason != string(protocol.RejectWriteFailed) || response.FinalFileVerified {
				t.Fatalf("disk refusal: %+v", response)
			}
			if kind == "payload" && unread.reads != 0 {
				t.Fatal("disk refusal read upload body")
			}
			if observed.Load() < 17+resourceMetadataBytes {
				t.Fatalf("reserve missing: %d", observed.Load())
			}
			resourceAssertOld(t, out, old)
			deny.Store(false)
			if r := store.VerifyAndWrite(req); r.Status != protocol.ResultAccepted {
				t.Fatalf("capacity recovery: %+v", r)
			}
		})
	}
}

func TestRound5ResourceRecoveryFilesAndSparseExtentFailClosed(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefgh"), 4)
	encoded, _ := json.Marshal(m)
	var sparse manifest.Manifest
	_ = json.Unmarshal(encoded, &sparse)
	sparse.Chunks[0].Offset = math.MaxInt64 - 8
	sparse.MerkleRoot, _ = manifest.MerkleRoot(sparse.Chunks)
	sparse.ManifestSignature = transfercrypto.SignManifest([]byte(testSecret), manifest.AuthFields(&sparse))
	if _, err := NewStore(filepath.Join(t.TempDir(), "out"), []byte(testSecret), &sparse); err == nil {
		t.Fatal("signed sparse extent accepted")
	}
	store, err := NewStore(filepath.Join(t.TempDir(), "out"), []byte(testSecret), m)
	if err != nil {
		t.Fatal(err)
	}
	if r := store.VerifyAndWrite(uploadFromManifest(m, data, 0)); r.Status != protocol.ResultAccepted {
		t.Fatal(r)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	oversize := []byte("oversized-owned-partial")
	if err := os.WriteFile(store.partialPath, oversize, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(store.outPath, []byte(testSecret), m); !errors.Is(err, ErrTemporaryLimit) {
		t.Fatalf("oversized recovery partial: %v", err)
	}
	b, _ := os.ReadFile(store.partialPath)
	if !bytes.Equal(b, oversize) {
		t.Fatal("oversized partial modified")
	}
	original, em, _, requests := erasureRetryFixture(t)
	if r := original.VerifyAndWrite(requests[0]); r.Status != protocol.ResultAccepted {
		t.Fatal(r)
	}
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	path := original.erasureShardPath(em.SessionID, requests[0].GroupID, requests[0].ShardIndex)
	if err := os.WriteFile(path, []byte("oversized-shard"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStoreWithOptions(original.outPath, []byte(testSecret), StoreOptions{DataKey: bytes.Repeat([]byte{3}, transfercrypto.DataKeySize)}, em); !errors.Is(err, ErrTemporaryLimit) {
		t.Fatalf("oversized retained shard: %v", err)
	}
}

func TestRound5ResourceClosedStreamCannotCorruptReopenedBudget(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefgh"), 4)
	budget, err := NewResourceBudget(ResourceLimits{MaxConcurrentWrites: 1})
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "out")
	old, err := NewStoreWithOptions(out, []byte(testSecret), StoreOptions{ResourceBudget: budget}, m)
	if err != nil {
		t.Fatal(err)
	}
	req := uploadFromManifest(m, data, 0)
	gate := &resourceGateReader{entered: make(chan struct{}), release: make(chan struct{}), data: bytes.NewReader(req.Data)}
	var once sync.Once
	defer once.Do(func() { close(gate.release) })
	done := make(chan UploadResponse, 1)
	go func() { done <- old.VerifyAndWriteStream(req, gate) }()
	resourceWait(t, gate.entered)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	current, err := NewStoreWithOptions(out, []byte(testSecret), StoreOptions{ResourceBudget: budget}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer current.Close()
	budget.mu.Lock()
	before := budget.reserved
	budget.mu.Unlock()
	once.Do(func() { close(gate.release) })
	if r := resourceResponse(t, done); r.Reason != string(protocol.RejectWriteFailed) {
		t.Fatalf("old closed stream: %+v", r)
	}
	budget.mu.Lock()
	after, temp := budget.reserved, budget.temporary
	budget.mu.Unlock()
	if before != after || temp != 0 {
		t.Fatalf("old reservation corrupted reopened manager: before=%d after=%d temp=%d", before, after, temp)
	}
	if r := current.VerifyAndWriteStream(req, bytes.NewReader(req.Data)); r.Status != protocol.ResultAccepted {
		t.Fatalf("reopened capacity unavailable: %+v", r)
	}
}

func TestRound5ResourceHTTPRefusalDoesNotDrainMultipartPayload(t *testing.T) {
	m, data := testManifest(t, []byte("abcdefgh"), 4)
	store, err := NewStoreWithOptions(filepath.Join(t.TempDir(), "out"), []byte(testSecret), StoreOptions{ResourceLimits: ResourceLimits{MaxConcurrentWrites: 1}}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	release, err := store.resources.beginWrite(filepath.Dir(store.outPath), 0, store.spaceCheck)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	req := uploadFromManifest(m, data, 0)
	body, contentType := multipartUpload(t, req)
	encoded, err := io.ReadAll(body)
	if err != nil {
		t.Fatal(err)
	}
	marker := []byte("filename=\"chunk.bin\"")
	start := bytes.Index(encoded, marker)
	if start < 0 {
		t.Fatal("chunk metadata absent")
	}
	headerEnd := bytes.Index(encoded[start:], []byte("\r\n\r\n"))
	if headerEnd < 0 {
		t.Fatal("chunk header absent")
	}
	header := encoded[:start+headerEnd+4]
	reader := &resourceHeaderOnlyReader{header: bytes.NewReader(header)}
	request := httptest.NewRequest(http.MethodPost, "/upload-chunk", reader)
	request.Header.Set("Content-Type", contentType)
	response := httptest.NewRecorder()
	store.Handler().ServeHTTP(response, request)
	var result UploadResponse
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusBadRequest || result.Reason != string(protocol.RejectWriteFailed) || reader.payloadReads != 0 {
		t.Fatalf("HTTP refusal drained payload: status=%d result=%+v reads=%d", response.Code, result, reader.payloadReads)
	}
}

func TestRound5ResourceRealHTTPRefusalClosesStalledBody(t *testing.T) {
	for _, framing := range []string{"content-length", "chunked"} {
		t.Run(framing, func(t *testing.T) {
			m, data := testManifest(t, []byte("abcdefgh"), 4)
			store, err := NewStoreWithOptions(filepath.Join(t.TempDir(), "out"), []byte(testSecret), StoreOptions{ResourceLimits: ResourceLimits{MaxConcurrentWrites: 1}}, m)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			release, err := store.resources.beginWrite(filepath.Dir(store.outPath), 0, store.spaceCheck)
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			req := uploadFromManifest(m, data, 0)
			body, contentType := multipartUpload(t, req)
			encoded, err := io.ReadAll(body)
			if err != nil {
				t.Fatal(err)
			}
			start := bytes.Index(encoded, []byte("filename=\"chunk.bin\""))
			if start < 0 {
				t.Fatal("chunk metadata absent")
			}
			end := bytes.Index(encoded[start:], []byte("\r\n\r\n"))
			if end < 0 {
				t.Fatal("chunk header absent")
			}
			headers := encoded[:start+end+4]
			server := httptest.NewServer(store.Handler())
			defer server.Close()
			conn, err := net.DialTimeout("tcp", strings.TrimPrefix(server.URL, "http://"), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			framingHeader := "Content-Length: 65536\r\n"
			wireBody := headers
			if framing == "chunked" {
				framingHeader = "Transfer-Encoding: chunked\r\n"
				// Complete the header chunk; withhold the next payload chunk and
				// terminating zero chunk. Admission can then parse all headers.
				wireBody = append([]byte(fmt.Sprintf("%x\r\n", len(headers))), headers...)
				wireBody = append(wireBody, '\r', '\n')
			}
			wireHeader := fmt.Sprintf("POST /upload-chunk HTTP/1.1\r\nHost: %s\r\nContent-Type: %s\r\n%s\r\n", strings.TrimPrefix(server.URL, "http://"), contentType, framingHeader)
			if _, err := io.WriteString(conn, wireHeader); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Write(wireBody); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, nil)
			if err != nil {
				t.Fatalf("refusal waited for stalled body: %v", err)
			}
			defer response.Body.Close()
			var result UploadResponse
			if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != http.StatusBadRequest || !response.Close || result.Reason != string(protocol.RejectWriteFailed) {
				t.Fatalf("wire refusal: status=%d close=%t result=%+v", response.StatusCode, response.Close, result)
			}
			assertValidReceipt(t, result.Receipt, req, protocol.ResultRejected, string(protocol.RejectWriteFailed))
			if _, err := io.ReadAll(response.Body); err != nil {
				t.Fatal(err)
			}
			var probe [1]byte
			if _, err := reader.Read(probe[:]); !errors.Is(err, io.EOF) {
				t.Fatalf("server cleanup remained blocked by stalled body: %v", err)
			}
		})
	}
}

func TestRound5ResourceErasureStatusHonorsInjectedDiskFloor(t *testing.T) {
	store, m, data, requests := erasureRetryFixture(t)
	defer store.Close()
	if r := store.VerifyAndWrite(requests[0]); r.Status != protocol.ResultAccepted {
		t.Fatal(r)
	}
	store.reconstructionWrite = func(*os.File, []byte, int64) (int, error) {
		return 0, errors.New("injected bounded reconstruction failure")
	}
	if r := store.VerifyAndWrite(requests[1]); r.Reason != string(protocol.RejectWriteFailed) {
		t.Fatal(r)
	}
	store.reconstructionWrite = nil
	store.spaceCheck = func(string, uint64) error { return storageutil.ErrInsufficientSpace }
	status, _ := store.SessionStatus(m.SessionID)
	if status.FinalFileVerified || status.ErasureGroups[0].Reconstructed || len(status.VerifiedChunks) != 2 {
		t.Fatalf("low space reconstructed/forgot retained evidence: %+v", status)
	}
	resourceAssertOld(t, store.outPath, []byte("previous published file"))
	store.spaceCheck = storageutil.CheckSpace
	status, _ = store.SessionStatus(m.SessionID)
	if !status.FinalFileVerified {
		t.Fatalf("disk recovery: %+v", status)
	}
	b, err := os.ReadFile(store.outPath)
	if err != nil || !bytes.Equal(b, data) {
		t.Fatalf("reconstruction bytes %q %v", b, err)
	}
}
