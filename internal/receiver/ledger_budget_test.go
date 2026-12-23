package receiver

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	mathrand "math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/sender"
)

type ledgerBudgetFixture struct {
	m        *manifest.Manifest
	data     []byte
	requests []UploadRequest
	options  StoreOptions
}

func ledgerBudgetEncryptedFixture(t *testing.T, count int, mode string, coded bool) ledgerBudgetFixture {
	t.Helper()
	const chunkSize = 64
	data := bytes.Repeat([]byte("public ledger budget fixture...!"), (count*chunkSize+31)/32)
	data = data[:count*chunkSize]
	path := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	dataKey := bytes.Repeat([]byte{0x42}, transfercrypto.DataKeySize)
	var m *manifest.Manifest
	var err error
	if coded {
		m, err = manifest.GenerateErasureV4(context.Background(), path, chunkSize, "ledger-budget-session", "1", "hmac-demo", []byte(testSecret), dataKey, mode, erasure.Profile{DataShards: 4, ParityShards: 2})
	} else {
		m, err = manifest.GenerateV3(context.Background(), path, chunkSize, "ledger-budget-session", "1", "hmac-demo", []byte(testSecret), manifest.GenerateOptions{VerificationMode: mode, DataKey: dataKey})
	}
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	var ring *keyenvelope.PrivateKeyring
	var recipients []manifest.RecipientKey
	for _, id := range []string{"r1", "r2", "r3"} {
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		record := keyenvelope.PublicKeyRecord{KeyID: id + "-key", ReceiverID: id, PublicKey: base64.RawStdEncoding.EncodeToString(private.PublicKey().Bytes()), ActivatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(24 * time.Hour), Status: keyenvelope.KeyActive}
		if id == "r1" {
			ring, err = keyenvelope.NewPrivate(keyenvelope.PrivateFile{Version: keyenvelope.KeyringVersion, Generation: 1, Keys: []keyenvelope.PrivateKeyRecord{{PublicKeyRecord: record, PrivateKey: base64.RawStdEncoding.EncodeToString(private.Bytes())}}})
			if err != nil {
				t.Fatal(err)
			}
		}
		recipients = append(recipients, manifest.RecipientKey{ReceiverID: id, ReceiverKeyID: record.KeyID, PublicKey: private.PublicKey().Bytes()})
	}
	if err := manifest.AttachKeyEnvelopes(m, []byte(testSecret), dataKey, recipients, "sender-key", now, now.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	server, err := sender.NewSecureServer(path, m, dataKey)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	requests := make([]UploadRequest, 0, m.TotalChunks)
	for index := range m.Chunks {
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/chunk?chunk_index="+strconv.Itoa(index), nil))
		if response.Code != http.StatusOK {
			t.Fatalf("source chunk %d failed with HTTP %d", index, response.Code)
		}
		encoded, err := base64.RawURLEncoding.DecodeString(response.Header().Get(protocol.ChunkMetadataHeader))
		if err != nil {
			t.Fatal(err)
		}
		var c protocol.Chunk
		if err := json.Unmarshal(encoded, &c); err != nil {
			t.Fatal(err)
		}
		req := UploadRequest{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ChunkIndex: index, Attempt: 1, AgentID: "honest-demo", AssignedAgent: "honest-demo", Offset: c.Offset, Size: c.Size, BLAKE3Hash: c.BLAKE3Hash, Nonce: c.Nonce, HMACSignature: c.HMACSignature, PlaintextSize: c.PlaintextSize, PlaintextHash: c.PlaintextHash, PayloadHash: c.PayloadHash, AEADNonce: c.AEADNonce, MerkleProof: c.MerkleProof, GroupID: c.GroupID, ShardIndex: c.ShardIndex, ShardRole: c.ShardRole, DataShards: c.DataShards, ParityShards: c.ParityShards, OriginalGroupSize: c.OriginalGroupSize, OriginalShardSize: c.OriginalShardSize, GroupHash: c.GroupHash, Data: append([]byte(nil), response.Body.Bytes()...)}
		req.AssignmentSignature = signTestAssignment(req)
		requests = append(requests, req)
	}
	return ledgerBudgetFixture{m: m, data: data, requests: requests, options: StoreOptions{ReceiverID: "r1", ReceiverPrivateKeyring: ring, RequireKeyEnvelope: true}}
}

func oldLedgerBudget(t *testing.T, m *manifest.Manifest) uint64 {
	t.Helper()
	encoded, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return 2*uint64(len(encoded)) + resourceMetadataBytes
}

func TestLedgerBudgetEncryptedMerkleRegressionAndRestart(t *testing.T) {
	for _, count := range []int{128, 512} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			f := ledgerBudgetEncryptedFixture(t, count, manifest.VerificationMerkleRoot, false)
			oldLimit := oldLedgerBudget(t, f.m)
			newLimit, err := estimateLedgerBytes(f.m)
			if err != nil || newLimit <= oldLimit {
				t.Fatalf("complete ledger bound did not increase: old=%d new=%d err=%v", oldLimit, newLimit, err)
			}
			old, err := NewStoreWithOptions(filepath.Join(t.TempDir(), "old-output"), []byte(testSecret), f.options, f.m)
			if err != nil {
				t.Fatal(err)
			}
			// Reproduce the former per-ledger write guard exactly; leave
			// resource defaults, ciphertext and verification unchanged.
			old.maxLedgerBytes = int64(oldLimit)
			firstRefusal := -1
			for index, req := range f.requests {
				response := old.VerifyAndWrite(req)
				if response.Status == protocol.ResultRejected && response.Reason == string(protocol.RejectWriteFailed) {
					firstRefusal = index
					break
				}
				if response.Status != protocol.ResultAccepted {
					t.Fatalf("old-bound unexpected refusal at chunk %d: status=%s reason=%s", index, response.Status, response.Reason)
				}
			}
			if firstRefusal < 0 || firstRefusal >= count {
				t.Fatal("old manifest-only budget did not reproduce premature write_failed")
			}
			persisted, err := os.ReadFile(old.ledgerPath)
			if err != nil {
				t.Fatal(err)
			}
			var saved receiverLedger
			if err := json.Unmarshal(persisted, &saved); err != nil {
				t.Fatal(err)
			}
			persistedCompleted := len(saved.Sessions[f.m.SessionID].Completed)
			if persistedCompleted != firstRefusal {
				t.Fatalf("old-bound persisted chronology differs: persisted=%d first_refusal_index=%d", persistedCompleted, firstRefusal)
			}
			t.Logf("old-bound reproduction: chunks=%d chunk_plaintext_bytes=64 manifest_bytes=%d first_write_failed_index=%d accepted_before=%d persisted_completed=%d persisted_ledger_bytes=%d old_limit=%d new_limit=%d", count, (oldLimit-resourceMetadataBytes)/2, firstRefusal, firstRefusal, persistedCompleted, len(persisted), oldLimit, newLimit)
			if err := old.Close(); !errors.Is(err, ErrTemporaryLimit) {
				t.Fatalf("expected old-bound refusal during final persistence, got %v", err)
			}
			assertLedgerBudgetTransfer(t, f)
		})
	}
}

func assertLedgerBudgetTransfer(t *testing.T, f ledgerBudgetFixture) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "output")
	store, err := NewStoreWithOptions(out, []byte(testSecret), f.options, f.m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	for index, req := range f.requests {
		response := store.VerifyAndWrite(req)
		if response.Status != protocol.ResultAccepted {
			t.Fatalf("new-bound chunk %d refused: status=%s reason=%s", index, response.Status, response.Reason)
		}
	}
	status := waitFinalStatus(t, store, f.m.SessionID)
	if !status.FinalFileVerified || status.CompletedChunks != f.m.TotalChunks || status.ActualFinalFileHash != f.m.FinalFileHash {
		t.Fatalf("new-bound transfer not verified: completed=%d expected=%d verified=%t", status.CompletedChunks, f.m.TotalChunks, status.FinalFileVerified)
	}
	actual, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(actual, f.data) {
		t.Fatal("verified output differs from source")
	}
	ledger, err := os.ReadFile(store.ledgerPath)
	if err != nil || int64(len(ledger)) > store.maxLedgerBytes {
		t.Fatalf("serialized ledger exceeds its recovery bound: size=%d bound=%d err=%v", len(ledger), store.maxLedgerBytes, err)
	}
	t.Logf("new-bound verified: format=%d mode=%s chunks=%d ledger_bytes=%d ledger_bound=%d", f.m.FormatVersion, f.m.VerificationMode, f.m.TotalChunks, len(ledger), store.maxLedgerBytes)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewStoreWithOptions(out, []byte(testSecret), f.options, f.m)
	if err != nil {
		t.Fatalf("restart cannot read the ledger that the same bound admitted: %v", err)
	}
	defer reopened.Close()
	status = waitFinalStatus(t, reopened, f.m.SessionID)
	if !status.FinalFileVerified || status.CompletedChunks != f.m.TotalChunks {
		t.Fatal("restart lost verified completion")
	}
}

func TestLedgerBudgetEncryptedFullListAndErasureRestart(t *testing.T) {
	for _, mode := range []string{manifest.VerificationFullList, manifest.VerificationMerkleRoot} {
		for _, coded := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/erasure=%t", mode, coded), func(t *testing.T) {
				assertLedgerBudgetTransfer(t, ledgerBudgetEncryptedFixture(t, 20, mode, coded))
			})
		}
	}
	for _, count := range []int{128, 512} {
		t.Run("full-list-large/"+strconv.Itoa(count), func(t *testing.T) {
			assertLedgerBudgetTransfer(t, ledgerBudgetEncryptedFixture(t, count, manifest.VerificationFullList, false))
		})
	}
}

// Synthetic snapshots exercise the serializer's largest legitimate field
// shapes without allocating or writing a 1 GiB payload. Proofs are real Merkle
// paths, including odd/non-power-of-two trees, rather than fixed placeholders.
func ledgerBudgetShape(t *testing.T, count int, mode string, coded bool) (*manifest.Manifest, map[int]protocol.Chunk) {
	t.Helper()
	hash := strings.Repeat("f", 64)
	m := &manifest.Manifest{FormatVersion: 3, KeyID: "hmac-demo", DigestAlgorithm: "BLAKE3-256", ManifestSignature: hash, FileID: strings.Repeat("file<&\u2028", 8), FileVersion: strings.Repeat("version\n\"", 8), SessionID: strings.Repeat("session<&\u2029", 8), ManifestID: "public-manifest", VerificationMode: mode, TotalChunks: count, TotalFileSize: int64(count) << 20, ChunkSize: 1 << 20, FinalFileHash: hash, Encryption: manifest.EncryptionMetadata{Enabled: true, Version: 1, Algorithm: transfercrypto.EncryptionAlgorithmXChaCha20Poly1305, NonceEncoding: "base64url-no-padding", AADVersion: transfercrypto.EncryptionAADVersion}, Chunks: make([]protocol.Chunk, count)}
	if coded {
		m.FormatVersion = 4
		m.StorageProfile = manifest.StorageProfileErasureCoded
		m.TotalFileSize = int64(count/6) * (4 << 20)
		m.ErasureCoding = manifest.ErasureCodingMetadata{Version: 1, DataShards: 4, ParityShards: 2, GroupDataBytes: 4 << 20}
	}
	for index := range m.Chunks {
		var nonce [24]byte
		binary.LittleEndian.PutUint64(nonce[:], uint64(index))
		c := protocol.Chunk{Index: index, Offset: int64(index) << 20, Size: (1 << 20) + 16, PlaintextSize: 1 << 20, BLAKE3Hash: hash, PayloadHash: hash, PlaintextHash: hash, HMACSignature: hash, AEADNonce: base64.RawURLEncoding.EncodeToString(nonce[:]), Nonce: fmt.Sprintf("%010d\\\"<&\n\u2028", index)}
		if coded {
			c.Offset, c.GroupID, c.ShardIndex = int64(index/6)*(4<<20), index/6, index%6
			c.ShardRole = "data"
			if c.ShardIndex >= 4 {
				c.ShardRole = "parity"
			}
			c.DataShards, c.ParityShards, c.OriginalGroupSize, c.OriginalShardSize, c.GroupHash = 4, 2, 4<<20, 1<<20, hash
		}
		m.Chunks[index] = c
	}
	var proofs [][]protocol.MerkleProofNode
	if count == 0 {
		m.MerkleRoot = hash
	} else {
		root, generated, err := manifest.MerkleV3(m.ManifestID, m.SessionID, m.FileID, m.FileVersion, m.Chunks)
		if err != nil {
			t.Fatal(err)
		}
		m.MerkleRoot, proofs = root, generated
	}
	completed := make(map[int]protocol.Chunk, count)
	for index, c := range m.Chunks {
		// Sender includes real Merkle paths in full-list delivery too.
		c.MerkleProof = proofs[index]
		if mode == manifest.VerificationMerkleRoot {
			m.Chunks[index].BLAKE3Hash, m.Chunks[index].PayloadHash, m.Chunks[index].PlaintextHash = "", "", ""
		}
		completed[index] = c
	}
	return m, completed
}

func TestLedgerBudgetBoundsSerializedSamples(t *testing.T) {
	counts := []int{0, 1, 2, 3, 6, 7, 30, 126, 127, 128, 129, 510, 511, 512, 513, 1023, 1024, 4092, 4095, 4096}
	random := mathrand.New(mathrand.NewSource(20261018))
	for range 12 {
		counts = append(counts, 1+random.Intn(4096))
	}
	stamp := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.FixedZone("bound", 23*3600+59*60))
	var tested int
	for _, count := range counts {
		for _, mode := range []string{manifest.VerificationFullList, manifest.VerificationMerkleRoot} {
			for _, coded := range []bool{false, true} {
				if count == 0 && (coded || mode == manifest.VerificationMerkleRoot) || coded && (count < 6 || count%6 != 0) {
					continue
				}
				m, completed := ledgerBudgetShape(t, count, mode, coded)
				nonces := make([]string, 0, count)
				var groups []int
				for index := 0; index < count; index++ {
					nonces = append(nonces, completed[index].Nonce)
					if coded && index%6 == 0 {
						groups = append(groups, completed[index].GroupID)
					}
				}
				ledger := receiverLedger{Version: 3, SavedAt: stamp, StagingFile: strings.Repeat("\x01", 255), Sessions: map[string]ledgerSession{m.SessionID: {HistoryGeneration: math.MaxUint64, FileID: m.FileID, FileVersion: m.FileVersion, ManifestDigest: strings.Repeat("f", 64), Lifecycle: "recovering", CreatedAt: stamp, UpdatedAt: stamp, ExpiresAt: stamp, Completed: completed, UsedNonces: nonces, FinalHash: m.FinalFileHash, FinalVerified: false, FinalError: strings.Repeat("\x01", int(resourceMetadataBytes/6)), ReconstructedGroups: groups}}}
				data, err := json.MarshalIndent(ledger, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				bound, err := estimateLedgerBytes(m)
				if err != nil || uint64(len(data)+1) > bound || bound < oldLedgerBudget(t, m) {
					t.Fatalf("shape not bounded: chunks=%d mode=%s erasure=%t actual=%d bound=%d err=%v", count, mode, coded, len(data)+1, bound, err)
				}
				tested++
			}
		}
	}
	t.Logf("deterministic complete-ledger samples=%d seed=20261018 counts_range=0..4096 includes_encoded_error_headroom=%d", tested, resourceMetadataBytes)
}

func TestLedgerBudgetArithmeticAndRecoveryBounds(t *testing.T) {
	if _, err := multiplyResourceBytes(math.MaxUint64, 2); err == nil {
		t.Fatal("multiplication overflow wrapped")
	}
	if value, err := multiplyResourceBytes(0, math.MaxUint64); err != nil || value != 0 {
		t.Fatal("zero multiplication rejected")
	}
	if _, err := addResourceBytes(math.MaxUint64, 1); err == nil {
		t.Fatal("addition overflow wrapped")
	}
	if _, err := estimateLedgerBytes(nil); err == nil {
		t.Fatal("nil manifest accepted")
	}
	path := filepath.Join(t.TempDir(), "ledger")
	if err := os.WriteFile(path, []byte("1234"), 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := readBoundedShard(path, 4); err != nil || string(data) != "1234" {
		t.Fatalf("exact recovery boundary rejected: %q %v", data, err)
	}
	for _, bound := range []int64{-1, 3, math.MaxInt64} {
		if _, err := readBoundedShard(path, bound); !errors.Is(err, ErrTemporaryLimit) {
			t.Fatalf("unsafe or oversized recovery bound accepted: %d %v", bound, err)
		}
	}
}

func TestLedgerBudgetOneGiBDefaultAdmission(t *testing.T) {
	budget, err := NewResourceBudget(ResourceLimits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, coded := range []bool{false, true} {
		for _, canonical := range []bool{false, true} {
			count := 1024
			if coded {
				count = 1536 // 256 groups of four data and two parity shards
			}
			m, _ := ledgerBudgetShape(t, count, manifest.VerificationMerkleRoot, coded)
			m.TotalFileSize = 1 << 30
			if canonical {
				// A serialization fixture with generated-style identifier lengths,
				// hex replay nonces and three envelope shapes; not a payload or a
				// claim that these illustrative ciphertext strings can be opened.
				m.FileID, m.FileVersion, m.SessionID, m.ManifestID = "file-"+strings.Repeat("a", 16), "1", strings.Repeat("b", 32), strings.Repeat("c", 32)
				for index := range m.Chunks {
					m.Chunks[index].Nonce = fmt.Sprintf("%032x", index+1)
				}
				now := time.Date(2026, 10, 18, 0, 0, 0, 999999999, time.UTC)
				for _, id := range []string{"r1", "r2", "r3"} {
					m.Recipients = append(m.Recipients, id)
					m.KeyEnvelopes = append(m.KeyEnvelopes, keyenvelope.Envelope{Version: keyenvelope.EnvelopeVersion, KDF: keyenvelope.KDFAlgorithm, Wrap: keyenvelope.WrapAlgorithm, SessionID: m.SessionID, ManifestID: m.ManifestID, ManifestBindingDigest: strings.Repeat("d", 64), FileID: m.FileID, FileVersion: m.FileVersion, SenderKeyID: "sender-key", ReceiverID: id, ReceiverKeyID: id + "-key", CreatedAt: now, ExpiresAt: now.Add(time.Hour), EphemeralPublicKey: strings.Repeat("a", 43), Nonce: strings.Repeat("a", 32), Ciphertext: strings.Repeat("a", 64)})
				}
			}
			base, stream, err := manifestResources(m, DefaultMaxTransferBytes, 128<<20)
			if err != nil {
				t.Fatal(err)
			}
			metadata, err := estimateLedgerBytes(m)
			if err != nil {
				t.Fatal(err)
			}
			copies, err := multiplyResourceBytes(metadata, 3)
			if err != nil {
				t.Fatal(err)
			}
			required, err := addResourceBytes(base, copies)
			if err == nil {
				required, err = addResourceBytes(required, stream)
			}
			if err != nil {
				t.Fatal(err)
			}
			admission := budget.ValidateManifests(128<<20, m)
			if coded && !errors.Is(admission, ErrTemporaryLimit) || !coded && admission != nil {
				t.Fatalf("unexpected default admission: erasure=%t required=%d err=%v", coded, required, admission)
			}
			t.Logf("1GiB-default metadata-shape: canonical_lengths=%t erasure=%t chunks=%d payload_and_shard_base=%d single_stream=%d old_ledger=%d new_ledger=%d three_metadata_copies=%d required=%d temporary_limit=%d admitted=%t", canonical, coded, count, base, stream, oldLedgerBudget(t, m), metadata, copies, required, DefaultMaxTemporaryBytes, admission == nil)
		}
	}
}
