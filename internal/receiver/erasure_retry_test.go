package receiver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/sender"
)

func erasureRetryFixture(t *testing.T) (*Store, *manifest.Manifest, []byte, []UploadRequest) {
	t.Helper()
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	data := []byte("abcdefg")
	if err := os.WriteFile(source, data, 0600); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{3}, transfercrypto.DataKeySize)
	m, err := manifest.GenerateErasureV4(context.Background(), source, 4, "erasure-retry-session", "1", "hmac-default", []byte(testSecret), key, manifest.VerificationFullList, erasure.Profile{DataShards: 2, ParityShards: 1})
	if err != nil {
		t.Fatal(err)
	}
	server, err := sender.NewSecureServer(source, m, key)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	requests := make([]UploadRequest, 0, 2)
	for _, index := range []int{0, 1} {
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/chunk?chunk_index="+strconv.Itoa(index), nil))
		if w.Code != http.StatusOK {
			t.Fatalf("secure source shard %d: %s", index, w.Body.String())
		}
		encoded, err := base64.RawURLEncoding.DecodeString(w.Header().Get(protocol.ChunkMetadataHeader))
		if err != nil {
			t.Fatal(err)
		}
		var c protocol.Chunk
		if err := json.Unmarshal(encoded, &c); err != nil {
			t.Fatal(err)
		}
		r := UploadRequest{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ChunkIndex: index, Attempt: 1, AgentID: "test-agent", AssignedAgent: "test-agent", Offset: c.Offset, Size: c.Size, BLAKE3Hash: c.BLAKE3Hash, Nonce: c.Nonce, HMACSignature: c.HMACSignature, PlaintextSize: c.PlaintextSize, PlaintextHash: c.PlaintextHash, PayloadHash: c.PayloadHash, AEADNonce: c.AEADNonce, MerkleProof: c.MerkleProof, GroupID: c.GroupID, ShardIndex: c.ShardIndex, ShardRole: c.ShardRole, DataShards: c.DataShards, ParityShards: c.ParityShards, OriginalGroupSize: c.OriginalGroupSize, OriginalShardSize: c.OriginalShardSize, GroupHash: c.GroupHash, Data: append([]byte(nil), w.Body.Bytes()...)}
		r.AssignmentSignature = transfercrypto.SignAssignment([]byte(testSecret), transfercrypto.AssignmentAuthFields{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ChunkIndex: index, Attempt: 1, AssignedAgent: r.AssignedAgent})
		requests = append(requests, r)
	}
	out := filepath.Join(dir, "output")
	if err := os.WriteFile(out, []byte("previous published file"), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := NewStoreWithOptions(out, []byte(testSecret), StoreOptions{DataKey: key}, m)
	if err != nil {
		t.Fatal(err)
	}
	return store, m, data, requests
}

func TestErasureStatusRetriesStorageReconstructionWithoutPayloadReplay(t *testing.T) {
	for _, operation := range []string{"write-at", "sync"} {
		t.Run(operation, func(t *testing.T) {
			store, m, data, requests := erasureRetryFixture(t)
			defer store.Close()
			if r := store.VerifyAndWrite(requests[0]); r.Status != protocol.ResultAccepted {
				t.Fatalf("first verified shard: %+v", r)
			}
			faultFile, err := os.Open(store.partialPath)
			if err != nil {
				t.Fatal(err)
			}
			defer faultFile.Close()
			if operation == "write-at" {
				store.reconstructionWrite = func(_ *os.File, b []byte, offset int64) (int, error) { return faultFile.WriteAt(b, offset) }
			} else {
				if err := faultFile.Close(); err != nil {
					t.Fatal(err)
				}
				store.reconstructionSync = func(_ *os.File) error { return faultFile.Sync() }
			}
			response := store.VerifyAndWrite(requests[1])
			if response.Status != protocol.ResultRejected || response.Reason != string(protocol.RejectWriteFailed) || response.FinalFileVerified || response.FinalFileError == "" || response.Receipt == nil || response.Receipt.Reason != string(protocol.RejectWriteFailed) {
				t.Fatalf("storage failure claimed delivery/final completion: %+v", response)
			}
			for i := 0; i < 2; i++ {
				status, ok := store.SessionStatus(m.SessionID)
				if !ok || status.FinalFileVerified || status.FinalFileError == "" || status.CompletedChunks != 0 || len(status.SatisfiedChunks) != 0 || len(status.VerifiedChunks) != 2 || len(status.ErasureGroups) != 1 || status.ErasureGroups[0].Reconstructed {
					t.Fatalf("pending failed reconstruction advertised completion: %+v", status)
				}
				if !transfercrypto.VerifyStatusSignature([]byte(testSecret), status.AuthFields(), status.Signature) {
					t.Fatal("pending failure status is not authenticated")
				}
				published, err := os.ReadFile(store.outPath)
				if err != nil || string(published) != "previous published file" {
					t.Fatalf("old output modified before commit: %q %v", published, err)
				}
			}
			store.reconstructionWrite = nil
			store.reconstructionSync = nil
			_ = faultFile.Close()
			status, _ := store.SessionStatus(m.SessionID)
			if !status.FinalFileVerified || status.FinalFileError != "" || status.CompletedChunks != m.TotalChunks || len(status.SatisfiedChunks) != m.TotalChunks || len(status.VerifiedChunks) != 2 || len(store.usedNonce[m.SessionID]) != 2 || len(store.completed[m.SessionID]) != 2 || !status.ErasureGroups[0].Reconstructed || status.ErasureGroups[0].VerifiedShards != 2 {
				t.Fatalf("status-only k-of-n recovery failed or invented Agent shards: %+v", status)
			}
			published, err := os.ReadFile(store.outPath)
			if err != nil || !bytes.Equal(published, data) {
				t.Fatalf("published reconstructed content: %q %v", published, err)
			}
			status, _ = store.SessionStatus(m.SessionID)
			if !status.FinalFileVerified {
				t.Fatal("completed status did not remain durable")
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			restored, err := NewStoreWithOptions(store.outPath, []byte(testSecret), StoreOptions{DataKey: bytes.Repeat([]byte{3}, 32)}, m)
			if err != nil {
				t.Fatal(err)
			}
			defer restored.Close()
			restoredStatus, _ := restored.SessionStatus(m.SessionID)
			if !restoredStatus.FinalFileVerified || len(restoredStatus.VerifiedChunks) != 2 || len(restoredStatus.SatisfiedChunks) != 3 {
				t.Fatalf("durable completion restore differs: %+v", restoredStatus)
			}
		})
	}
}

func TestErasureReconstructionIntegrityRemainsFailClosed(t *testing.T) {
	store, m, _, requests := erasureRetryFixture(t)
	defer store.Close()
	if r := store.VerifyAndWrite(requests[0]); r.Status != protocol.ResultAccepted {
		t.Fatalf("first shard: %+v", r)
	}
	faultFile, err := os.Open(store.partialPath)
	if err != nil {
		t.Fatal(err)
	}
	defer faultFile.Close()
	store.reconstructionWrite = func(_ *os.File, b []byte, offset int64) (int, error) { return faultFile.WriteAt(b, offset) }
	if r := store.VerifyAndWrite(requests[1]); r.Reason != string(protocol.RejectWriteFailed) {
		t.Fatalf("setup fault: %+v", r)
	}
	store.reconstructionWrite = nil
	store.erasureShardData[m.SessionID][0][0][0] ^= 0xff
	status, _ := store.SessionStatus(m.SessionID)
	if status.FinalFileVerified || status.FinalFileError == "" || status.ErasureGroups[0].Reconstructed {
		t.Fatalf("bad reconstructed hash accepted: %+v", status)
	}
	_, err = store.retryErasureGroupsLocked(m.SessionID, m)
	if erasureReconstructionRejection(err) != protocol.RejectErasureReconstruction {
		t.Fatalf("actual integrity failure misclassified as storage: %v", err)
	}
	response := store.VerifyAndWrite(requests[1])
	if response.Status != protocol.ResultRejected || response.Reason != string(protocol.RejectErasureReconstruction) || response.FinalFileVerified {
		t.Fatalf("duplicate concealed reconstruction corruption: %+v", response)
	}
	old, err := os.ReadFile(store.outPath)
	if err != nil || string(old) != "previous published file" {
		t.Fatalf("integrity failure published bad data: %q %v", old, err)
	}
}
