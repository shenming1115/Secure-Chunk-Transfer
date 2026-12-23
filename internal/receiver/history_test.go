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
	"testing"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/sender"
	"github.com/capstone/secure-transfer/internal/storageutil"
	"github.com/capstone/secure-transfer/internal/versionstore"
)

func receiverHistoryOptions(t *testing.T, root string) versionstore.Options {
	t.Helper()
	return versionstore.Options{Directory: filepath.Join(t.TempDir(), "private-history"), Root: root, ReceiverID: "history-receiver", Secret: bytes.Repeat([]byte{91}, 48), ResolvePath: func(root, rel string) (string, error) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		return p, storageutil.CheckTrustedPath(p)
	}}
}

func historyTransferFixture(t *testing.T, version int, root string) (*manifest.Manifest, []byte, []UploadRequest, []byte) {
	t.Helper()
	data := []byte("abcdefg")
	if version == 2 {
		m, data := testManifest(t, data, 4)
		var requests []UploadRequest
		for i := range m.Chunks {
			requests = append(requests, uploadFromManifest(m, data, i))
		}
		return m, data, requests, nil
	}
	source := filepath.Join(root, "source")
	if err := os.WriteFile(source, data, 0600); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{3}, transfercrypto.DataKeySize)
	var m *manifest.Manifest
	var err error
	if version == 4 {
		m, err = manifest.GenerateErasureV4(context.Background(), source, 4, "history-v4-session", "2", "hmac-default", []byte(testSecret), key, manifest.VerificationFullList, erasure.Profile{DataShards: 2, ParityShards: 1})
	} else {
		m, err = manifest.GenerateV3(context.Background(), source, 4, "history-v3-session", "2", "hmac-default", []byte(testSecret), manifest.GenerateOptions{DataKey: key, VerificationMode: manifest.VerificationFullList})
	}
	if err != nil {
		t.Fatal(err)
	}
	server, err := sender.NewSecureServer(source, m, key)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	var requests []UploadRequest
	for _, index := range []int{0, 1} {
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/chunk?chunk_index="+strconv.Itoa(index), nil))
		if w.Code != http.StatusOK {
			t.Fatalf("source chunk %d: %s", index, w.Body.String())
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
		r.AssignmentSignature = signTestAssignment(r)
		requests = append(requests, r)
	}
	return m, data, requests, key
}

func TestReceiverHistoryLiveRollbackSupersedesCompletedSession(t *testing.T) {
	for _, version := range []int{2, 3, 4} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			root := t.TempDir()
			m, data, requests, key := historyTransferFixture(t, version, root)
			out := filepath.Join(root, "output")
			old := []byte("previous independent local content")
			if err := os.WriteFile(out, old, 0600); err != nil {
				t.Fatal(err)
			}
			h, err := versionstore.Open(receiverHistoryOptions(t, root))
			if err != nil {
				t.Fatal(err)
			}
			o := StoreOptions{DataKey: key, History: h, HistoryRelativePath: "output"}
			s, err := NewStoreWithOptions(out, []byte(testSecret), o, m)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			for _, r := range requests {
				if response := s.VerifyAndWrite(r); response.Status != protocol.ResultAccepted {
					t.Fatalf("upload: %+v", response)
				}
			}
			status, _ := s.SessionStatus(m.SessionID)
			if !status.FinalFileVerified || s.writer != nil {
				t.Fatalf("durable completion retained writer lease: %+v", status)
			}
			if version == 4 && (len(status.VerifiedChunks) != 2 || len(status.SatisfiedChunks) != 3) {
				t.Fatalf("invented uploaded parity: %+v", status)
			}
			versions, err := h.List("output")
			if err != nil || len(versions) != 2 || versions[0].SourceKind != "local-snapshot" || versions[0].ManifestDigest != "" {
				t.Fatalf("history provenance: %+v %v", versions, err)
			}
			current := versions[1]
			if current.ManifestDigest != manifest.IdentityDigest(m) || current.Hash != m.FinalFileHash {
				t.Fatal("current history identity differs from signed manifest")
			}
			rolled, err := h.Rollback(context.Background(), versionstore.RollbackRequest{RelativePath: "output", VersionID: versions[0].ID, ExpectedGeneration: current.Generation, ExpectedCurrentHash: current.Hash})
			if err != nil || rolled.Generation != current.Generation+1 {
				t.Fatalf("online rollback: %+v %v", rolled, err)
			}
			actual, err := os.ReadFile(out)
			if err != nil || !bytes.Equal(actual, old) {
				t.Fatalf("rollback bytes: %q %v", actual, err)
			}
			status, _ = s.SessionStatus(m.SessionID)
			if status.FinalFileVerified || status.Lifecycle != "superseded" || status.FinalFileError == "" {
				t.Fatalf("stale receiver advertised old completion: %+v", status)
			}
			if !transfercrypto.VerifyStatusSignature([]byte(testSecret), status.AuthFields(), status.Signature) {
				t.Fatal("superseded status is not authenticated")
			}
			last := requests[len(requests)-1]
			for _, response := range []UploadResponse{s.VerifyAndWrite(last), s.VerifyAndWriteStream(last, bytes.NewReader(last.Data))} {
				if response.Reason != string(protocol.RejectWriteFailed) || response.FinalFileVerified || response.Receipt != nil && response.Receipt.FinalFileVerified {
					t.Fatalf("stale session could overwrite rollback or blame Agent: %+v", response)
				}
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if restored, err := NewStoreWithOptions(out, []byte(testSecret), o, m); !errors.Is(err, ErrSuperseded) {
				if restored != nil {
					restored.Close()
				}
				t.Fatalf("old completed session restart: %v", err)
			}
			actual, _ = os.ReadFile(out)
			if !bytes.Equal(actual, old) || bytes.Equal(actual, data) {
				t.Fatal("stale operations changed the rolled back target")
			}
		})
	}
}

func TestReceiverHistoryPendingWriterBlocksRollbackAndReleasesAfterLedger(t *testing.T) {
	root := t.TempDir()
	m, _, requests, key := historyTransferFixture(t, 3, root)
	out := filepath.Join(root, "output")
	if err := os.WriteFile(out, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	h, err := versionstore.Open(receiverHistoryOptions(t, root))
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewStoreWithOptions(out, []byte(testSecret), StoreOptions{DataKey: key, History: h}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if r := s.VerifyAndWrite(requests[0]); r.Status != protocol.ResultAccepted {
		t.Fatal(r)
	}
	if _, err := storageutil.AcquireWriterLock(out); !errors.Is(err, storageutil.ErrLocked) {
		t.Fatalf("parallel writer allowed: %v", err)
	}
	valid := versionstore.RollbackRequest{RelativePath: "output", VersionID: "00000000000000000000000000000000", ExpectedGeneration: 1, ExpectedCurrentHash: m.FinalFileHash}
	if _, err := h.Rollback(context.Background(), valid); !errors.Is(err, versionstore.ErrBusy) {
		t.Fatalf("rollback ignored live staging writer: %v", err)
	}
	good := s.ledgerPath
	bad := filepath.Join(root, "ledger-directory")
	if err := os.Mkdir(bad, 0700); err != nil {
		t.Fatal(err)
	}
	s.ledgerPath = bad
	if r := s.VerifyAndWrite(requests[1]); r.Reason != string(protocol.RejectWriteFailed) || r.FinalFileVerified {
		t.Fatalf("ledger failure: %+v", r)
	}
	if _, err := h.Rollback(context.Background(), valid); !errors.Is(err, versionstore.ErrBusy) {
		t.Fatalf("undurable ledger released writer: %v", err)
	}
	s.ledgerPath = good
	status, _ := s.SessionStatus(m.SessionID)
	if !status.FinalFileVerified || s.writer != nil {
		t.Fatalf("status-only final ledger retry: %+v", status)
	}
}

func TestReceiverHistoryFinalIndexFailureRecoversWithoutPayload(t *testing.T) {
	for _, version := range []int{2, 4} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			root := t.TempDir()
			m, data, requests, key := historyTransferFixture(t, version, root)
			out := filepath.Join(root, "output")
			old := []byte("old prior content")
			if err := os.WriteFile(out, old, 0600); err != nil {
				t.Fatal(err)
			}
			fail := true
			historyOptions := receiverHistoryOptions(t, root)
			historyOptions.Persist = func(path, pattern string, value any) error {
				b, _ := json.Marshal(value)
				var record map[string]json.RawMessage
				_ = json.Unmarshal(b, &record)
				if filepath.Base(path) == "index.json" && fail && record["current"] != nil && record["pending"] == nil {
					return errors.New("injected final history index failure")
				}
				return storageutil.WriteJSON(path, pattern, value)
			}
			h, err := versionstore.Open(historyOptions)
			if err != nil {
				t.Fatal(err)
			}
			o := StoreOptions{History: h, DataKey: key}
			s, err := NewStoreWithOptions(out, []byte(testSecret), o, m)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range requests {
				s.VerifyAndWrite(r)
			}
			status, _ := s.SessionStatus(m.SessionID)
			if status.FinalFileVerified || status.FinalFileError == "" || status.CompletedChunks != m.TotalChunks {
				t.Fatalf("pending history index advertised completion: %+v", status)
			}
			actual, _ := os.ReadFile(out)
			if !bytes.Equal(actual, data) {
				t.Fatal("expected verified publication before final index fault")
			}
			if _, err := h.Current("output"); !errors.Is(err, versionstore.ErrPending) {
				t.Fatalf("pending history was current: %v", err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			fail = false
			// Restart independently: the missing stage must be reopened readonly,
			// including v4 k-of-n payload completion, and finish only local work.
			restored, err := NewStoreWithOptions(out, []byte(testSecret), o, m)
			if err != nil {
				t.Fatalf("reopen pending final history: %v", err)
			}
			defer restored.Close()
			status, _ = restored.SessionStatus(m.SessionID)
			if !status.FinalFileVerified || status.FinalFileError != "" || restored.writer != nil {
				t.Fatalf("history-only recovery: %+v", status)
			}
			if version == 4 && len(status.VerifiedChunks) != 2 {
				t.Fatalf("invented parity upload after history restart: %+v", status)
			}
			versions, err := h.List("output")
			if err != nil || len(versions) != 2 || versions[0].Hash != transfercrypto.BLAKE3Hex(old) {
				t.Fatalf("old history lost: %+v %v", versions, err)
			}
		})
	}
}
