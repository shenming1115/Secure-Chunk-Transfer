package receiver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

func receiverDataPath(out string) string {
	if _, err := os.Stat(out + ".partial"); err == nil {
		return out + ".partial"
	}
	return out
}

func TestReceiverStagesUntilVerifiedAndPreservesPreviousFinal(t *testing.T) {
	m, data := testManifest(t, []byte("a new atomic file revision"), 5)
	out := filepath.Join(t.TempDir(), "out.bin")
	old := []byte("previous valid published revision")
	if err := os.WriteFile(out, old, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(out, []byte(testSecret), m)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for i := 0; i < m.TotalChunks; i++ {
		if i < m.TotalChunks-1 {
			b, _ := os.ReadFile(out)
			if !bytes.Equal(b, old) {
				t.Fatal("previous final modified before commit")
			}
		}
		resp := store.VerifyAndWrite(uploadFromManifest(m, data, i))
		if resp.Status != protocol.ResultAccepted {
			t.Fatalf("chunk %d: %+v", i, resp)
		}
	}
	b, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(b, data) {
		t.Fatalf("final output: %q %v", b, err)
	}
	if _, err := os.Stat(out + ".partial"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging not committed: %v", err)
	}
	status, _ := store.SessionStatus(m.SessionID)
	if !status.FinalFileVerified {
		t.Fatal("missing completion status")
	}
}

func TestReceiverPublishFailureIsStorageFailureAndRetryCommits(t *testing.T) {
	m, data := testManifest(t, []byte("publication failure"), 64)
	out := filepath.Join(t.TempDir(), "out.bin")
	old := []byte("old valid file")
	_ = os.WriteFile(out, old, 0o600)
	store, err := NewStoreWithOptions(out, []byte(testSecret), StoreOptions{Publish: func(string, string) error { return errors.New("injected publication error") }}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	req := uploadFromManifest(m, data, 0)
	resp := store.VerifyAndWrite(req)
	if resp.Reason != string(protocol.RejectWriteFailed) || resp.FinalFileVerified {
		t.Fatalf("failure classified as integrity or success: %+v", resp)
	}
	b, _ := os.ReadFile(out)
	if !bytes.Equal(b, old) {
		t.Fatal("publication failure changed old output")
	}
	store.publish = storageutil.AtomicReplace
	if resp := store.VerifyAndWrite(req); resp.Status != protocol.ResultAccepted || !resp.FinalFileVerified {
		t.Fatalf("publication retry: %+v", resp)
	}
}

func TestReceiverStatusRetriesPendingPublishWithoutPayloadReplay(t *testing.T) {
	m, data := testManifest(t, []byte("commit without retransferring verified payload"), 64)
	out := filepath.Join(t.TempDir(), "out.bin")
	old := []byte("old published bytes")
	_ = os.WriteFile(out, old, 0o600)
	failPublish := true
	store, err := NewStoreWithOptions(out, []byte(testSecret), StoreOptions{Publish: func(source, destination string) error {
		if failPublish {
			return errors.New("injected publication failure")
		}
		return storageutil.AtomicReplace(source, destination)
	}}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if resp := store.VerifyAndWrite(uploadFromManifest(m, data, 0)); resp.Reason != string(protocol.RejectWriteFailed) {
		t.Fatalf("injected publish result: %+v", resp)
	}
	for i := 0; i < 2; i++ {
		status, _ := store.SessionStatus(m.SessionID)
		if status.CompletedChunks != m.TotalChunks || status.FinalFileVerified || status.FinalFileError == "" || status.ActualFinalFileHash != m.FinalFileHash {
			t.Fatalf("uncommitted bitmap advertised success: %+v", status)
		}
		if !transfercrypto.VerifyStatusSignature([]byte(testSecret), status.AuthFields(), status.Signature) {
			t.Fatal("pending status authentication failed")
		}
		b, _ := os.ReadFile(out)
		if !bytes.Equal(b, old) {
			t.Fatal("failed status commit changed old output")
		}
	}
	failPublish = false
	status, _ := store.SessionStatus(m.SessionID)
	if !status.FinalFileVerified || status.Lifecycle != "completed" || status.FinalFileError != "" {
		t.Fatalf("status-only publish retry: %+v", status)
	}
	b, _ := os.ReadFile(out)
	if !bytes.Equal(b, data) {
		t.Fatal("status-only retry did not publish verified bytes")
	}
	if !transfercrypto.VerifyStatusSignature([]byte(testSecret), status.AuthFields(), status.Signature) {
		t.Fatal("completed status authentication failed")
	}
}

func TestReceiverStatusRetriesFailedLedgerCommitWithoutPayloadReplay(t *testing.T) {
	m, data := testManifest(t, []byte("ledger durability without payload replay"), 64)
	out := filepath.Join(t.TempDir(), "out.bin")
	store, err := NewStore(out, []byte(testSecret), m)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	goodLedger := store.ledgerPath
	badLedger := filepath.Join(filepath.Dir(out), "injected-ledger-directory")
	if err := os.Mkdir(badLedger, 0o700); err != nil {
		t.Fatal(err)
	}
	store.ledgerPath = badLedger // Atomic file replacement cannot replace a directory.
	if resp := store.VerifyAndWrite(uploadFromManifest(m, data, 0)); resp.Reason != string(protocol.RejectWriteFailed) || resp.FinalFileVerified {
		t.Fatalf("injected ledger result: %+v", resp)
	}
	for i := 0; i < 2; i++ {
		status, _ := store.SessionStatus(m.SessionID)
		if status.CompletedChunks != m.TotalChunks || status.FinalFileVerified || status.FinalFileError == "" {
			t.Fatalf("failed ledger advertised durable completion: %+v", status)
		}
		if !transfercrypto.VerifyStatusSignature([]byte(testSecret), status.AuthFields(), status.Signature) {
			t.Fatal("pending ledger status authentication failed")
		}
	}
	store.ledgerPath = goodLedger
	status, _ := store.SessionStatus(m.SessionID)
	if !status.FinalFileVerified || status.FinalFileError != "" {
		t.Fatalf("status-only ledger retry: %+v", status)
	}
	b, err := os.ReadFile(goodLedger)
	if err != nil {
		t.Fatal(err)
	}
	var ledger receiverLedger
	if err := json.Unmarshal(b, &ledger); err != nil {
		t.Fatal(err)
	}
	if !ledger.Sessions[m.SessionID].FinalVerified {
		t.Fatal("completed status preceded durable ledger")
	}
	if store.staged {
		t.Fatal("status retry copied already-published file back to staging")
	}
}

func TestReceiverV3StatusRetriesFailedLedgerCommitWithoutPayloadReplay(t *testing.T) {
	data := []byte("v3 ledger retry keeps verified published bytes")
	dir := t.TempDir()
	source := filepath.Join(dir, "source.bin")
	if err := os.WriteFile(source, data, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := manifest.GenerateV3(context.Background(), source, 64, "session-v3", "1", "hmac-default", []byte(testSecret), manifest.GenerateOptions{VerificationMode: manifest.VerificationFullList})
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out.bin")
	store, err := NewStore(out, []byte(testSecret), m)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	goodLedger := store.ledgerPath
	badLedger := filepath.Join(dir, "injected-ledger-directory")
	if err := os.Mkdir(badLedger, 0o700); err != nil {
		t.Fatal(err)
	}
	store.ledgerPath = badLedger
	chunk := m.Chunks[0]
	req := uploadFromManifest(m, data, 0)
	req.PlaintextSize, req.PlaintextHash, req.PayloadHash, req.AEADNonce = chunk.PlaintextSize, chunk.PlaintextHash, chunk.PayloadHash, chunk.AEADNonce
	req.MerkleProof = chunk.MerkleProof
	if resp := store.VerifyAndWrite(req); resp.Reason != string(protocol.RejectWriteFailed) || resp.FinalFileVerified {
		t.Fatalf("v3 ledger fault: %+v", resp)
	}
	status, _ := store.SessionStatus(m.SessionID)
	if status.CompletedChunks != 1 || status.FinalFileVerified || status.FinalFileError == "" || store.staged {
		t.Fatalf("v3 discarded verified evidence needed to retry commit: %+v", status)
	}
	if _, ok := store.usedNonce[m.SessionID][chunk.Nonce]; !ok {
		t.Fatal("v3 released nonce for correctly verified published bytes")
	}
	store.ledgerPath = goodLedger
	status, _ = store.SessionStatus(m.SessionID)
	if !status.FinalFileVerified || status.FinalFileError != "" {
		t.Fatalf("v3 status-only retry: %+v", status)
	}
	if !transfercrypto.VerifyStatusSignature([]byte(testSecret), status.AuthFields(), status.Signature) {
		t.Fatal("v3 retry status authentication failed")
	}
}

func TestReceiverPostRenameDurabilityFailureKeepsReadonlyHandleAndRetries(t *testing.T) {
	m, data := testManifest(t, []byte("published but directory sync pending"), 64)
	out := filepath.Join(t.TempDir(), "out.bin")
	store, err := NewStoreWithOptions(out, []byte(testSecret), StoreOptions{Publish: func(source, destination string) error {
		if err := storageutil.AtomicReplace(source, destination); err != nil {
			return err
		}
		return errors.New("injected post-rename durability error")
	}}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	req := uploadFromManifest(m, data, 0)
	resp := store.VerifyAndWrite(req)
	if resp.Reason != string(protocol.RejectWriteFailed) || resp.FinalFileVerified || store.out == nil || store.staged || !store.publishPending {
		t.Fatalf("pending publish state: %+v", resp)
	}
	if _, err := store.out.WriteAt([]byte("x"), 0); err == nil {
		t.Fatal("published file reopened writable")
	}
	if resp := store.VerifyAndWrite(req); resp.Status != protocol.ResultAccepted || !resp.FinalFileVerified {
		t.Fatalf("durability retry: %+v", resp)
	}
}

func TestReceiverDiskFailureDoesNotPublishAndCompletedRestartNeedsNoCopy(t *testing.T) {
	m, data := testManifest(t, []byte("disk space preflight"), 64)
	out := filepath.Join(t.TempDir(), "out.bin")
	store, err := NewStore(out, []byte(testSecret), m)
	if err != nil {
		t.Fatal(err)
	}
	store.spaceCheck = func(string, uint64) error { return storageutil.ErrInsufficientSpace }
	req := uploadFromManifest(m, data, 0)
	if resp := store.VerifyAndWrite(req); resp.Reason != string(protocol.RejectWriteFailed) {
		t.Fatalf("disk failure: %+v", resp)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("disk failure published output")
	}
	store.spaceCheck = storageutil.CheckSpace
	if resp := store.VerifyAndWrite(req); !resp.FinalFileVerified {
		t.Fatalf("complete: %+v", resp)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	metadata, err := estimateLedgerBytes(m)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := NewStoreWithOptions(out, []byte(testSecret), StoreOptions{SpaceCheck: func(_ string, need uint64) error {
		if need > uint64(DefaultMinFreeDiskBytes)+resourceMetadataBytes+metadata {
			t.Fatalf("completed restore requested payload allocation: %d", need)
		}
		return nil
	}}, m)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	status, _ := restored.SessionStatus(m.SessionID)
	if !status.FinalFileVerified || restored.staged {
		t.Fatalf("completed restore: %+v", status)
	}
}

func TestReceiverInitialDiskFailureLeavesNoUnownedStagingAndCanRetry(t *testing.T) {
	m, data := testManifest(t, []byte("retry after disk preflight"), 64)
	out := filepath.Join(t.TempDir(), "out.bin")
	old := []byte("previous final")
	_ = os.WriteFile(out, old, 0o600)
	if store, err := NewStoreWithOptions(out, []byte(testSecret), StoreOptions{SpaceCheck: func(string, uint64) error { return storageutil.ErrInsufficientSpace }}, m); err == nil {
		_ = store.Close()
		t.Fatal("disk preflight did not fail")
	}
	if _, err := os.Stat(out + ".partial"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed constructor left unowned partial: %v", err)
	}
	before, _ := os.ReadFile(out)
	if !bytes.Equal(before, old) {
		t.Fatal("failed constructor changed old output")
	}
	store, err := NewStore(out, []byte(testSecret), m)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if resp := store.VerifyAndWrite(uploadFromManifest(m, data, 0)); !resp.FinalFileVerified {
		t.Fatalf("constructor retry: %+v", resp)
	}
}

func TestReceiverLedgerMetadataTamperFailsClosed(t *testing.T) {
	m, data := testManifest(t, []byte("manifest metadata remains authenticated"), 5)
	out := filepath.Join(t.TempDir(), "out.bin")
	store, err := NewStore(out, []byte(testSecret), m)
	if err != nil {
		t.Fatal(err)
	}
	if resp := store.VerifyAndWrite(uploadFromManifest(m, data, 0)); resp.Status != protocol.ResultAccepted {
		t.Fatal(resp)
	}
	_ = store.Close()
	path := out + ".ledger.json"
	b, _ := os.ReadFile(path)
	var ledger receiverLedger
	_ = json.Unmarshal(b, &ledger)
	saved := ledger.Sessions[m.SessionID]
	saved.ManifestDigest = "tampered"
	ledger.Sessions[m.SessionID] = saved
	b, _ = json.Marshal(ledger)
	_ = os.WriteFile(path, b, 0o600)
	if reopened, err := NewStore(out, []byte(testSecret), m); err == nil {
		_ = reopened.Close()
		t.Fatal("tampered manifest identity accepted")
	}
}

func TestReceiverRejectsUnownedPartialAndPathAliases(t *testing.T) {
	m, _ := testManifest(t, []byte("ownership"), 4)
	out := filepath.Join(t.TempDir(), "out.bin")
	original := []byte("unrelated user partial")
	_ = os.WriteFile(out+".partial", original, 0o600)
	if store, err := NewStore(out, []byte(testSecret), m); err == nil {
		_ = store.Close()
		t.Fatal("unowned partial opened")
	}
	b, _ := os.ReadFile(out + ".partial")
	if !bytes.Equal(b, original) {
		t.Fatal("unowned partial modified")
	}
	if store, err := NewStoreWithOptions(out, []byte(testSecret), StoreOptions{LedgerPath: out}, m); err == nil {
		_ = store.Close()
		t.Fatal("output and ledger alias accepted")
	}
}

func TestReceiverLegacyLedgerMigrationRetainsBackupAndRepairsMissingChunk(t *testing.T) {
	m, data := testManifest(t, []byte("legacy migration repair"), 5)
	out := filepath.Join(t.TempDir(), "out.bin")
	store, err := NewStore(out, []byte(testSecret), m)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if resp := store.VerifyAndWrite(uploadFromManifest(m, data, i)); resp.Status != protocol.ResultAccepted {
			t.Fatal(resp)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	ledgerPath := out + ".ledger.json"
	b, _ := os.ReadFile(ledgerPath)
	var ledger receiverLedger
	_ = json.Unmarshal(b, &ledger)
	ledger.Version, ledger.StagingFile = 2, ""
	legacy, _ := json.Marshal(ledger)
	_ = os.WriteFile(ledgerPath, legacy, 0o600)
	if err := os.Rename(out+".partial", out); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(out, os.O_RDWR, 0o600)
	_ = f.Truncate(m.Chunks[0].Size)
	_ = f.Close()
	restored, err := NewStore(out, []byte(testSecret), m)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	backup, err := os.ReadFile(ledgerPath + ".pre-staging-v2.json")
	if err != nil || !bytes.Equal(backup, legacy) {
		t.Fatalf("migration backup: %v", err)
	}
	status, _ := restored.SessionStatus(m.SessionID)
	if status.CompletedChunks != 1 || len(status.VerifiedChunks) != 1 || status.VerifiedChunks[0] != 0 {
		t.Fatalf("valid and missing chunk classification: %+v", status)
	}
	req := uploadFromManifest(m, data, 1)
	req.Attempt = 2
	req.AssignmentSignature = signTestAssignment(req)
	if resp := restored.VerifyAndWrite(req); resp.Status != protocol.ResultAccepted {
		t.Fatalf("missing chunk retry: %+v", resp)
	}
	old, _ := os.ReadFile(out)
	if !bytes.Equal(old, data[:m.Chunks[0].Size]) {
		t.Fatal("legacy output changed before full commit")
	}
}
