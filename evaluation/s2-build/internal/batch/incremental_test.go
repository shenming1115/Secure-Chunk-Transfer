package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
)

func populateIncrementalDestination(t *testing.T, f fixture) {
	t.Helper()
	for _, e := range f.plan.Entries {
		data, err := os.ReadFile(filepath.Join(f.source, filepath.FromSlash(e.RelativePath)))
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(f.dest, filepath.FromSlash(e.RelativePath))
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIncrementalOnlyCurrentContentCanSkip(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "alpha", "nested/b": "bravo"})
	populateIncrementalDestination(t, f)
	countWork := func() int {
		t.Helper()
		work := 0
		for _, e := range f.plan.Entries {
			matched, err := InspectIncrementalTarget(f.dest, e)
			if err != nil {
				t.Fatal(err)
			}
			if !matched {
				work++
			}
		}
		return work
	}
	if n := countWork(); n != 0 {
		t.Fatalf("unchanged directory has %d transfer entries", n)
	}
	e := f.plan.Entries[0]
	target := filepath.Join(f.dest, filepath.FromSlash(e.RelativePath))
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("wrong"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(target, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if n := countWork(); n != 1 {
		t.Fatalf("same-size/mtime corruption has %d transfer entries", n)
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if n := countWork(); n != 1 {
		t.Fatalf("missing target has %d transfer entries", n)
	}
}

func TestIncrementalSourceDeletionPreservesDestination(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "alpha", "removed": "still keep target"})
	populateIncrementalDestination(t, f)
	if err := os.Remove(filepath.Join(f.source, "removed")); err != nil {
		t.Fatal(err)
	}
	next, err := Prepare(context.Background(), PrepareOptions{SourceRoot: f.source, StateRoot: filepath.Join(f.root, "next-state"), ChunkSize: 4, MaxInFlight: 1}, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	if len(next.Entries) != 1 || next.Entries[0].RelativePath != "a" {
		t.Fatalf("unexpected next snapshot: %+v", next.Entries)
	}
	matched, err := InspectIncrementalTarget(f.dest, next.Entries[0])
	if err != nil || !matched {
		t.Fatalf("retained target not reusable: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(f.dest, "removed"))
	if err != nil || string(data) != "still keep target" {
		t.Fatalf("source deletion changed destination: %q %v", data, err)
	}
}

func TestIncrementalStableHashDetectsConcurrentContentAndPathChange(t *testing.T) {
	for _, kind := range []string{"same-metadata-write", "replace-path", "delete-path"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			target := filepath.Join(root, "a")
			if err := os.WriteFile(target, []byte("alpha"), 0600); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			var mutationErr error
			_, _, err = hashStableFile(root, "a", func() {
				if kind == "delete-path" {
					mutationErr = os.Remove(target)
					return
				}
				if kind == "replace-path" {
					if renameErr := os.Rename(target, filepath.Join(root, "old")); renameErr != nil {
						mutationErr = renameErr
						return
					}
				}
				if err := os.WriteFile(target, []byte("bravo"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(target, info.ModTime(), info.ModTime()); err != nil {
					t.Fatal(err)
				}
			})
			if mutationErr != nil {
				t.Fatalf("shared verification reader blocked the required actual mutation: %v", mutationErr)
			}
			if err == nil {
				t.Fatal("changed file accepted as stable content")
			}
			if errors.Is(err, ErrVerificationTargetMissing) {
				t.Fatal("concurrent deletion was treated as initial absence")
			}
		})
	}
}

func TestIncrementalStableHashPinsObservedIdentityBeforeOpen(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "a")
	if err := os.WriteFile(target, []byte("alpha"), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = hashStableFileWithHooks(root, "a", stableHashHooks{beforeOpen: func() {
		if err := os.Rename(target, filepath.Join(root, "old")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte("alpha"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(target, info.ModTime(), info.ModTime()); err != nil {
			t.Fatal(err)
		}
	}})
	if err == nil {
		t.Fatal("replacement with identical bytes and metadata changed the observed identity")
	}
}

func incrementalFixtureHandler(t *testing.T, f fixture, skipped bool, store *receiver.Store) http.Handler {
	t.Helper()
	e := f.plan.Entries[0]
	m, err := LoadFile(f.state, e, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	o := IncrementalHandlerOptions{Plan: f.plan, Entry: e, Manifest: m, DestinationRoot: f.dest, ReceiverID: "local-receiver", Secret: f.secret, Skipped: skipped}
	if store != nil {
		o.Handler = store.Handler()
		o.Status = store.SessionStatus
	}
	h, err := NewIncrementalHandler(o)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func pollIncremental(t *testing.T, h http.Handler, e Entry, challenge string) (*httptest.ResponseRecorder, IncrementalStatus) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/status?session_id="+e.SessionID+"&"+VerificationNonceQuery+"="+challenge, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var status IncrementalStatus
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
			t.Fatal(err)
		}
	}
	return w, status
}

func TestIncrementalProofFreshRequestAndCurrentTarget(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "alpha"})
	populateIncrementalDestination(t, f)
	e := f.plan.Entries[0]
	h := incrementalFixtureHandler(t, f, true, nil)
	challenge := strings.Repeat("a", 64)
	w, s := pollIncremental(t, h, e, challenge)
	if w.Code != http.StatusOK || s.Verification == nil || s.Verification.Disposition != VerificationExistingReuse || s.CryptoTimingComplete {
		t.Fatalf("bad current-content response: %d %s", w.Code, w.Body.String())
	}
	if err := VerifyFileVerification(f.plan, e, s.SessionStatus, s.Verification, "local-receiver", challenge, f.secret, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := VerifyFileVerification(f.plan, e, s.SessionStatus, s.Verification, "local-receiver", strings.Repeat("b", 64), f.secret, time.Now()); err == nil {
		t.Fatal("old request proof replay accepted")
	}
	if err := VerifyFileVerification(f.plan, e, s.SessionStatus, s.Verification, "other-receiver", challenge, f.secret, time.Now()); err == nil {
		t.Fatal("foreign Receiver identity accepted")
	}
	changed := *s.Verification
	changed.Disposition = VerificationTransferred
	if err := VerifyFileVerification(f.plan, e, s.SessionStatus, &changed, "local-receiver", challenge, f.secret, time.Now()); err == nil {
		t.Fatal("tampered reuse provenance accepted")
	}
	other := *f.plan
	other.BatchID = "foreign-batch"
	if err := VerifyFileVerification(&other, e, s.SessionStatus, s.Verification, "local-receiver", challenge, f.secret, time.Now()); err == nil {
		t.Fatal("proof from earlier plan accepted")
	}
	target := filepath.Join(f.dest, "a")
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("wrong"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(target, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	w, _ = pollIncremental(t, h, e, strings.Repeat("b", 64))
	if w.Code != http.StatusConflict {
		t.Fatalf("cached skipped status accepted changed target: %d %s", w.Code, w.Body.String())
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	w, _ = pollIncremental(t, h, e, strings.Repeat("c", 64))
	if w.Code != http.StatusConflict {
		t.Fatalf("cached skipped status accepted missing target: %d", w.Code)
	}
}

func incrementalUpload(m *manifest.Manifest, data, secret []byte, index int) receiver.UploadRequest {
	c := m.Chunks[index]
	r := receiver.UploadRequest{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ChunkIndex: index, Attempt: 1, AgentID: "test-agent", AssignedAgent: "test-agent", Offset: c.Offset, Size: c.Size, BLAKE3Hash: c.BLAKE3Hash, Nonce: c.Nonce, HMACSignature: c.HMACSignature, Data: append([]byte(nil), data[c.Offset:c.Offset+c.Size]...)}
	r.AssignmentSignature = transfercrypto.SignAssignment(secret, transfercrypto.AssignmentAuthFields{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ChunkIndex: index, Attempt: 1, AssignedAgent: r.AssignedAgent})
	return r
}

func TestIncrementalResumeCannotSkipPartialAndRechecksPublishedStore(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "abcdefgh"})
	e := f.plan.Entries[0]
	m, err := LoadFile(f.state, e, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(f.dest, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(f.dest, "a")
	options := receiver.StoreOptions{LedgerPath: filepath.Join(f.state, "files", e.TaskID, "receiver.ledger.json"), StagingPath: filepath.Join(f.dest, stagingRelativePath(e))}
	store, err := receiver.NewStoreWithOptions(target, f.secret, options, m)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("abcdefgh")
	if r := store.VerifyAndWrite(incrementalUpload(m, data, f.secret, 0)); r.Status != protocol.ResultAccepted {
		t.Fatalf("first block: %+v", r)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if matched, err := InspectIncrementalTarget(f.dest, e); err != nil || matched {
		t.Fatalf("partial ledger falsely reused: %v", err)
	}
	store, err = receiver.NewStoreWithOptions(target, f.secret, options, m)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	h := incrementalFixtureHandler(t, f, false, store)
	w, s := pollIncremental(t, h, e, strings.Repeat("a", 64))
	if w.Code != http.StatusOK || s.FinalFileVerified || s.Verification != nil || s.CompletedChunks != 1 {
		t.Fatalf("incomplete resume claimed proof: %d %+v", w.Code, s)
	}
	if r := store.VerifyAndWrite(incrementalUpload(m, data, f.secret, 1)); !r.FinalFileVerified {
		t.Fatalf("last block: %+v", r)
	}
	w, s = pollIncremental(t, h, e, strings.Repeat("b", 64))
	if w.Code != http.StatusOK || s.Verification == nil || s.Verification.Disposition != VerificationTransferred {
		t.Fatalf("committed file missing fresh proof: %d %+v", w.Code, s)
	}
	if err := os.WriteFile(target, []byte("changed!"), 0600); err != nil {
		t.Fatal(err)
	}
	w, _ = pollIncremental(t, h, e, strings.Repeat("c", 64))
	if w.Code != http.StatusConflict {
		t.Fatalf("cached Store final flag accepted mutation: %d", w.Code)
	}
}

func TestIncrementalRejectsUnsafeTargetAndInvalidNonce(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "alpha"})
	populateIncrementalDestination(t, f)
	e := f.plan.Entries[0]
	e.RelativePath = "../a"
	if _, err := InspectIncrementalTarget(f.dest, e); err == nil {
		t.Fatal("traversal accepted")
	}
	e = f.plan.Entries[0]
	if err := os.Remove(filepath.Join(f.dest, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(f.dest, "a"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectIncrementalTarget(f.dest, e); err == nil {
		t.Fatal("directory accepted as file")
	}
	h := incrementalFixtureHandler(t, f, true, nil)
	w, _ := pollIncremental(t, h, e, "short")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid nonce accepted: %d", w.Code)
	}
}

func TestIncrementalHelperEnforcesSignedReusePolicy(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "alpha"})
	populateIncrementalDestination(t, f)
	e := f.plan.Entries[0]
	m, err := LoadFile(f.state, e, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	f.plan.Security = &SecurityPolicy{ReceiverID: "trusted-receiver", AllowIncrementalReuse: false}
	f.plan.MAC = planMAC(f.plan, f.secret)
	o := IncrementalHandlerOptions{Plan: f.plan, Entry: e, Manifest: m, DestinationRoot: f.dest, ReceiverID: "trusted-receiver", Secret: f.secret, Skipped: true}
	if _, err := NewIncrementalHandler(o); err == nil {
		t.Fatal("reuse accepted when signed policy forbids it")
	}
	f.plan.Security.AllowIncrementalReuse = true
	f.plan.MAC = planMAC(f.plan, f.secret)
	o.ReceiverID = "other-receiver"
	if _, err := NewIncrementalHandler(o); err == nil {
		t.Fatal("Receiver identity differs from signed policy")
	}
	o.ReceiverID = "trusted-receiver"
	if _, err := NewIncrementalHandler(o); err != nil {
		t.Fatal(err)
	}
}

func TestIncrementalV4ReuseProvesPlaintextWithoutAgentShards(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "file")
	if err := os.WriteFile(source, []byte("erasure plaintext content"), 0600); err != nil {
		t.Fatal(err)
	}
	secret := []byte("erasure-proof-test")
	m, err := manifest.GenerateErasureV4(context.Background(), source, 4, "reuse-session", "1", "hmac-default", secret, bytes.Repeat([]byte{2}, 32), manifest.VerificationMerkleRoot, erasure.Profile{DataShards: 2, ParityShards: 1})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	status := existingContentStatus(m, secret, now, now.Add(time.Hour))
	if status.Version != 4 || len(status.VerifiedChunks) != 0 || len(status.SatisfiedChunks) != m.TotalChunks || status.CompletedChunks != m.TotalChunks || !status.FinalFileVerified || status.CryptoTimingComplete {
		t.Fatalf("incorrect v4 content reuse: %+v", status)
	}
	if !transfercrypto.VerifyStatusSignature(secret, status.AuthFields(), status.Signature) {
		t.Fatal("v4 reuse status signature invalid")
	}
	for _, g := range status.ErasureGroups {
		if !g.Reconstructed || g.VerifiedShards != 0 {
			t.Fatalf("reuse claimed Agent shards: %+v", g)
		}
	}
}
