package versionstore

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

func historyOptions(t *testing.T) Options {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "target")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	return Options{Directory: filepath.Join(base, "history"), Root: root, ReceiverID: "receiver-one", Secret: []byte(strings.Repeat("history-independent-key-", 2)), ResolvePath: testResolve}
}
func testResolve(root, rel string) (string, error) {
	p := filepath.Join(root, filepath.FromSlash(rel))
	if rel == "" || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, "../") || strings.Contains(rel, "\\") {
		return "", ErrConflict
	}
	if err := storageutil.CheckTrustedPath(p); err != nil {
		return "", err
	}
	return p, nil
}
func writeSync(t *testing.T, path, data string) {
	t.Helper()
	f, e := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.WriteString(data); e != nil {
		t.Fatal(e)
	}
	if e = f.Sync(); e != nil {
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
}
func metadata(data, version string) Metadata {
	return Metadata{FileID: "file", FileVersion: version, ManifestDigest: transfercrypto.BLAKE3Hex([]byte("manifest-" + version)), SessionID: "session-" + version, Hash: transfercrypto.BLAKE3Hex([]byte(data)), Size: int64(len(data))}
}
func publishTest(t *testing.T, h *Store, data, version string) (Version, error) {
	t.Helper()
	target := filepath.Join(h.o.Root, "file.bin")
	stage := target + ".partial"
	writeSync(t, stage, data)
	lease, e := storageutil.AcquireWriterLock(target)
	if e != nil {
		return Version{}, e
	}
	defer lease.Close()
	return h.Publish(context.Background(), "file.bin", stage, metadata(data, version), lease)
}
func assertTarget(t *testing.T, o Options, want string) {
	t.Helper()
	b, e := storageutil.ReadFile(filepath.Join(o.Root, "file.bin"))
	if e != nil || string(b) != want {
		t.Fatalf("target contents %q, want %q: %v", b, want, e)
	}
}

func TestHistoryPublishRollbackAndCAS(t *testing.T) {
	o := historyOptions(t)
	writeSync(t, filepath.Join(o.Root, "file.bin"), "old-local")
	h, e := Open(o)
	if e != nil {
		t.Fatal(e)
	}
	current, e := publishTest(t, h, "new-transfer", "2")
	if e != nil {
		t.Fatal(e)
	}
	if current.Generation != 2 || current.SourceKind != "transfer" {
		t.Fatalf("unexpected current: %+v", current)
	}
	versions, e := h.List("file.bin")
	if e != nil || len(versions) != 2 {
		t.Fatalf("history list: %v %v", versions, e)
	}
	old := versions[0]
	if old.SourceKind != "local-snapshot" || old.ManifestDigest != "" || old.Current {
		t.Fatalf("local bytes claimed Sender provenance: %+v", old)
	}
	if _, e = h.VerifyVersion("file.bin", old.ID); e != nil {
		t.Fatal(e)
	}
	r := RollbackRequest{RelativePath: "file.bin", VersionID: old.ID, ExpectedGeneration: current.Generation, ExpectedCurrentHash: current.Hash}
	restored, e := h.Rollback(context.Background(), r)
	if e != nil {
		t.Fatal(e)
	}
	if restored.Generation != 3 || restored.SourceKind != "rollback" || restored.RestoredFrom != old.ID || !restored.Current {
		t.Fatalf("unexpected rollback: %+v", restored)
	}
	assertTarget(t, o, "old-local")
	if _, e = h.Rollback(context.Background(), r); !errors.Is(e, ErrConflict) {
		t.Fatalf("stale rollback repeated: %v", e)
	}
	versions, e = h.List("file.bin")
	if e != nil || len(versions) != 3 {
		t.Fatalf("rollback lost previous current: %v %v", versions, e)
	}
	if _, e = h.VerifyVersion("file.bin", current.ID); e != nil {
		t.Fatal(e)
	}
	bad := o
	bad.Secret = []byte(strings.Repeat("different-key", 4))
	if _, e = Open(bad); !errors.Is(e, ErrCorrupt) {
		t.Fatalf("wrong history key accepted: %v", e)
	}
	bad = o
	bad.ReceiverID = "other-receiver"
	if _, e = Open(bad); !errors.Is(e, ErrCorrupt) {
		t.Fatalf("wrong Receiver accepted: %v", e)
	}
	encoded, _ := json.Marshal(versions)
	if strings.Contains(string(encoded), o.Root) || strings.Contains(string(encoded), string(o.Secret)) {
		t.Fatal("public versions exposed paths or key")
	}
}

func TestHistoryCanceledPendingRollbackNeedsExplicitAuthenticatedRetry(t *testing.T) {
	o := historyOptions(t)
	writeSync(t, filepath.Join(o.Root, "file.bin"), "prior-local")
	h, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	current, err := publishTest(t, h, "transferred-new", "2")
	if err != nil {
		t.Fatal(err)
	}
	versions, err := h.List("file.bin")
	if err != nil {
		t.Fatal(err)
	}
	r := RollbackRequest{RelativePath: "file.bin", VersionID: versions[0].ID, ExpectedGeneration: current.Generation, ExpectedCurrentHash: current.Hash}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.o.Persist = func(path, pattern string, value any) error {
		err := storageutil.WriteJSON(path, pattern, value)
		if f, ok := value.(*fileIndex); ok && err == nil && f.Pending != nil && f.Pending.New.SourceKind == "rollback" && f.Pending.OldComplete {
			cancel()
		}
		return err
	}
	if v, err := h.Rollback(ctx, r); !errors.Is(err, context.Canceled) || v.Current {
		t.Fatalf("canceled operation claimed completion: %+v %v", v, err)
	}
	assertTarget(t, o, "transferred-new")
	if _, err := h.List("file.bin"); !errors.Is(err, ErrPending) {
		t.Fatalf("canceled pending intent was silently complete: %v", err)
	}
	wrong := r
	wrong.VersionID = current.ID
	if _, err := h.Rollback(context.Background(), wrong); !errors.Is(err, ErrPending) {
		t.Fatalf("unrelated intent adopted canceled transaction: %v", err)
	}
	h.o.Persist = storageutil.WriteJSON
	// The management handler requires a new signed nonce for this explicit
	// retry. The trusted backend still rechecks real blobs and target CAS.
	v, err := h.Rollback(context.Background(), r)
	if err != nil || !v.Current || v.Generation != current.Generation+1 {
		t.Fatalf("explicit rollback retry: %+v %v", v, err)
	}
	assertTarget(t, o, "prior-local")
}

func TestHistoryQuotaChargesOutsideRollbackOrphansAndRecoveryCopies(t *testing.T) {
	o := historyOptions(t)
	o.MaxTotalBytes = 4 << 20
	writeSync(t, filepath.Join(o.Root, "file.bin"), "old-local")
	h, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	current, err := publishTest(t, h, "new", "2")
	if err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(o.Root, ".history-rollback-unknown-user-file")
	writeSync(t, orphan, strings.Repeat("x", 2<<20))
	versions, err := h.List("file.bin")
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.Rollback(context.Background(), RollbackRequest{RelativePath: "file.bin", VersionID: versions[0].ID, ExpectedGeneration: current.Generation, ExpectedCurrentHash: current.Hash})
	if !errors.Is(err, ErrCapacity) {
		t.Fatalf("outside orphan evaded global quota: %v", err)
	}
	assertTarget(t, o, "new")
	if info, err := os.Stat(orphan); err != nil || info.Size() != 2<<20 {
		t.Fatal("unknown orphan was deleted")
	}
}

func TestHistoryRollbackRejectsBusyChangedExpiredAndCorrupt(t *testing.T) {
	for _, kind := range []string{"busy", "changed", "expired", "corrupt-blob", "corrupt-metadata"} {
		t.Run(kind, func(t *testing.T) {
			o := historyOptions(t)
			if kind == "expired" {
				o.TTL = time.Nanosecond
			}
			h, e := Open(o)
			if e != nil {
				t.Fatal(e)
			}
			first, e := publishTest(t, h, "aaaa", "1")
			if e != nil {
				t.Fatal(e)
			}
			second, e := publishTest(t, h, "bbbb", "2")
			if e != nil {
				t.Fatal(e)
			}
			want := ErrConflict
			target := filepath.Join(o.Root, "file.bin")
			switch kind {
			case "busy":
				l, e := storageutil.AcquireWriterLock(target)
				if e != nil {
					t.Fatal(e)
				}
				defer l.Close()
				want = ErrBusy
			case "changed":
				info, _ := os.Stat(target)
				writeSync(t, target, "cccc")
				_ = os.Chtimes(target, info.ModTime(), info.ModTime())
			case "expired":
				want = ErrExpired
			case "corrupt-blob":
				writeSync(t, h.blob("file.bin", first.ID), "dddd")
				want = ErrCorrupt
			case "corrupt-metadata":
				f, e := h.load("file.bin")
				if e != nil {
					t.Fatal(e)
				}
				f.History[0].Hash = transfercrypto.BLAKE3Hex([]byte("spoof"))
				if e = storageutil.WriteJSON(h.indexPath("file.bin"), ".tamper-", f); e != nil {
					t.Fatal(e)
				}
				want = ErrCorrupt
			}
			_, e = h.Rollback(context.Background(), RollbackRequest{"file.bin", first.ID, second.Generation, second.Hash})
			if !errors.Is(e, want) {
				t.Fatalf("%s rollback got %v want %v", kind, e, want)
			}
			expected := "bbbb"
			if kind == "changed" {
				expected = "cccc"
			}
			assertTarget(t, o, expected)
		})
	}
}

func TestHistoryPublicationIndexFailureRecover(t *testing.T) {
	for _, kind := range []string{"before-rename", "after-rename", "final-index"} {
		t.Run(kind, func(t *testing.T) {
			o := historyOptions(t)
			writeSync(t, filepath.Join(o.Root, "file.bin"), "old")
			fault := errors.New("injected storage failure")
			if kind != "final-index" {
				o.Publish = func(a, b string) error {
					if kind == "after-rename" {
						if e := storageutil.AtomicReplace(a, b); e != nil {
							return e
						}
					}
					return fault
				}
			} else {
				o.Persist = func(path, prefix string, value any) error {
					if f, ok := value.(*fileIndex); ok && f.Current != nil && f.Pending == nil {
						return fault
					}
					return storageutil.WriteJSON(path, prefix, value)
				}
			}
			h, e := Open(o)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = publishTest(t, h, "new", "2"); !errors.Is(e, fault) {
				t.Fatalf("storage failure hidden: %v", e)
			}
			if _, e = h.Current("file.bin"); !errors.Is(e, ErrPending) {
				t.Fatalf("failed transaction advertised current: %v", e)
			}
			o.Publish = nil
			o.Persist = nil
			restarted, e := Open(o)
			if e != nil {
				t.Fatal(e)
			}
			v, e := restarted.Recover(context.Background(), "file.bin")
			if e != nil || v.Hash != metadata("new", "2").Hash {
				t.Fatalf("recover: %+v %v", v, e)
			}
			assertTarget(t, o, "new")
			list, e := restarted.List("file.bin")
			if e != nil || len(list) != 2 {
				t.Fatalf("recovery duplicated/lost history: %v %v", list, e)
			}
			if _, e = restarted.VerifyVersion("file.bin", list[0].ID); e != nil {
				t.Fatal(e)
			}
			if again, e := restarted.Recover(context.Background(), "file.bin"); e != nil || again.ID != v.ID {
				t.Fatalf("terminal recovery changed version: %+v %v", again, e)
			}
		})
	}
}

func TestHistoryRetentionQuotaAndUnknownAssets(t *testing.T) {
	o := historyOptions(t)
	o.MaxVersionsPerFile = 1
	o.MaxBytesPerFile = 16
	h, e := Open(o)
	if e != nil {
		t.Fatal(e)
	}
	a, e := publishTest(t, h, "aaaa", "1")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = publishTest(t, h, "bbbb", "2"); e != nil {
		t.Fatal(e)
	}
	unknown := filepath.Join(o.Directory, "user-experiment.bin")
	writeSync(t, unknown, "owned-by-user")
	if _, e = publishTest(t, h, "cccc", "3"); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(h.blob("file.bin", a.ID)); !errors.Is(e, os.ErrNotExist) {
		t.Fatalf("retired owned version still present: %v", e)
	}
	b, e := os.ReadFile(unknown)
	if e != nil || string(b) != "owned-by-user" {
		t.Fatal("GC changed an unowned file")
	}
	list, e := h.List("file.bin")
	if e != nil || len(list) != 2 {
		t.Fatalf("per-file bound failed: %d %v", len(list), e)
	}
	// Orphan data counts against the repository cap and is never silently deleted.
	h.o.MaxTotalBytes = int64(2 * indexReserve)
	if e = os.WriteFile(unknown, make([]byte, indexReserve), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = publishTest(t, h, "dddd", "4"); !errors.Is(e, ErrCapacity) {
		t.Fatalf("unknown orphan bypassed quota: %v", e)
	}
	assertTarget(t, o, "cccc")
	if info, e := os.Stat(unknown); e != nil || info.Size() != int64(indexReserve) {
		t.Fatal("quota handling deleted unknown orphan")
	}
	oversized := historyOptions(t)
	oversized.MaxBytesPerFile = 2
	writeSync(t, filepath.Join(oversized.Root, "file.bin"), "keep me")
	store, e := Open(oversized)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = publishTest(t, store, "new", "1"); !errors.Is(e, ErrCapacity) {
		t.Fatalf("unretainable old data was overwritten: %v", e)
	}
	assertTarget(t, oversized, "keep me")
}

func TestHistoryManagementIndependentKeyReplayAndFreshResponse(t *testing.T) {
	o := historyOptions(t)
	h, e := Open(o)
	if e != nil {
		t.Fatal(e)
	}
	r, e := NewManagementRequest(o.Secret, "list", h.RootID(), o.ReceiverID, RollbackRequest{RelativePath: "file.bin"})
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"transfer-key", "receiver", "path", "expired", "future"} {
		bad := r
		switch kind {
		case "transfer-key":
			bad.Signature = SignManagement([]byte("shared-transfer-secret"), bad)
		case "receiver":
			bad.ReceiverID = "spoof"
		case "path":
			bad.Request.RelativePath = "other"
		case "expired":
			bad.IssuedAt = time.Now().Add(-5 * time.Minute)
			bad.Signature = SignManagement(o.Secret, bad)
		case "future":
			bad.IssuedAt = time.Now().Add(time.Hour)
			bad.Signature = SignManagement(o.Secret, bad)
		}
		if e = h.Authorize(bad, time.Now()); !errors.Is(e, ErrUnauthorized) {
			t.Fatalf("%s accepted: %v", kind, e)
		}
	}
	if e = h.Authorize(r, time.Now()); e != nil {
		t.Fatal(e)
	}
	reopened, e := Open(o)
	if e != nil {
		t.Fatal(e)
	}
	if e = reopened.Authorize(r, time.Now()); !errors.Is(e, ErrUnauthorized) {
		t.Fatalf("replay after restart accepted: %v", e)
	}
	response := h.Response(r, nil, nil, "")
	if e = VerifyManagementResponse(o.Secret, r, response, time.Now()); e != nil {
		t.Fatal(e)
	}
	response.Nonce = strings.Repeat("0", 64)
	if e = VerifyManagementResponse(o.Secret, r, response, time.Now()); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("response challenge tamper accepted")
	}
}

func TestHistoryPublicationInterruptedProcess(t *testing.T) {
	if root := os.Getenv("TEST_HISTORY_PROCESS_ROOT"); root != "" {
		key, e := os.ReadFile(os.Getenv("TEST_HISTORY_PROCESS_KEY"))
		if e != nil {
			os.Exit(71)
		}
		o := Options{Root: root, Directory: os.Getenv("TEST_HISTORY_PROCESS_DIRECTORY"), ReceiverID: "receiver-one", Secret: key, ResolvePath: testResolve, Publish: func(a, b string) error {
			if e := storageutil.AtomicReplace(a, b); e != nil {
				return e
			}
			os.Exit(73)
			return nil
		}}
		h, e := Open(o)
		if e != nil {
			os.Exit(72)
		}
		_, _ = publishTest(t, h, "new-process", "2")
		os.Exit(74)
	}
	o := historyOptions(t)
	writeSync(t, filepath.Join(o.Root, "file.bin"), "old-process")
	keyFile := filepath.Join(t.TempDir(), "history.key")
	if e := os.WriteFile(keyFile, o.Secret, 0600); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHistoryPublicationInterruptedProcess$")
	cmd.Env = append(os.Environ(), "TEST_HISTORY_PROCESS_ROOT="+o.Root, "TEST_HISTORY_PROCESS_DIRECTORY="+o.Directory, "TEST_HISTORY_PROCESS_KEY="+keyFile)
	output, e := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(e, &exit) || exit.ExitCode() != 73 {
		t.Fatalf("process did not exit at post-publish crash point: %v %s", e, output)
	}
	h, e := Open(o)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = h.Recover(context.Background(), "file.bin"); e != nil {
		t.Fatal(e)
	}
	assertTarget(t, o, "new-process")
	list, e := h.List("file.bin")
	if e != nil || len(list) != 2 {
		t.Fatalf("crash recovery list %v %v", list, e)
	}
	if _, e = h.VerifyVersion("file.bin", list[0].ID); e != nil {
		t.Fatal(e)
	}
}

func TestHistorySpaceFailureKeepsOldAndRetries(t *testing.T) {
	o := historyOptions(t)
	writeSync(t, filepath.Join(o.Root, "file.bin"), "old")
	fault := errors.New("injected ENOSPC")
	o.SpaceCheck = func(string, uint64) error { return fault }
	h, e := Open(o)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = publishTest(t, h, "new", "2"); !errors.Is(e, fault) {
		t.Fatalf("space error hidden: %v", e)
	}
	assertTarget(t, o, "old")
	h.o.SpaceCheck = storageutil.CheckSpace
	if _, e = publishTest(t, h, "new", "2"); e != nil {
		t.Fatal(e)
	}
	assertTarget(t, o, "new")
}

func TestHistoryRejectsEscapingAndReboundRepository(t *testing.T) {
	o := historyOptions(t)
	h, e := Open(o)
	if e != nil {
		t.Fatal(e)
	}
	for _, rel := range []string{"../outside", "/absolute", "a/../../outside", "a\\b", "."} {
		if _, e = h.List(rel); e == nil {
			t.Fatalf("unsafe relative path accepted: %s", rel)
		}
	}
	root := filepath.Join(filepath.Dir(o.Root), "other-target")
	if e = os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	o.Root = root
	if _, e = Open(o); !errors.Is(e, ErrCorrupt) {
		t.Fatalf("repository rebound to new root: %v", e)
	}
}
