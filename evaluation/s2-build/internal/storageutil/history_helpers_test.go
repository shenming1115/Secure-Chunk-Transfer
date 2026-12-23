package storageutil

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWriterLockExclusiveCanonicalAndForeignFilesPreserved(t *testing.T) {
	target := filepath.Join(t.TempDir(), "current-file")
	first, err := AcquireWriterLock(target)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	alias := filepath.Join(filepath.Dir(target), ".", filepath.Base(target))
	if runtime.GOOS == "windows" {
		alias = strings.ToUpper(alias)
	}
	if other, err := AcquireWriterLock(alias); !errors.Is(err, ErrLocked) {
		if other != nil {
			other.Close()
		}
		t.Fatalf("canonical target obtained two writers: %v", err)
	}
	if !first.Owns(alias) {
		t.Fatal("canonical ownership mismatch")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if first.Owns(target) {
		t.Fatal("closed lease still claims ownership")
	}
	second, err := AcquireWriterLock(target)
	if err != nil {
		t.Fatalf("released persistent lock cannot be reused: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(t.TempDir(), "foreign.lock")
	for _, data := range []string{"", "existing unrelated data"} {
		if err := os.WriteFile(foreign, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if lock, err := AcquireFileLock(foreign); err == nil {
			lock.Close()
			t.Fatal("unowned lock file was adopted")
		}
		actual, err := os.ReadFile(foreign)
		if err != nil || string(actual) != data {
			t.Fatal("foreign file modified during lock acquisition")
		}
	}
}

func TestSnapshotRejectsSameSizeMtimeChangesAndAtomicIdentityReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "current")
	if err := os.WriteFile(path, []byte("aaaa"), 0600); err != nil {
		t.Fatal(err)
	}
	snapshot, err := SnapshotFile(path)
	if err != nil {
		t.Fatal(err)
	}
	mtime := snapshot.Info.ModTime()
	if err := os.WriteFile(path, []byte("bbbb"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	if err := snapshot.Matches(path); !errors.Is(err, ErrFileChanged) {
		t.Fatalf("same size and mtime concealed changed content: %v", err)
	}
	snapshot, err = SnapshotFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stage := path + ".stage"
	if err := os.WriteFile(stage, []byte("bbbb"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(stage, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	if err := AtomicReplace(stage, path); err != nil {
		t.Fatal(err)
	}
	if err := snapshot.Matches(path); !errors.Is(err, ErrFileChanged) {
		t.Fatalf("same content replaced inode escaped snapshot guard: %v", err)
	}
}
