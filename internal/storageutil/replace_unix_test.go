//go:build unix

package storageutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAtomicReplaceAcrossDirectories(t *testing.T) {
	dir := t.TempDir()
	sourceDir := filepath.Join(dir, "staging")
	if err := os.Mkdir(sourceDir, 0700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(sourceDir, "new")
	destination := filepath.Join(dir, "state.json")
	writeFile(t, source, "new state")
	writeFile(t, destination, "old state")
	if err := AtomicReplace(source, destination); err != nil {
		t.Fatal(err)
	}
	assertContents(t, destination, "new state")
}

func TestSyncDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := SyncDirectory(dir); err != nil {
		t.Fatal(err)
	}
	if err := SyncDirectory(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("sync of a missing directory succeeded")
	}
}
