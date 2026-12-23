package storageutil

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestAtomicReplaceReplacesExistingFile(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "new")
	destination := filepath.Join(dir, "state.json")
	writeFile(t, source, "new state")
	writeFile(t, destination, "old state")
	if err := AtomicReplace(source, destination); err != nil {
		t.Fatal(err)
	}
	assertContents(t, destination, "new state")
	if _, err := os.Stat(source); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("source still exists or cannot be inspected: %v", err)
	}
}

func TestAtomicReplaceFailurePreservesDestination(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "state.json")
	writeFile(t, destination, "previous complete state")
	if err := AtomicReplace(filepath.Join(dir, "missing"), destination); err == nil {
		t.Fatal("replacement with a missing source succeeded")
	}
	assertContents(t, destination, "previous complete state")
	for _, paths := range [][2]string{{"", destination}, {destination, ""}} {
		if err := AtomicReplace(paths[0], paths[1]); err == nil {
			t.Fatal("empty replacement path succeeded")
		}
		assertContents(t, destination, "previous complete state")
	}
}

func TestAtomicReplaceCreatesDestination(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "new")
	destination := filepath.Join(dir, "state.json")
	writeFile(t, source, "first state")
	if err := AtomicReplace(source, destination); err != nil {
		t.Fatal(err)
	}
	assertContents(t, destination, "first state")
}

func TestWriteJSONReplacesCompleteDocument(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	writeFile(t, path, "previous state")
	value := map[string]any{"generation": 7, "complete": true}
	if err := WriteJSON(path, ".state-", value); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Generation int  `json:"generation"`
		Complete   bool `json:"complete"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Generation != 7 || !got.Complete {
		t.Fatalf("unexpected document: %+v", got)
	}
	assertNoTemporaryFiles(t, dir)
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("permissions = %o, want 0600", info.Mode().Perm())
		}
	}
}

func TestWriteJSONEncodeFailurePreservesPreviousFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	writeFile(t, path, "previous complete state")
	if err := WriteJSON(path, ".state-", make(chan int)); err == nil {
		t.Fatal("unsupported JSON value succeeded")
	}
	assertContents(t, path, "previous complete state")
	assertNoTemporaryFiles(t, dir)
}

func TestWriteJSONReplaceFailureRemovesTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(path, "previous")
	writeFile(t, marker, "preserved")
	if err := WriteJSON(path, ".state-", map[string]int{"new": 1}); err == nil {
		t.Fatal("file replacement of a nonempty directory succeeded")
	}
	assertContents(t, marker, "preserved")
	assertNoTemporaryFiles(t, dir)
}

// A killed process cannot run deferred cleanup. Verify that interruption while
// serializing a new generation still leaves the prior checkpoint usable.
func TestWriteJSONInterruptedPreservesPreviousFile(t *testing.T) {
	if path := os.Getenv("STORAGEUTIL_CRASH_TEST_PATH"); path != "" {
		_ = WriteJSON(path, ".state-", exitDuringMarshal{})
		os.Exit(24)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	writeFile(t, path, "previous complete state")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(executable, "-test.run=^TestWriteJSONInterruptedPreservesPreviousFile$")
	child.Env = append(os.Environ(), "STORAGEUTIL_CRASH_TEST_PATH="+path)
	output, err := child.CombinedOutput()
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) || exitError.ExitCode() != 23 {
		t.Fatalf("child did not exit at the intended interruption: %v (%s)", err, output)
	}
	assertContents(t, path, "previous complete state")
}

type exitDuringMarshal struct{}

func (exitDuringMarshal) MarshalJSON() ([]byte, error) {
	os.Exit(23)
	return nil, nil
}

func TestAvailableBytesAndCheckSpace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "not-yet-created", "file.bin")
	if _, err := AvailableBytes(path); err != nil {
		t.Fatalf("space query for nonexistent target: %v", err)
	}
	if err := CheckSpace(path, 0); err != nil {
		t.Fatalf("zero-byte check: %v", err)
	}
	err := CheckSpace(path, math.MaxUint64)
	if !errors.Is(err, ErrInsufficientSpace) {
		t.Fatalf("impossible space requirement: %v", err)
	}
	var insufficient *InsufficientSpaceError
	if !errors.As(err, &insufficient) || insufficient.Path != path || insufficient.Required != math.MaxUint64 {
		t.Fatalf("space check lacks required details: %v", err)
	}
	file := filepath.Join(dir, "existing-file")
	writeFile(t, file, "data")
	if _, err := AvailableBytes(file); err != nil {
		t.Fatalf("space query for existing file: %v", err)
	}
	if _, err := AvailableBytes(""); err == nil {
		t.Fatal("empty disk-space path succeeded")
	}
}

func TestBlockBytesSaturatesOverflow(t *testing.T) {
	if got := blockBytes(math.MaxUint64, 2); got != math.MaxUint64 {
		t.Fatalf("overflow = %d, want saturation", got)
	}
	if got := blockBytes(3, 4096); got != 12288 {
		t.Fatalf("block conversion = %d, want 12288", got)
	}
}

func writeFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func assertContents(t *testing.T, path, expected string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != expected {
		t.Fatalf("contents = %q, want %q", got, expected)
	}
}

func assertNoTemporaryFiles(t *testing.T, directory string) {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".state-") {
			t.Fatalf("temporary file left behind: %s", entry.Name())
		}
	}
}
