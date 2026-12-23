package storageutil

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestOpenSharedPinsGenerationWithoutBlockingReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checkpoint.json")
	writeFile(t, path, "previous complete generation")
	reader, err := OpenShared(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	replacement := filepath.Join(filepath.Dir(path), "next")
	writeFile(t, replacement, "next complete generation")
	// Keep the previous reader open throughout publication. In particular, this
	// must succeed on Windows without relying on the bounded retry window.
	if err := AtomicReplace(replacement, path); err != nil {
		t.Fatal(err)
	}
	old, err := io.ReadAll(reader)
	if err != nil || string(old) != "previous complete generation" {
		t.Fatalf("opened generation changed: %q, %v", old, err)
	}
	current, err := ReadFile(path)
	if err != nil || string(current) != "next complete generation" {
		t.Fatalf("new opener did not observe replacement: %q, %v", current, err)
	}
}

func TestSharedReadErrorsPreservePathAndCause(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.json")
	for name, open := range map[string]func() error{
		"open": func() error { _, err := OpenShared(path); return err },
		"read": func() error { _, err := ReadFile(path); return err },
	} {
		t.Run(name, func(t *testing.T) {
			err := open()
			var pathErr *os.PathError
			if !errors.Is(err, os.ErrNotExist) || !errors.As(err, &pathErr) || pathErr.Path != path {
				t.Fatalf("missing-file error lost its path or native cause: %v", err)
			}
		})
	}
}

func TestSharedMonitorSeesOnlyCompleteJSONGenerations(t *testing.T) {
	type checkpoint struct {
		Generation int    `json:"generation"`
		Payload    string `json:"payload"`
	}
	payload := func(generation int) string {
		return strings.Repeat(strconv.Itoa(generation)+"/", 2048)
	}
	path := filepath.Join(t.TempDir(), "checkpoint.json")
	if err := WriteJSON(path, ".checkpoint-", checkpoint{0, payload(0)}); err != nil {
		t.Fatal(err)
	}
	const readers, updates = 4, 40
	done := make(chan struct{})
	started := make(chan struct{}, readers)
	failures := make(chan error, readers)
	var wg sync.WaitGroup
	var readCount atomic.Uint64
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			started <- struct{}{}
			for {
				select {
				case <-done:
					return
				default:
				}
				data, err := ReadFile(path)
				if err != nil {
					failures <- fmt.Errorf("monitor read: %w", err)
					return
				}
				var got checkpoint
				if err := json.Unmarshal(data, &got); err != nil {
					failures <- fmt.Errorf("monitor observed partial JSON: %w", err)
					return
				}
				if got.Generation < 0 || got.Generation > updates || got.Payload != payload(got.Generation) {
					failures <- fmt.Errorf("monitor observed a mixed generation: %d", got.Generation)
					return
				}
				readCount.Add(1)
			}
		}()
	}
	for i := 0; i < readers; i++ {
		<-started
	}
	var writeErr error
	for generation := 1; generation <= updates; generation++ {
		if err := WriteJSON(path, ".checkpoint-", checkpoint{generation, payload(generation)}); err != nil {
			writeErr = err
			break
		}
	}
	close(done)
	wg.Wait()
	close(failures)
	if writeErr != nil {
		t.Errorf("publisher failed while monitors were reading: %v", writeErr)
	}
	for err := range failures {
		t.Error(err)
	}
	if readCount.Load() == 0 {
		t.Fatal("concurrent monitors did not read any published generation")
	}
	final, err := ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got checkpoint
	if err := json.Unmarshal(final, &got); err != nil || got.Generation != updates || got.Payload != payload(updates) {
		t.Fatalf("final checkpoint is not the final complete generation: %d, %v", got.Generation, err)
	}
}
