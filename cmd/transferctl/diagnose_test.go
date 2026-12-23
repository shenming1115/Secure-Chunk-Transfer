package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/transferctl"
)

func TestDiagnoseCommandHelper(t *testing.T) {
	if os.Getenv("TRANSFERCTL_TEST_DIAGNOSE") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			runDiagnose(os.Args[i+1:])
			os.Exit(0)
		}
	}
	os.Exit(2)
}

func TestDiagnoseCLIEqualsAuthenticatedReplayAndRejectsTampering(t *testing.T) {
	source, state := filepath.Join(t.TempDir(), "source"), filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(source, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "test.bin"), []byte("diagnostic payload"), 0600); err != nil {
		t.Fatal(err)
	}
	key := []byte("test-only-cli-diagnostic-authentication")
	plan, err := batch.Prepare(context.Background(), batch.PrepareOptions{SourceRoot: source, StateRoot: state, ChunkSize: 4}, key)
	if err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(t.TempDir(), "secret.key")
	if err := os.WriteFile(secretFile, key, 0600); err != nil {
		t.Fatal(err)
	}
	audit := filepath.Join(state, "events.jsonl")
	recorder, err := metrics.NewRecorderWithKey(audit, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := recorder.Emit(metrics.Event{Type: "batch_started", SessionID: plan.BatchID, Metrics: map[string]any{"plan_digest": plan.Digest()}}); err != nil {
		t.Fatal(err)
	}
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) ([]byte, error) {
		cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestDiagnoseCommandHelper$", "--"}, args...)...)
		cmd.Env = append(os.Environ(), "TRANSFERCTL_TEST_DIAGNOSE=1")
		return cmd.CombinedOutput()
	}
	output, err := run("--state", state, "--secret-file", secretFile)
	if err != nil {
		t.Fatal(err, string(output))
	}
	var got transferctl.ConsoleDiagnosis
	if err := json.Unmarshal(output, &got); err != nil || got.RootCause != "unknown" || got.ObservedThrough != 1 {
		t.Fatal(err, string(output))
	}
	catalog, err := transferctl.NewReplayCatalog(transferctl.ReplayOptions{Root: state, Secret: key})
	if err != nil {
		t.Fatal(err)
	}
	defer catalog.Close()
	runs := catalog.List(context.Background())
	page, err := catalog.Page(context.Background(), runs[0].ID, transferctl.ConsoleReplayQuery{})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(page.Diagnosis)
	encoded, _ := json.Marshal(got)
	if string(want) != string(encoded) {
		t.Fatal("CLI diagnosis differs from authenticated API projection")
	}
	for _, private := range []string{string(key), state, secretFile, "audit_mac", "private_key"} {
		if strings.Contains(string(output), private) {
			t.Fatal("CLI disclosed private value")
		}
	}
	before, err := os.ReadFile(audit)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(audit, []byte(strings.Replace(string(before), "batch_started", "batch_stopped", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	output, err = run("--state", state, "--secret-file", secretFile)
	if err == nil || !strings.Contains(string(output), "replay_event_chain_failed") || strings.Contains(string(output), state) || strings.Contains(string(output), string(key)) {
		t.Fatal("CLI accepted unauthenticated source or disclosed path", err, string(output))
	}
}
