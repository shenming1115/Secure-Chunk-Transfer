package main

import (
	"context"
	"github.com/capstone/secure-transfer/internal/batch"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPreflightZeroTimeoutRetainsParentContext(t *testing.T) {
	parent, stop := context.WithCancel(context.Background())
	child, cancel := preflightContext(parent, 0)
	defer cancel()
	if e := child.Err(); e != nil {
		t.Fatalf("disabled timeout cancelled immediately: %v", e)
	}
	stop()
	select {
	case <-child.Done():
	case <-time.After(time.Second):
		t.Fatal("parent cancellation not propagated")
	}
	if child.Err() != context.Canceled {
		t.Fatalf("wrong cancellation: %v", child.Err())
	}
}
func TestPreflightPositiveTimeoutAddsDeadline(t *testing.T) {
	before := time.Now()
	child, cancel := preflightContext(context.Background(), time.Minute)
	defer cancel()
	deadline, ok := child.Deadline()
	if !ok || deadline.Before(before.Add(59*time.Second)) || deadline.After(time.Now().Add(61*time.Second)) {
		t.Fatal("expected explicit deadline")
	}
}
func TestHistoryManagementKeyMustBeIndependentRawBytes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "history.key")
	value := strings.Repeat("h", 32)
	if e := os.WriteFile(path, []byte("  "+value+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	cfg := historyCLIConfig{KeyFile: path}
	if key, e := cfg.key([]byte(value)); e == nil {
		clear(key)
		t.Fatal("batch secret reused for history")
	}
	key, e := cfg.key([]byte(strings.Repeat("t", 32)))
	if e != nil {
		t.Fatal(e)
	}
	defer clear(key)
	if string(key) != value {
		t.Fatal("history key was decoded or not consistently trimmed")
	}
	if e := os.WriteFile(path, []byte("short-key"), 0600); e != nil {
		t.Fatal(e)
	}
	if key, e := cfg.key([]byte(strings.Repeat("t", 32))); e == nil {
		clear(key)
		t.Fatal("short history key accepted")
	}
}
func TestHistoryReceiverIsBoundToSignedPlan(t *testing.T) {
	p := &batch.Plan{Security: &batch.SecurityPolicy{ReceiverID: "receiver-signed"}}
	if id, e := (historyCLIConfig{}).receiverID(p); e != nil || id != "receiver-signed" {
		t.Fatalf("signed identity not used: %s %v", id, e)
	}
	if _, e := (historyCLIConfig{ReceiverID: "receiver-other"}).receiverID(p); e == nil {
		t.Fatal("history receiver substitution accepted")
	}
	if _, e := (historyCLIConfig{}).receiverID(&batch.Plan{}); e == nil {
		t.Fatal("legacy receiver identity silently invented")
	}
}
func TestRollbackHashAndVersionIdentifiersAreCanonical(t *testing.T) {
	for _, s := range []string{"", strings.Repeat("A", 32), "../../old", strings.Repeat("a", 31) + "\n"} {
		if lowerHex(s) {
			t.Fatalf("noncanonical ID accepted %q", s)
		}
	}
	if !lowerHex(strings.Repeat("a", 64)) {
		t.Fatal("canonical hash rejected")
	}
}

func TestPreflightCLIRejectsInvalidConfigurationBeforeStateOrNetwork(t *testing.T) {
	cases := []struct {
		name, command string
		extra         []string
		want          string
	}{
		{"invalid_role", "preflight", []string{"--preflight-role", "invalid-role"}, "invalid --preflight-role"},
		{"negative_timeout", "preflight", []string{"--run-timeout", "-1s"}, "preflight timeout cannot be negative"},
		{"wrong_command_gate", "status", []string{"--require-preflight"}, "--require-preflight is only valid for run"},
		{"history_missing_key", "serve-receiver", []string{"--history-directory", "history"}, "independent --history-key-file"},
		{"versions_missing_key", "versions", []string{"--version-task-id", "task-a"}, "independent --history-key-file"},
		{"versions_missing_task", "versions", []string{"--history-key-file", "nonexistent-private.key"}, "--version-task-id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			args := []string{tc.command, "--state", state}
			args = append(args, tc.extra...)
			e := run(args)
			if e == nil || !strings.Contains(e.Error(), tc.want) {
				t.Fatalf("got %v, want %q", e, tc.want)
			}
			entries, e := os.ReadDir(state)
			if e != nil {
				t.Fatal(e)
			}
			if len(entries) != 0 {
				t.Fatalf("invalid CLI configuration mutated state: %+v", entries)
			}
		})
	}
}
