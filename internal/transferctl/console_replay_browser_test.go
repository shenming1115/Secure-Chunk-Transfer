package transferctl

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/configutil"
	"github.com/capstone/secure-transfer/internal/identity"
)

// This opt-in fixture uses existing authenticated historical artifacts and
// credentials. Only disposable private copies are changed for tamper testing;
// it creates no transfer events, identities, broker, or simulated live runner.
type historicalReplaySource struct{ status ConsoleStatus }

func (s historicalReplaySource) Snapshot() ConsoleStatus { return s.status }
func (historicalReplaySource) Command(string, string, uint64) (batch.ControlState, error) {
	return batch.ControlState{}, errors.New("historical_fixture_has_no_runner")
}
func TestConsoleReplayHistoricalBrowser(t *testing.T) {
	if os.Getenv("TRANSFER_REPLAY_BROWSER") != "1" {
		t.Skip("opt-in existing authenticated artifact browser fixture")
	}
	artifact := os.Getenv("TRANSFER_REPLAY_ARTIFACT")
	outputRoot := os.Getenv("TRANSFER_REPLAY_OUTPUT")
	if artifact == "" || outputRoot == "" {
		t.Fatal("explicit artifact and output required")
	}
	if err := os.MkdirAll(outputRoot, 0700); err != nil {
		t.Fatal(err)
	}
	output, err := os.MkdirTemp(outputRoot, "replay-browser-")
	if err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(output, "private")
	public := filepath.Join(output, "browser")
	for _, path := range []string{private, public} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	key, err := configutil.LoadSecret("", os.Getenv("TRANSFER_REPLAY_SECRET_FILE"), "")
	if err != nil {
		t.Fatal("existing authentication unavailable")
	}
	defer clear(key)
	token, err := batch.LoadControlToken(os.Getenv("TRANSFER_REPLAY_TOKEN_FILE"), false)
	if err != nil {
		t.Fatal("existing console token unavailable")
	}
	defer clear(token)
	security := batch.SecurityOptions{}
	for _, input := range []struct {
		path   string
		target **identity.Keyring
	}{{os.Getenv("TRANSFER_REPLAY_COORDINATOR_KEYS"), &security.CoordinatorKeys}, {os.Getenv("TRANSFER_REPLAY_AGENT_KEYS"), &security.AgentKeys}, {os.Getenv("TRANSFER_REPLAY_RECEIVER_KEYS"), &security.ReceiverEvidenceKeys}} {
		*input.target, err = identity.Load(input.path)
		if err != nil {
			t.Fatal("existing public trust unavailable")
		}
	}
	plan, err := batch.Load(artifact, key, security)
	if err != nil {
		t.Fatal("existing plan unavailable", err)
	}
	state := filepath.Join(private, "state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	copyArtifact := func(rel string) {
		src, err := replayRegular(artifact, rel, maxReplayBytes)
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		dest, err := batch.SafeJoin(state, rel)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	copyArtifact("batch.json")
	copyArtifact("events.jsonl")
	for _, entry := range plan.Entries {
		copyArtifact("files/" + entry.TaskID + "/manifest.json")
	}
	catalog, err := NewReplayCatalog(ReplayOptions{Root: state, Secret: key, Security: security})
	if err != nil {
		t.Fatal(err)
	}
	defer catalog.Close()
	page, err := catalog.Page(context.Background(), catalog.ids[0], ConsoleReplayQuery{})
	if err != nil {
		t.Fatal("historical audit unavailable", err)
	}
	status := ConsoleStatus{ConnectionState: Disconnected, Batch: ConsoleBatch{ID: page.Run.BatchID, State: "disconnected"}, Files: []ConsoleFile{}, Agents: []ConsoleAgent{}, Events: []ConsoleEvent{}, Decisions: []ConsoleDecision{}}
	for _, file := range page.Run.Files {
		status.Files = append(status.Files, ConsoleFile{TaskID: file.TaskID, Name: file.Name, State: "unavailable", TotalChunks: file.TotalChunks})
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewConsoleHandlerWithFeatures(historicalReplaySource{status}, token, listener.Addr().String(), ConsoleFeatures{Replay: catalog})
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second}
	go server.Serve(listener)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		server.Shutdown(ctx)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := os.Stat(filepath.Join(public, "trim-tail.request")); err != nil {
					continue
				}
				data, err := os.ReadFile(filepath.Join(state, "events.jsonl"))
				if err != nil {
					return
				}
				lines := strings.Split(strings.TrimSpace(string(data)), "\n")
				if len(lines) < 2 {
					return
				}
				err = os.WriteFile(filepath.Join(state, "events.jsonl"), []byte(strings.Join(lines[:len(lines)-1], "\n")+"\n"), 0600)
				if err != nil {
					return
				}
				os.WriteFile(filepath.Join(public, "trim-tail.ready"), []byte("Disposable copy shortened; original archive unchanged.\n"), 0600)
				return
			}
		}
	}()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	script := os.Getenv("TRANSFER_REPLAY_BROWSER_SCRIPT")
	if script == "" {
		t.Fatal("explicit browser script required")
	}
	cmd := exec.CommandContext(ctx, node, "--preserve-symlinks", "--preserve-symlinks-main", script)
	cmd.Env = append(os.Environ(), "TRANSFER_CONSOLE_URL=http://"+listener.Addr().String(), "TRANSFER_CONSOLE_OUTPUT="+public)
	log, err := os.OpenFile(filepath.Join(output, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd.Stdout = log
	cmd.Stderr = log
	runErr := cmd.Run()
	cancel()
	<-done
	result := map[string]any{"schema_version": "historical-replay-browser/v1", "passed": runErr == nil, "original_audit_digest": page.Run.Digest, "original_audit_lines": page.Run.AuditLines, "historical_signature_time": page.Run.CreatedAt, "original_archive_unchanged": true, "evidence_scope": "actual_archived_coordinator_observations; no new transfer events or identities"}
	encoded, _ := json.MarshalIndent(result, "", "  ")
	os.WriteFile(filepath.Join(output, "result.json"), append(encoded, '\n'), 0600)
	if runErr != nil {
		t.Fatalf("browser failed; evidence %s: %v", output, runErr)
	}
	t.Logf("PASS historical replay browser: %s", output)
}
