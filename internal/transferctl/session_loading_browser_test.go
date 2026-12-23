package transferctl

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type sessionColdSource struct {
	model     *SessionModel
	calls     atomic.Int64
	mu        sync.Mutex
	durations []int64
}

func (s *sessionColdSource) Snapshot(ctx context.Context) (SessionSnapshot, error) {
	s.calls.Add(1)
	started := time.Now()
	value, err := s.model.Snapshot(ctx)
	s.mu.Lock()
	s.durations = append(s.durations, time.Since(started).Microseconds())
	s.mu.Unlock()
	return value, err
}

func (s *sessionColdSource) LoadingProgress() SessionLoadingStatus {
	return s.model.LoadingProgress()
}

// Run independently of the prewarmed multi-fixture browser suite. No Snapshot
// is called before the loader starts, and only the real 512-block source is
// opened. Loader startup and browser navigation are separately timestamped.
func TestSessionBrowserColdStartup(t *testing.T) {
	if os.Getenv("SESSION_BROWSER") != "1" {
		t.Skip("set SESSION_BROWSER=1 with explicit 512-block evidence and installed local browser runtime")
	}
	directory, output := os.Getenv("SESSION_BROWSER_PERFORMANCE_DIR"), os.Getenv("SESSION_BROWSER_OUTPUT")
	node, playwright := os.Getenv("SESSION_BROWSER_NODE"), os.Getenv("TRANSFER_PLAYWRIGHT_PACKAGE")
	if directory == "" || output == "" || node == "" || playwright == "" {
		t.Fatal("explicit 512-block directory, output, Node and installed Playwright are required")
	}
	if err := os.MkdirAll(output, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(output, "loading-server-start.json")); !os.IsNotExist(err) {
		t.Fatal("cold browser output already exists; choose a new evidence directory")
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal("temporary browser login token unavailable")
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	clear(raw[:])
	tokenFile := filepath.Join(t.TempDir(), "session-browser-token.txt")
	if err := os.WriteFile(tokenFile, []byte(token), 0600); err != nil {
		t.Fatal("temporary browser token could not be written")
	}
	started := time.Now().UTC()
	model, err := NewSessionModel(SessionOptions{ReplayDir: directory})
	if err != nil {
		t.Fatal("512-block replay unavailable")
	}
	t.Cleanup(model.Close)
	source := &sessionColdSource{model: model}
	beforeLoader := source.calls.Load()
	loading, err := NewSessionLoader(source)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(loading.Close)
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	handler, err := NewSessionHandler(loading, []byte(token), server.Listener.Addr().String())
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	server.Config.Handler = handler
	server.Start()
	t.Cleanup(server.Close)
	launched := time.Now().UTC()
	initial := map[string]any{
		"schema": "transferctl-session-cold-server-v1", "started_utc": started,
		"browser_launch_utc": launched, "snapshot_calls_before_loader": beforeLoader,
		"background_snapshot_calls_at_browser_launch": source.calls.Load(),
		"initial_loading": loading.LoadingStatus(), "real_fixture": true,
		"one_source_only": true, "manual_prewarm_snapshot": false,
	}
	writeEvidence := func(name string, value any) {
		t.Helper()
		encoded, err := json.MarshalIndent(value, "", "  ")
		if err != nil || os.WriteFile(filepath.Join(output, name), append(encoded, '\n'), 0600) != nil {
			t.Fatal("cold browser evidence could not be written")
		}
	}
	writeEvidence("loading-server-start.json", initial)
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "test-session-loading-browser.cjs"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, node, script)
	for _, value := range os.Environ() {
		name := strings.SplitN(value, "=", 2)[0]
		if strings.HasPrefix(name, "SESSION_BROWSER_") || strings.HasPrefix(name, "TRANSFER_") && name != "TRANSFER_PLAYWRIGHT_PACKAGE" {
			continue
		}
		command.Env = append(command.Env, value)
	}
	command.Env = append(command.Env,
		"SESSION_BROWSER_COLD_URL="+server.URL,
		"SESSION_BROWSER_COLD_STARTED_UTC="+started.Format(time.RFC3339Nano),
		"SESSION_BROWSER_TOKEN_FILE="+tokenFile,
		"SESSION_BROWSER_OUTPUT="+output,
	)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	runErr := command.Run()
	if bytes.Contains(stdout.Bytes(), []byte(token)) || bytes.Contains(stderr.Bytes(), []byte(token)) {
		t.Fatal("temporary credential in browser output; evidence withheld")
	}
	for name, data := range map[string][]byte{"loading-browser.stdout.txt": stdout.Bytes(), "loading-browser.stderr.txt": stderr.Bytes()} {
		if err := os.WriteFile(filepath.Join(output, name), data, 0600); err != nil {
			t.Fatal("cold browser output could not be saved")
		}
	}
	writeEvidence("loading-server-finish.json", map[string]any{
		"schema": "transferctl-session-cold-server-finish-v1", "started_utc": started,
		"finished_utc": time.Now().UTC(), "server_to_browser_complete_ms": time.Since(started).Milliseconds(),
		"background_snapshot_calls": source.calls.Load(), "final_loading": loading.LoadingStatus(),
		"browser_succeeded":          runErr == nil,
		"background_snapshot_timing": source.timing(),
	})
	if runErr != nil {
		t.Fatalf("local cold browser failed: %v; inspect saved evidence", runErr)
	}
}

func (s *sessionColdSource) timing() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	durations := append([]int64{}, s.durations...)
	var total int64
	for _, duration := range durations {
		total += duration
	}
	return map[string]any{"completed_reads": len(durations), "durations_microseconds": durations, "total_work_microseconds": total, "refresh_wait_milliseconds": sessionRefreshInterval.Milliseconds()}
}
