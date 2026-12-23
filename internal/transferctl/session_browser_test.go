package transferctl

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestSessionBrowserRealReplay is opt-in because it uses an already installed
// browser. Every server is loopback-only, all events come from explicitly
// selected real local runs, and its independent login token is temporary.
func TestSessionBrowserRealReplay(t *testing.T) {
	if os.Getenv("SESSION_BROWSER") != "1" {
		t.Skip("set SESSION_BROWSER=1 with explicit real replay directories and an existing local browser runtime")
	}
	output, node, playwright := os.Getenv("SESSION_BROWSER_OUTPUT"), os.Getenv("SESSION_BROWSER_NODE"), os.Getenv("TRANSFER_PLAYWRIGHT_PACKAGE")
	if output == "" || node == "" || playwright == "" {
		t.Fatal("explicit output, Node and installed Playwright paths are required")
	}
	if err := os.MkdirAll(output, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(output, "browser-result.json")); !os.IsNotExist(err) {
		t.Fatal("browser output already contains a result; choose a new evidence directory")
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal("temporary browser login token unavailable")
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	tokenFile := filepath.Join(t.TempDir(), "session-browser-token.txt")
	if err := os.WriteFile(tokenFile, []byte(token), 0600); err != nil {
		t.Fatal("temporary browser token could not be written")
	}
	urls := map[string]string{}
	loaders := map[string]*SessionLoader{}
	directories := map[string]string{}
	for _, test := range []struct{ name, env string }{{"normal", "SESSION_BROWSER_NORMAL_DIR"}, {"before", "SESSION_BROWSER_BEFORE_DIR"}, {"malicious", "SESSION_BROWSER_MALICIOUS_DIR"}, {"blackhole", "SESSION_BROWSER_BLACKHOLE_DIR"}, {"performance", "SESSION_BROWSER_PERFORMANCE_DIR"}} {
		directory := os.Getenv(test.env)
		if directory == "" {
			t.Fatalf("%s must select real local evidence", test.env)
		}
		directories[test.name] = directory
	}
	// Delete one event only in a fresh test copy, preserving both real fixtures.
	// This exercises the visible integrity alarm through the actual Go reader.
	original, err := os.ReadFile(filepath.Join(directories["normal"], "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	first := bytes.IndexByte(original, '\n')
	if first < 0 {
		t.Fatal("normal replay lacks multiple complete events")
	}
	second := bytes.IndexByte(original[first+1:], '\n')
	if second < 0 {
		t.Fatal("normal replay lacks multiple complete events")
	}
	second += first + 1
	tampered := append(append([]byte(nil), original[:first+1]...), original[second+1:]...)
	tamperedDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tamperedDir, "events.jsonl"), tampered, 0600); err != nil {
		t.Fatal(err)
	}
	directories["tampered"] = tamperedDir
	for _, name := range []string{"normal", "before", "malicious", "blackhole", "performance", "tampered"} {
		directory := directories[name]
		model, err := NewSessionModel(SessionOptions{ReplayDir: directory})
		if err != nil {
			t.Fatalf("%s replay unavailable: %v", name, err)
		}
		t.Cleanup(model.Close)
		loading, err := NewSessionLoader(model)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(loading.Close)
		loaders[name] = loading
		server := httptest.NewUnstartedServer(http.NotFoundHandler())
		handler, err := NewSessionHandler(loading, []byte(token), server.Listener.Addr().String())
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		server.Config.Handler = handler
		server.Start()
		t.Cleanup(server.Close)
		urls[name] = server.URL
	}
	encoded, err := json.Marshal(urls)
	if err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "test-transfer-session-browser.cjs"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	barrier, ready, err := sessionBrowserIsolationPaths(output)
	if err != nil {
		t.Fatal(err)
	}
	watchDone := make(chan error, 1)
	go func() { watchDone <- sessionBrowserIsolationBarrier(ctx, barrier, ready, loaders) }()
	defer func() {
		// The watcher owns no servers or models. Cancellation joins it before
		// their LIFO test cleanups; loader.Close is deliberately idempotent.
		cancel()
		if err := <-watchDone; err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			t.Error(err)
		}
	}()
	command := exec.CommandContext(ctx, node, script)
	for _, value := range os.Environ() {
		name := strings.SplitN(value, "=", 2)[0]
		if strings.HasPrefix(name, "TRANSFER_") && name != "TRANSFER_PLAYWRIGHT_PACKAGE" || name == "SESSION_BROWSER_PERF_BARRIER_FILE" || name == "SESSION_BROWSER_PERF_READY_FILE" {
			continue
		}
		command.Env = append(command.Env, value)
	}
	command.Env = append(command.Env, "SESSION_BROWSER_URLS="+string(encoded), "SESSION_BROWSER_TOKEN_FILE="+tokenFile, "SESSION_BROWSER_OUTPUT="+output, "SESSION_BROWSER_PERF_BARRIER_FILE="+barrier, "SESSION_BROWSER_PERF_READY_FILE="+ready)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	runErr := command.Run()
	// Neither the fixture nor the browser writes credentials into public evidence.
	if bytes.Contains(stdout.Bytes(), []byte(token)) || bytes.Contains(stderr.Bytes(), []byte(token)) {
		t.Fatal("browser output contained the temporary access token; evidence withheld")
	}
	for name, data := range map[string][]byte{"browser.stdout.txt": stdout.Bytes(), "browser.stderr.txt": stderr.Bytes()} {
		if err := os.WriteFile(filepath.Join(output, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if runErr != nil {
		t.Fatalf("local session browser failed: %v; inspect saved browser evidence", runErr)
	}
	if info, err := os.Lstat(ready); err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("browser finished without the single-source performance isolation receipt")
	}
}

func sessionBrowserIsolationPaths(output string) (string, string, error) {
	root, err := filepath.Abs(output)
	if err != nil {
		return "", "", errors.New("session_browser_isolation_output_invalid")
	}
	paths := make([]string, 0, 2)
	for _, item := range []struct{ environment, fallback string }{{"SESSION_BROWSER_PERF_BARRIER_FILE", "performance-isolation.request.json"}, {"SESSION_BROWSER_PERF_READY_FILE", "performance-isolation.ready.json"}} {
		path := os.Getenv(item.environment)
		if path == "" {
			path = filepath.Join(root, item.fallback)
		}
		path, err = filepath.Abs(path)
		if err != nil || filepath.Dir(path) != root {
			return "", "", errors.New("session_browser_isolation_path_outside_output")
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return "", "", errors.New("session_browser_isolation_path_already_exists")
		}
		paths = append(paths, path)
	}
	if paths[0] == paths[1] {
		return "", "", errors.New("session_browser_isolation_paths_conflict")
	}
	return paths[0], paths[1], nil
}

// This test-only file barrier is not an HTTP endpoint or a product control
// operation. Node first closes all its fixture contexts. Only then does Go stop
// and join the five irrelevant fixture loaders, so the 512-block measurement
// represents one production panel rather than six background readers.
func sessionBrowserIsolationBarrier(ctx context.Context, barrier, ready string, loaders map[string]*SessionLoader) error {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		info, err := os.Lstat(barrier)
		if err != nil && !os.IsNotExist(err) {
			return errors.New("session_browser_isolation_request_unavailable")
		}
		if err == nil {
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return errors.New("session_browser_isolation_request_not_regular")
			}
			data, err := sessionReadPublic(barrier, 4096)
			// This test-only signal has one exact canonical form. The product
			// archive decoder intentionally accepts only its own closed schemas.
			if err != nil || !bytes.Equal(bytes.TrimSpace(data), []byte(`{"request":true}`)) {
				return errors.New("session_browser_isolation_request_invalid")
			}
			closed := make([]string, 0, len(loaders)-1)
			for name := range loaders {
				if name != "performance" {
					closed = append(closed, name)
				}
			}
			sort.Strings(closed)
			for _, name := range closed {
				loaders[name].Close()
				if model, ok := loaders[name].source.(*SessionModel); ok {
					model.Close()
				}
			}
			// This benchmark represents one production panel. Release unused
			// fixture evidence as well as joining its background readers.
			runtime.GC()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			file, err := os.OpenFile(ready, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return errors.New("session_browser_isolation_receipt_unavailable")
			}
			encodeErr := json.NewEncoder(file).Encode(map[string]any{"closed_fixture_loaders": closed, "active_fixture": "performance", "utc": time.Now().UTC()})
			closeErr := file.Close()
			if encodeErr != nil || closeErr != nil {
				return errors.New("session_browser_isolation_receipt_failed")
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func TestSessionBrowserIsolationBarrierStopsOnlyUnusedReaders(t *testing.T) {
	loaders := make(map[string]*SessionLoader)
	for _, name := range []string{"normal", "before", "malicious", "blackhole", "performance", "tampered"} {
		loader, err := newSessionLoader(newSessionLoadingTestSource(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		loaders[name] = loader
		t.Cleanup(loader.Close)
	}
	root := t.TempDir()
	barrier, ready := filepath.Join(root, "request.json"), filepath.Join(root, "ready.json")
	if err := os.WriteFile(barrier, []byte("{\"request\":true}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sessionBrowserIsolationBarrier(ctx, barrier, ready, loaders); err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		Closed []string `json:"closed_fixture_loaders"`
		Active string   `json:"active_fixture"`
	}
	data, err := os.ReadFile(ready)
	if err != nil || json.Unmarshal(data, &receipt) != nil || receipt.Active != "performance" || strings.Join(receipt.Closed, ",") != "before,blackhole,malicious,normal,tampered" {
		t.Fatal("invalid reader-isolation receipt")
	}
	for name, loader := range loaders {
		_, err := loader.Snapshot(ctx)
		if name == "performance" && !errors.Is(err, errSessionLoading) || name != "performance" && (err == nil || err.Error() != "session_loading_closed") {
			t.Fatalf("wrong reader lifecycle for %s: %v", name, err)
		}
	}
}
