//go:build !race

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/transferctl"
)

type sessionLiveReplayGate struct {
	ready *atomic.Bool
	model *transferctl.SessionModel
}

func (g sessionLiveReplayGate) Snapshot(ctx context.Context) (transferctl.SessionSnapshot, error) {
	if !g.ready.Load() {
		return transferctl.SessionSnapshot{}, errors.New("replay_waiting_for_local_test_completion")
	}
	return g.model.Snapshot(ctx)
}

type sessionLiveObservation struct {
	At     time.Time      `json:"at"`
	Events int            `json:"events"`
	Lanes  map[string]int `json:"completed_by_lane"`
}

// Real v3 transfers write events and checkpoints while the actual session model
// and (when explicitly enabled) browser repeatedly read them. No copied/timed
// replay stream stands in for the growing Coordinator log.
func TestSessionLiveGrowingEvidenceRound2(t *testing.T) {
	root := t.TempDir()
	if output := os.Getenv("SESSION_ROUND2_EVIDENCE_DIR"); output != "" {
		if err := os.MkdirAll(output, 0700); err != nil {
			t.Fatal(err)
		}
		var err error
		root, err = os.MkdirTemp(output, "live-session-")
		if err != nil {
			t.Fatal(err)
		}
	}
	evidence := filepath.Join(root, "evidence")
	if err := os.MkdirAll(evidence, 0700); err != nil {
		t.Fatal(err)
	}
	live, err := transferctl.NewSessionModel(transferctl.SessionOptions{EventsPath: filepath.Join(evidence, "events.jsonl"), CheckpointDir: evidence, Secret: []byte("dev-secret")})
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	replay, err := transferctl.NewSessionModel(transferctl.SessionOptions{ReplayDir: evidence, Secret: []byte("dev-secret")})
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	var ready atomic.Bool
	tokenFile := filepath.Join(t.TempDir(), "local-view-token.txt")
	token, err := batch.LoadControlToken(tokenFile, true)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token)
	serve := func(source transferctl.SessionViewSource) *httptest.Server {
		loader, err := transferctl.NewSessionLoader(source)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(loader.Close)
		s := httptest.NewUnstartedServer(http.NotFoundHandler())
		h, err := transferctl.NewSessionHandler(loader, token, s.Listener.Addr().String())
		if err != nil {
			s.Close()
			t.Fatal(err)
		}
		s.Config.Handler = h
		s.Start()
		t.Cleanup(s.Close)
		return s
	}
	liveHTTP := serve(live)
	replayHTTP := serve(sessionLiveReplayGate{&ready, replay})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var observers sync.WaitGroup
	var mu sync.Mutex
	observations := []sessionLiveObservation{}
	failures := []string{}
	observers.Add(1)
	go func() {
		defer observers.Done()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		previous := map[string]int{}
		lastEvents := 0
		for {
			s, err := live.Snapshot(ctx)
			if err != nil && ctx.Err() == nil {
				mu.Lock()
				failures = append(failures, "snapshot_error")
				mu.Unlock()
			}
			if err == nil {
				mu.Lock()
				counts := map[string]int{}
				if len(s.Events) < lastEvents {
					failures = append(failures, "event_count_regressed")
				}
				lastEvents = len(s.Events)
				seen := map[int]bool{}
				for _, event := range s.Events {
					if seen[event.Sequence] {
						failures = append(failures, "duplicate_event_sequence")
					}
					seen[event.Sequence] = true
				}
				for _, lane := range s.Lanes {
					counts[lane.ID] = lane.Completed
					if lane.Completed < previous[lane.ID] {
						failures = append(failures, "completed_count_regressed")
					}
					previous[lane.ID] = lane.Completed
				}
				if s.Integrity.ChainStatus == "broken" || s.Integrity.MACStatus == "failed" {
					failures = append(failures, "live_integrity_failed")
				}
				observations = append(observations, sessionLiveObservation{time.Now().UTC(), len(s.Events), counts})
				mu.Unlock()
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	t.Cleanup(func() { cancel(); observers.Wait() })
	var browser *exec.Cmd
	var browserOutput, browserError bytes.Buffer
	var browserDone chan error
	var browserExited chan struct{}
	t.Cleanup(func() {
		cancel()
		if browserExited != nil {
			select {
			case <-browserExited:
			case <-time.After(10 * time.Second):
				t.Error("local browser child did not exit")
			}
		}
	})
	if os.Getenv("SESSION_ROUND2_BROWSER") == "1" {
		node, packagePath := os.Getenv("SESSION_BROWSER_NODE"), os.Getenv("TRANSFER_PLAYWRIGHT_PACKAGE")
		if node == "" || packagePath == "" {
			t.Fatal("explicit existing local browser runtime required")
		}
		output := filepath.Join(root, "browser")
		if err := os.MkdirAll(output, 0700); err != nil {
			t.Fatal(err)
		}
		script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "test-transfer-session-live-browser.cjs"))
		if err != nil {
			t.Fatal(err)
		}
		browser = exec.CommandContext(ctx, node, script)
		browser.Env = append(os.Environ(), "SESSION_BROWSER_LIVE_URL="+liveHTTP.URL, "SESSION_BROWSER_LIVE_REPLAY_URL="+replayHTTP.URL, "SESSION_BROWSER_TOKEN_FILE="+tokenFile, "SESSION_BROWSER_OUTPUT="+output)
		browser.Stdout = &browserOutput
		browser.Stderr = &browserError
		browserDone = make(chan error, 1)
		browserExited = make(chan struct{})
		go func() { defer close(browserExited); browserDone <- browser.Run() }()
		deadline := time.Now().Add(35 * time.Second)
		for {
			if _, err := os.Stat(filepath.Join(output, "live-browser-ready.json")); err == nil {
				break
			}
			select {
			case err := <-browserDone:
				t.Fatalf("browser startup failed: %v %s", err, browserError.String())
			default:
			}
			if time.Now().After(deadline) {
				t.Fatal("browser readiness deadline exceeded")
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	address := isolationStartNATS(t, root)
	report := sessionMaliciousIntegration(t, address, evidence, 128, false, false)
	ready.Store(true)
	if report.ExitCode != 0 {
		t.Fatalf("local three-lane run failed: %+v", report.Finals)
	}
	if browser != nil {
		select {
		case err := <-browserDone:
			if err != nil {
				t.Errorf("live browser failed: %v %s", err, browserError.String())
			}
		case <-time.After(60 * time.Second):
			t.Error("live browser completion deadline exceeded")
		}
		if err := os.WriteFile(filepath.Join(root, "live-browser.stdout.txt"), browserOutput.Bytes(), 0600); err != nil {
			t.Error(err)
		}
		if err := os.WriteFile(filepath.Join(root, "live-browser.stderr.txt"), browserError.Bytes(), 0600); err != nil {
			t.Error(err)
		}
	}
	cancel()
	observers.Wait()
	finalLive, err := live.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	finalReplay, err := replay.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Ignore poll time and mode. All counted results, attempts and timeline
	// buckets must agree with a fresh read of the same completed evidence.
	if !reflect.DeepEqual(finalLive.Lanes, finalReplay.Lanes) || !reflect.DeepEqual(finalLive.Events, finalReplay.Events) || !reflect.DeepEqual(finalLive.Attempts, finalReplay.Attempts) || !reflect.DeepEqual(finalLive.Timeline, finalReplay.Timeline) {
		t.Fatal("live final projection differs from replay")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(failures) > 0 {
		t.Errorf("live observer failures: %v", failures)
	}
	growing := 0
	for _, o := range observations {
		if o.Events > 0 && o.Events < len(finalReplay.Events) {
			growing++
		}
	}
	if growing < 3 {
		t.Errorf("insufficient real growing-log observations: %d", growing)
	}
	if finalLive.Verified != 3 || finalLive.Integrity.ChainStatus != "verified" || finalLive.Integrity.MACStatus != "verified" {
		t.Fatal("final live evidence did not verify")
	}
	public := struct {
		Observations []sessionLiveObservation    `json:"observations"`
		Failures     []string                    `json:"failures"`
		Growing      int                         `json:"growing_observations"`
		Final        transferctl.SessionSnapshot `json:"final"`
		ReplayEqual  bool                        `json:"final_matches_replay"`
	}{observations, failures, growing, finalLive, true}
	data, err := json.MarshalIndent(public, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "live-observation-report.json"), append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("SESSION_LIVE_EVIDENCE=%s growing_observations=%d final_verified=%d/%d", root, growing, finalLive.Verified, finalLive.LaneCount)
}
