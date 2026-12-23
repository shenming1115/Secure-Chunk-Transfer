package transferctl

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

func TestSessionTrustPointPreservesRecordedState(t *testing.T) {
	dir := t.TempDir()
	eventsPath := filepath.Join(dir, "events.jsonl")
	checkpointPath := filepath.Join(dir, "coordinator-checkpoint.json.r1")
	now := time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)
	events := []metrics.Event{
		{Timestamp: now, Type: "multi_receiver_session", SessionID: "test-session", Metrics: map[string]any{"receivers": []string{"r1"}}},
		{Timestamp: now.Add(time.Second), Type: "assignment", SessionID: "test-session", AgentID: "a1", Attempt: 1, Metrics: map[string]any{"receiver_id": "r1", "decision": map[string]any{"state": "healthy", "security_trust": 1.0, "operational_reliability": 1.0}}},
		{Timestamp: now.Add(2 * time.Second), Type: "agent_state_transition", SessionID: "test-session", AgentID: "a1", Status: "deprioritized", Reason: "security_evidence:hash_mismatch", Metrics: map[string]any{"receiver_id": "r1", "from": "healthy", "to": "deprioritized", "security_trust": .8, "operational_reliability": .9}},
		// This is the exact existing emitter shape: state is Status, not metrics.state.
		{Timestamp: now.Add(3 * time.Second), Type: "agent_trust_snapshot", SessionID: "test-session", AgentID: "a1", Status: "quarantined", Metrics: map[string]any{"security_trust": .5, "operational_reliability": .6}},
		{Timestamp: now.Add(4 * time.Second), Type: "assignment", SessionID: "test-session", AgentID: "a1", Attempt: 2, Metrics: map[string]any{"receiver_id": "r1", "decision": map[string]any{"security_trust": .4, "operational_reliability": .5}}},
		{Timestamp: now.Add(5 * time.Second), Type: "assignment", SessionID: "test-session", AgentID: "a1", Attempt: 3, Metrics: map[string]any{"receiver_id": "r1", "decision": map[string]any{"state": "/synthetic/private/token", "security_trust": .3, "operational_reliability": .4}}},
	}
	sessionWrite(t, eventsPath, sessionEncodeEvents(t, events, nil))
	eventsBefore, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ saved, want string }{{"probation", "probation"}, {"/synthetic/private/state", "unknown"}, {"", ""}} {
		t.Run("checkpoint-"+tc.want, func(t *testing.T) {
			checkpoint := map[string]any{"session_id": "test-session", "saved_at": now.Add(10 * time.Second), "state": map[string]any{"Chunks": map[string]any{"0": map[string]any{"State": "pending"}}, "Agents": map[string]any{"a1": map[string]any{"SecurityTrust": .6, "OperationalReliability": .7, "AgentState": tc.saved}}}}
			data, err := json.Marshal(checkpoint)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(checkpointPath, data, 0600); err != nil {
				t.Fatal(err)
			}
			model, err := NewSessionModel(SessionOptions{EventsPath: eventsPath, CheckpointDir: dir})
			if err != nil {
				t.Fatal(err)
			}
			defer model.Close()
			snapshot := sessionSnapshot(t, model)
			if len(snapshot.Agents) != 1 || len(snapshot.Agents[0].History) != 6 || len(snapshot.Events) != len(events) {
				t.Fatal("observation count changed")
			}
			states := []string{"healthy", "deprioritized", "quarantined", "", "unknown", tc.want}
			security := []float64{1, .8, .5, .4, .3, .6}
			operational := []float64{1, .9, .6, .5, .4, .7}
			sources := []string{"assignment_decision", "state_transition", "trust_snapshot", "assignment_decision", "assignment_decision", "checkpoint"}
			for i, point := range snapshot.Agents[0].History {
				if point.State != states[i] || point.Source != sources[i] || point.SecurityTrust == nil || point.OperationalReliability == nil || *point.SecurityTrust != security[i] || *point.OperationalReliability != operational[i] {
					t.Fatalf("recorded trust point %d changed: %+v", i, point)
				}
			}
			for i, projected := range snapshot.Events {
				if projected.Type != events[i].Type || projected.Status != sessionCode(events[i].Status) || projected.Sequence != i+1 || !projected.Timestamp.Equal(events[i].Timestamp) {
					t.Fatal("event projection changed")
				}
			}
			encoded, _ := json.Marshal(snapshot)
			if strings.Contains(string(encoded), "/synthetic/private/") {
				t.Fatal("unsafe recorded state leaked")
			}
			after, err := os.ReadFile(checkpointPath)
			if err != nil || !bytes.Equal(after, data) {
				t.Fatal("checkpoint was modified")
			}
		})
	}
	eventsAfter, err := os.ReadFile(eventsPath)
	if err != nil || !bytes.Equal(eventsBefore, eventsAfter) {
		t.Fatal("event file was modified")
	}
}

func sessionFollowPrivateDir(t *testing.T, path string) string {
	t.Helper()
	if err := storageutil.EnsurePrivateDirectory(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func sessionFollowBase(t *testing.T) string {
	t.Helper()
	return sessionFollowPrivateDir(t, filepath.Join(t.TempDir(), "private-base"))
}

func sessionFollowSelect(t *testing.T, base, id string) {
	t.Helper()
	data, err := json.Marshal(sessionFollowPointer{Schema: "capstone-session-follow-v1", ScenarioID: id})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(base, "session-view-current.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func sessionFollowScene(t *testing.T, base, id, session string, chunk int, key []byte) string {
	t.Helper()
	root := sessionFollowPrivateDir(t, filepath.Join(base, "scenario-runs", id))
	events := sessionTestEvents()
	events[0].Metrics["receivers"] = []string{"r1"}
	for i := range events {
		events[i].SessionID = session
		events[i].ChunkIndex = chunk
	}
	sessionWrite(t, filepath.Join(root, "events.jsonl"), sessionEncodeEvents(t, events, key))
	return root
}

func TestSessionFollowerInitialWaitingAndClosed(t *testing.T) {
	for _, secret := range [][]byte{nil, []byte("public-unit-follow-audit-value")} {
		base := sessionFollowBase(t)
		follower, err := NewSessionFollower(base, secret)
		if err != nil {
			t.Fatal(err)
		}
		s, err := follower.Snapshot(context.Background())
		wantMAC := "not_provided"
		if len(secret) > 0 {
			wantMAC = "unavailable"
		}
		if err != nil || s.Mode != "live" || s.Integrity.ChainStatus != "empty" || s.Integrity.MACStatus != wantMAC || len(s.Lanes) != 0 || len(s.Events) != 0 || len(s.DiagnosticRules) != 5 {
			t.Fatalf("waiting snapshot=%+v error=%v", s, err)
		}
		follower.Close()
		follower.Close()
		if _, err = follower.Snapshot(context.Background()); err == nil {
			t.Fatal("closed follower remained readable")
		}
		for _, value := range follower.secret {
			if value != 0 {
				t.Fatal("closed follower retained secret copy")
			}
		}
	}
}

func TestSessionFollowerSwitchesActualModelsWithoutMixingOrLoginReset(t *testing.T) {
	base := sessionFollowBase(t)
	key := []byte("public-unit-follow-audit-value")
	sessionFollowScene(t, base, "scenario-one", "first-session", 1, key)
	sessionFollowScene(t, base, "scenario-two", "second-session", 2, key)
	follower, err := NewSessionFollower(base, key)
	if err != nil {
		t.Fatal(err)
	}
	defer follower.Close()
	h, err := NewSessionHandler(follower, []byte(strings.Repeat("synthetic-follow-login-", 2)), "127.0.0.1:8788")
	if err != nil {
		t.Fatal(err)
	}
	cookie, csrf := sessionAuthLogin(t, h)
	nonce, expiry := h.sessionAuth.nonce, h.sessions[cookie.Value].expires
	var prior *SessionModel
	for _, tc := range []struct {
		id, session string
		chunk       int
	}{{"scenario-one", "first-session", 1}, {"scenario-two", "second-session", 2}} {
		sessionFollowSelect(t, base, tc.id)
		w := sessionAuthRequest(h, http.MethodGet, "/api/status", "", cookie, "")
		if w.Code != 200 {
			t.Fatalf("switch status=%d body=%s", w.Code, w.Body.String())
		}
		var response struct {
			SessionSnapshot
			CSRF string `json:"csrf_token"`
		}
		if json.Unmarshal(w.Body.Bytes(), &response) != nil {
			t.Fatal("invalid status JSON")
		}
		if response.SessionID != tc.session || response.CSRF != csrf || response.Integrity.ChainStatus != "verified" || response.Integrity.MACStatus != "verified" || len(response.Events) != len(sessionTestEvents()) || len(response.Lanes) != 1 || h.sessionAuth.nonce != nonce || h.sessions[cookie.Value].expires != expiry {
			t.Fatalf("source or authentication state mixed: %+v", response)
		}
		for _, attempt := range response.Attempts {
			if attempt.ChunkIndex != tc.chunk {
				t.Fatalf("previous attempt retained: %+v", attempt)
			}
		}
		if prior != nil && (!prior.closed || prior == follower.model) {
			t.Fatal("old evidence reader not closed/replaced")
		}
		prior = follower.model
	}
	if string(key) != "public-unit-follow-audit-value" {
		t.Fatal("caller secret buffer was modified")
	}
}

func TestSessionFollowerNewSelectionWaitsForNewLog(t *testing.T) {
	base := sessionFollowBase(t)
	sessionFollowScene(t, base, "old-scenario", "old-session", 0, nil)
	sessionFollowPrivateDir(t, filepath.Join(base, "scenario-runs", "new-scenario"))
	follower, err := NewSessionFollower(base, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer follower.Close()
	sessionFollowSelect(t, base, "old-scenario")
	old, err := follower.Snapshot(context.Background())
	if err != nil || len(old.Events) == 0 {
		t.Fatal("old scene did not load")
	}
	sessionFollowSelect(t, base, "new-scenario")
	waiting, err := follower.Snapshot(context.Background())
	if err != nil || len(waiting.Events) != 0 || len(waiting.Lanes) != 0 || waiting.SessionID != "" || waiting.Integrity.ChainStatus != "empty" {
		t.Fatalf("old scene leaked into waiting selection: %+v %v", waiting, err)
	}
	if !strings.Contains(strings.Join(waiting.Warnings, ","), "events_not_created_yet") {
		t.Fatal("missing log waiting marker")
	}
}

func TestSessionFollowerInvalidPointerFailsClosed(t *testing.T) {
	base := sessionFollowBase(t)
	sessionFollowScene(t, base, "scenario-one", "first-session", 1, nil)
	follower, err := NewSessionFollower(base, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer follower.Close()
	for _, document := range []string{
		`{"schema":"wrong","scenario_id":"scenario-one"}`,
		`{"schema":"capstone-session-follow-v1","scenario_id":"../outside"}`,
		`{"schema":"capstone-session-follow-v1","scenario_id":"C:\\outside"}`,
		`{"schema":"capstone-session-follow-v1","scenario_id":"/outside"}`,
		`{"schema":"capstone-session-follow-v1","scenario_id":"scenario-one","scenario_id":"scenario-two"}`,
		`{"Schema":"capstone-session-follow-v1","scenario_id":"scenario-one"}`,
		`{"schema":"capstone-session-follow-v1","scenario_id":"scenario-one","Scenario_ID":"scenario-one"}`,
		`{"schema":"capstone-session-follow-v1","scenario_id":"scenario-one","extra":true}`,
		strings.Repeat(" ", 4097),
	} {
		sessionFollowSelect(t, base, "scenario-one")
		if _, err = follower.Snapshot(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(base, "session-view-current.json"), []byte(document), 0600); err != nil {
			t.Fatal(err)
		}
		if s, err := follower.Snapshot(context.Background()); err == nil || len(s.Events) != 0 || len(s.Lanes) != 0 {
			t.Fatal("invalid pointer returned cached scene")
		}
	}
	sessionFollowSelect(t, base, "scenario-one")
	if _, err = follower.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(base, "session-view-current.json")); err != nil {
		t.Fatal(err)
	}
	if _, err = follower.Snapshot(context.Background()); err == nil {
		t.Fatal("removed pointer returned cached scene")
	}
}

func TestSessionFollowerRejectsLinkedBaseAndSelectedRoot(t *testing.T) {
	base := sessionFollowBase(t)
	link := filepath.Join(t.TempDir(), "linked-base")
	sessionTestDirectoryLink(t, base, link)
	if follower, err := NewSessionFollower(link, nil); err == nil {
		follower.Close()
		t.Fatal("linked base accepted")
	}
	outsideBase := sessionFollowBase(t)
	outsideRoot := sessionFollowScene(t, outsideBase, "outside-scene", "outside-session", 99, nil)
	sessionFollowPrivateDir(t, filepath.Join(base, "scenario-runs"))
	selected := filepath.Join(base, "scenario-runs", "linked-scene")
	sessionTestDirectoryLink(t, outsideRoot, selected)
	sessionFollowSelect(t, base, "linked-scene")
	follower, err := NewSessionFollower(base, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer follower.Close()
	if _, err = follower.Snapshot(context.Background()); err == nil {
		t.Fatal("linked selected root accepted")
	}
}

func TestSessionFollowerRechecksUnchangedSelectionAfterRootReplacement(t *testing.T) {
	base := sessionFollowBase(t)
	root := sessionFollowScene(t, base, "scenario-one", "first-session", 1, nil)
	sessionFollowSelect(t, base, "scenario-one")
	follower, err := NewSessionFollower(base, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer follower.Close()
	if _, err = follower.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	outsideBase := sessionFollowBase(t)
	outsideRoot := sessionFollowScene(t, outsideBase, "outside-scene", "outside-session", 99, nil)
	if err = os.Rename(root, root+"-saved"); err != nil {
		t.Fatal(err)
	}
	sessionTestDirectoryLink(t, outsideRoot, root)
	if s, err := follower.Snapshot(context.Background()); err == nil || len(s.Events) != 0 {
		t.Fatal("unchanged pointer followed a replaced directory")
	}
}
