package transferctl

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

func sessionTestEvents() []metrics.Event {
	now := time.Date(2026, 10, 19, 0, 0, 0, 0, time.UTC)
	return []metrics.Event{
		{Timestamp: now, Type: "multi_receiver_session", SessionID: "test-session", Metrics: map[string]any{"receivers": []string{"r1", "r2", "r3"}}},
		{Timestamp: now.Add(time.Second), Type: "assignment", SessionID: "test-session", AgentID: "a1", Attempt: 1, Metrics: map[string]any{"receiver_id": "r1", "decision": map[string]any{"security_trust": 1.0, "operational_reliability": 1.0, "state": "healthy"}}},
		{Timestamp: now.Add(2 * time.Second), Type: "timeout", SessionID: "test-session", AgentID: "a1", Attempt: 1, Status: "requeued", Reason: "lease_timeout", Metrics: map[string]any{"receiver_id": "r1"}},
		{Timestamp: now.Add(3 * time.Second), Type: "assignment", SessionID: "test-session", AgentID: "a2", Attempt: 2, Metrics: map[string]any{"receiver_id": "r1"}},
		{Timestamp: now.Add(4 * time.Second), Type: "result", SessionID: "test-session", AgentID: "a1", Attempt: 1, Status: "stale", Reason: "stale_result", Metrics: map[string]any{"receiver_id": "r1"}},
		{Timestamp: now.Add(5 * time.Second), Type: "result", SessionID: "test-session", AgentID: "a2", Attempt: 2, Status: "completed", DurationMS: 35, Metrics: map[string]any{"receiver_id": "r1"}},
		{Timestamp: now.Add(6 * time.Second), Type: "receiver_lane_final", SessionID: "test-session", Status: "verified", Metrics: map[string]any{"receiver_id": "r1", "blake3": strings.Repeat("a", 64)}},
		{Timestamp: now.Add(7 * time.Second), Type: "multi_receiver_final", SessionID: "test-session", Status: "partial"},
	}
}

func sessionEncodeEvents(t *testing.T, events []metrics.Event, key []byte) [][]byte {
	t.Helper()
	lines := make([][]byte, 0, len(events))
	previous := ""
	for _, e := range events {
		e.PreviousHash = previous
		e.EventHash = metrics.ComputeEventHash(e)
		if len(key) > 0 {
			e.AuditMAC = metrics.ComputeEventMAC(e, key)
		}
		previous = e.EventHash
		line, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, append(line, '\n'))
	}
	return lines
}

func sessionWrite(t *testing.T, path string, lines [][]byte) {
	t.Helper()
	var data []byte
	for _, line := range lines {
		data = append(data, line...)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func sessionSnapshot(t *testing.T, model *SessionModel) SessionSnapshot {
	t.Helper()
	s, err := model.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSessionModelChainAndMAC(t *testing.T) {
	key := []byte("fixture-public-audit-value")
	lines := sessionEncodeEvents(t, sessionTestEvents(), key)
	for _, tc := range []struct {
		name       string
		change     func([][]byte) [][]byte
		key        []byte
		chain, mac string
		first      int
	}{
		{"valid", func(v [][]byte) [][]byte { return v }, key, "verified", "verified", 0},
		{"without-key", func(v [][]byte) [][]byte { return v }, nil, "verified", "not_provided", 0},
		{"wrong-key", func(v [][]byte) [][]byte { return v }, []byte("wrong-public-fixture-value"), "verified", "failed", 0},
		{"tamper", func(v [][]byte) [][]byte {
			v[2] = []byte(strings.Replace(string(v[2]), "lease_timeout", "forged_reason", 1))
			return v
		}, key, "broken", "failed", 3},
		{"delete-middle", func(v [][]byte) [][]byte { return append(v[:2], v[3:]...) }, key, "broken", "unavailable", 3},
		{"duplicate-key", func(v [][]byte) [][]byte {
			v[0] = []byte(`{"timestamp":"2026-10-19T00:00:00Z","type":"result","type":"assignment"}` + "\n")
			return v
		}, key, "broken", "unavailable", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copyLines := make([][]byte, len(lines))
			for i := range lines {
				copyLines[i] = append([]byte(nil), lines[i]...)
			}
			path := filepath.Join(t.TempDir(), "events.jsonl")
			sessionWrite(t, path, tc.change(copyLines))
			m, err := NewSessionModel(SessionOptions{EventsPath: path, Secret: tc.key})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			s := sessionSnapshot(t, m)
			if s.Integrity.ChainStatus != tc.chain || s.Integrity.MACStatus != tc.mac || s.Integrity.FirstBreakLine != tc.first {
				t.Fatalf("integrity=%+v", s.Integrity)
			}
			data, _ := json.Marshal(s)
			if len(tc.key) > 0 && strings.Contains(string(data), string(tc.key)) {
				t.Fatal("audit secret disclosed")
			}
		})
	}
}

func TestSessionModelIncrementalHalfLineRotationAndTruncation(t *testing.T) {
	lines := sessionEncodeEvents(t, sessionTestEvents(), nil)
	path := filepath.Join(t.TempDir(), "events.jsonl")
	cut := len(lines[1]) / 2
	sessionWrite(t, path, [][]byte{lines[0], lines[1][:cut]})
	m, err := NewSessionModel(SessionOptions{EventsPath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := sessionSnapshot(t, m)
	if len(s.Events) != 1 || s.Integrity.ChainStatus != "incomplete" {
		t.Fatalf("half-line=%+v events=%d", s.Integrity, len(s.Events))
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(lines[1][cut:]); err != nil {
		t.Fatal(err)
	}
	f.Close()
	s = sessionSnapshot(t, m)
	if len(s.Events) != 2 || s.Integrity.ChainStatus != "verified" {
		t.Fatalf("append=%+v events=%d", s.Integrity, len(s.Events))
	}
	// A new inode whose first predecessor matches the observed old file is an
	// ordinary rotation, and retains the full authenticated event sequence.
	if err = os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	sessionWrite(t, path, lines[2:4])
	s = sessionSnapshot(t, m)
	if len(s.Events) != 4 || s.Integrity.ChainStatus != "verified" {
		t.Fatalf("rotation=%+v events=%d", s.Integrity, len(s.Events))
	}
	// Rewriting the current inode loses a suffix. The model preserves its old
	// observations, flags the gap, and cannot claim a verified complete log.
	sessionWrite(t, path, [][]byte{lines[0]})
	s = sessionSnapshot(t, m)
	if s.Integrity.ChainStatus == "verified" || !s.Integrity.Truncated {
		t.Fatalf("truncate=%+v", s.Integrity)
	}
}

func TestSessionModelReplayFinalLineAndBounds(t *testing.T) {
	t.Run("final-line-without-LF", func(t *testing.T) {
		dir := t.TempDir()
		lines := sessionEncodeEvents(t, sessionTestEvents()[:1], nil)
		lines[0] = lines[0][:len(lines[0])-1]
		sessionWrite(t, filepath.Join(dir, "events.jsonl"), lines)
		m, err := NewSessionModel(SessionOptions{ReplayDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		s := sessionSnapshot(t, m)
		if len(s.Events) != 1 || s.Integrity.ChainStatus != "verified" {
			t.Fatalf("%+v", s.Integrity)
		}
	})
	t.Run("line-limit", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "events.jsonl")
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < maxReplayLines+1; i++ {
			if _, err = f.WriteString("{}\n"); err != nil {
				t.Fatal(err)
			}
		}
		f.Close()
		m, err := NewSessionModel(SessionOptions{EventsPath: path})
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		s := sessionSnapshot(t, m)
		if !s.Integrity.Truncated || s.Integrity.Lines != maxReplayLines || s.Integrity.ChainStatus == "verified" {
			t.Fatalf("%+v", s.Integrity)
		}
	})
	t.Run("byte-limit", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "events.jsonl")
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		// Several bounded lines reach the whole-file budget without requiring a
		// giant single JSON allocation or bypassing the per-line protection.
		block := []byte(strings.Repeat(" ", 1<<20) + "\n")
		for i := 0; i < 33; i++ {
			if _, err = f.Write(block); err != nil {
				t.Fatal(err)
			}
		}
		f.Close()
		m, err := NewSessionModel(SessionOptions{EventsPath: path})
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		s := sessionSnapshot(t, m)
		if !s.Integrity.Truncated || s.Integrity.Bytes != maxReplayBytes || s.Integrity.ChainStatus == "verified" {
			t.Fatalf("%+v", s.Integrity)
		}
	})
}

func TestSessionModelLaneStatsAndAttemptHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	sessionWrite(t, path, sessionEncodeEvents(t, sessionTestEvents(), nil))
	m, err := NewSessionModel(SessionOptions{EventsPath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := sessionSnapshot(t, m)
	if len(s.Lanes) != 3 || s.Verified != 1 || s.Lanes[0].Completed != 1 || s.Lanes[0].Requeue != 1 || !s.Lanes[0].Verified {
		t.Fatalf("lanes=%+v", s.Lanes)
	}
	if len(s.Attempts) != 2 || !s.Attempts[0].Expired || s.Attempts[0].AgentID != "a1" || s.Attempts[1].AgentID != "a2" || s.Attempts[1].Status != "completed" || s.Attempts[1].DurationMS != 35 {
		t.Fatalf("attempts=%+v", s.Attempts)
	}
	if s.Attempts[0].ChunkIndex != 0 || len(s.Attempts[0].EventSequences) != 3 {
		t.Fatalf("chunk0/late receipt history=%+v", s.Attempts[0])
	}
	if len(s.Agents) != 2 || len(s.Agents[0].History) != 1 || s.Agents[0].History[0].Source != "assignment_decision" {
		t.Fatalf("agents=%+v", s.Agents)
	}
}

func TestSessionModelRedactsUnsafeEvidence(t *testing.T) {
	key := []byte("fixture-secret-value")
	events := sessionTestEvents()
	events[1].AgentID = "fixture-secret-value"
	events[2].Reason = "/home/user/private.key: token=secret"
	events[2].Metrics["private_key"] = "must-not-appear"
	path := filepath.Join(t.TempDir(), "events.jsonl")
	sessionWrite(t, path, sessionEncodeEvents(t, events, key))
	m, err := NewSessionModel(SessionOptions{EventsPath: path, Secret: key})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := sessionSnapshot(t, m)
	data, _ := json.Marshal(s)
	for _, forbidden := range []string{string(key), "must-not-appear", "private.key", "token=secret", "audit_mac", "previous_event_hash", "event_hash"} {
		if strings.Contains(string(data), forbidden) {
			t.Fatalf("disclosed %q", forbidden)
		}
	}
}

func sessionHasDiagnostic(s SessionSnapshot, code string) bool {
	for _, d := range s.Diagnostics {
		if d.Code == code {
			return true
		}
	}
	return false
}

func TestSessionDiagnosticRulesPositiveAndNegative(t *testing.T) {
	now := time.Date(2026, 10, 19, 0, 0, 0, 0, time.UTC)
	makeFailure := func(lane string, seq, chunk int) SessionEvent {
		return SessionEvent{Sequence: seq, Timestamp: now.Add(time.Duration(seq) * time.Second), LaneID: lane, Type: "result", Status: "rejected", Reason: "write_failed", ChunkIndex: &chunk}
	}
	for _, code := range []string{"receiver_write_failed", "matching_failure_boundary", "failure_before_fault", "concentrated_expiry", "prolonged_deprioritization"} {
		t.Run(code, func(t *testing.T) {
			positive := SessionSnapshot{Events: []SessionEvent{}, Markers: []SessionEvent{}}
			switch code {
			case "receiver_write_failed":
				for i := 1; i <= 10; i++ {
					positive.Events = append(positive.Events, makeFailure("r1", i, 0))
				}
			case "matching_failure_boundary":
				for _, id := range []string{"r1", "r2"} {
					index := 0
					positive.Events = append(positive.Events, SessionEvent{Sequence: len(positive.Events) + 1, Timestamp: now, LaneID: id, Type: "result", Status: "completed", ChunkIndex: &index})
					for i := 0; i < 10; i++ {
						positive.Events = append(positive.Events, makeFailure(id, len(positive.Events)+1, 1))
					}
				}
			case "failure_before_fault":
				positive.Events = []SessionEvent{makeFailure("r1", 1, 0)}
				positive.Markers = []SessionEvent{{Type: "fault_started", Timestamp: now.Add(2 * time.Second)}}
			case "concentrated_expiry":
				for i := 1; i <= 3; i++ {
					positive.Events = append(positive.Events, SessionEvent{Sequence: i, Timestamp: now.Add(time.Duration(i) * time.Second), Type: "timeout", AgentID: "a1", LaneID: "r1", Expired: true})
				}
			case "prolonged_deprioritization":
				positive.Events = []SessionEvent{{Sequence: 1, Timestamp: now, Type: "agent_state_transition", AgentID: "a1", Status: "deprioritized"}}
				positive.EndedAt = now.Add(31 * time.Second)
			}
			positive.Diagnostics = sessionDiagnose(positive)
			if !sessionHasDiagnostic(positive, code) {
				t.Fatalf("no positive %s: %+v", code, positive.Diagnostics)
			}
			for _, d := range positive.Diagnostics {
				if d.Sequence < 1 || !strings.Contains(d.Message, "may") || !strings.Contains(d.Message, "Consider") {
					t.Fatalf("unanchored or definitive diagnostic=%+v", d)
				}
			}
			negative := positive
			switch code {
			case "receiver_write_failed":
				negative.Events = negative.Events[:9]
			case "matching_failure_boundary":
				negative.Events = negative.Events[:11]
			case "failure_before_fault":
				negative.Markers = []SessionEvent{{Type: "fault_started", Timestamp: now}}
			case "concentrated_expiry":
				negative.Events = negative.Events[:2]
			case "prolonged_deprioritization":
				negative.EndedAt = now.Add(29 * time.Second)
			}
			negative.Diagnostics = sessionDiagnose(negative)
			if sessionHasDiagnostic(negative, code) {
				t.Fatalf("false positive %s", code)
			}
		})
	}
}

func TestSessionModelCloseAndSourceValidation(t *testing.T) {
	if _, err := NewSessionModel(SessionOptions{}); err == nil {
		t.Fatal("missing source accepted")
	}
	if _, err := NewSessionModel(SessionOptions{ReplayDir: t.TempDir(), EventsPath: "events.jsonl"}); err == nil {
		t.Fatal("conflicting source accepted")
	}
	path := filepath.Join(t.TempDir(), "events.jsonl")
	sessionWrite(t, path, sessionEncodeEvents(t, sessionTestEvents(), nil))
	m, err := NewSessionModel(SessionOptions{EventsPath: path})
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	if _, err = m.Snapshot(context.Background()); err == nil {
		t.Fatal("closed model read")
	}
}

func TestSessionModelDetectsHistoricalRewriteWithUnchangedMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	lines := sessionEncodeEvents(t, sessionTestEvents(), nil)
	sessionWrite(t, path, lines)
	m, err := NewSessionModel(SessionOptions{EventsPath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := sessionSnapshot(t, m)
	if s.Integrity.ChainStatus != "verified" {
		t.Fatal(s.Integrity)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	lines[2] = []byte(strings.Replace(string(lines[2]), "lease_timeout", "lease_timeouX", 1))
	sessionWrite(t, path, lines)
	if err = os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	s = sessionSnapshot(t, m)
	if s.Integrity.ChainStatus != "broken" || s.Integrity.FirstBreakLine != 3 || !s.Integrity.Truncated {
		t.Fatalf("old-line edit was not detected: %+v", s.Integrity)
	}
	if len(s.Events) != len(lines) {
		t.Fatalf("rescan double-counted evidence=%d", len(s.Events))
	}
}

func TestSessionModelCheckpointReadOnlyAndAuthentication(t *testing.T) {
	key := []byte("public-checkpoint-fixture-key")
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	events := sessionTestEvents()
	for i := range events {
		events[i].Timestamp = time.Now().UTC().Add(-time.Minute + time.Duration(i)*time.Second)
	}
	sessionWrite(t, path, sessionEncodeEvents(t, events, key))
	state := scheduler.NewState(1)
	state.Chunks[0].State = scheduler.StateCompleted
	state.Agents["a1"] = &scheduler.AgentStats{SecurityTrust: 0.75, OperationalReliability: 0.5, AgentState: scheduler.AgentDeprioritized}
	state.FinalFileVerified = true
	cp := filepath.Join(dir, "coordinator-checkpoint.json.r1")
	if err := scheduler.SaveCheckpointWithMetadata(cp, "test-file", "test-session", state, scheduler.CheckpointMetadata{AuthKey: key, Lifecycle: "verified"}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(cp)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewSessionModel(SessionOptions{EventsPath: path, CheckpointDir: dir, Secret: key})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := sessionSnapshot(t, m)
	if !s.Lanes[0].Verified || s.Lanes[0].Completed != 1 || s.Agents[0].State != "deprioritized" || *s.Agents[0].SecurityTrust != 0.75 {
		t.Fatalf("current checkpoint observation=%+v agents=%+v", s.Lanes, s.Agents)
	}
	after, err := os.ReadFile(cp)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("viewer mutated checkpoint")
	}
	// A modified checkpoint fails the existing MAC verifier. Its claim cannot
	// replace the event-derived state, even when JSON itself remains valid.
	if err = os.WriteFile(cp, []byte(strings.Replace(string(before), `"SecurityTrust": 0.75`, `"SecurityTrust": 0.25`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	s = sessionSnapshot(t, m)
	if len(s.Warnings) == 0 {
		t.Fatal("missing checkpoint authentication warning")
	}
	for _, point := range s.Agents[0].History {
		if point.Source == "checkpoint" {
			t.Fatal("tampered checkpoint displayed as trusted observation")
		}
	}
}

func TestSessionModelFaultReceiptsDefaultAndExternal(t *testing.T) {
	dir := t.TempDir()
	sessionWrite(t, filepath.Join(dir, "events.jsonl"), sessionEncodeEvents(t, sessionTestEvents(), nil))
	if err := os.WriteFile(filepath.Join(dir, "run-receipt.json"), []byte(`{"fault":{"target_receiver":"r3","stop_issued_utc":"2026-10-19T00:00:03Z","stop_completed_utc":"2026-10-19T00:00:04Z"},"fault_effective":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(t.TempDir(), "scenario.receipt.json")
	if err := os.WriteFile(external, []byte(`{"fault_effective":true,"session_directory":"test"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := NewSessionModel(SessionOptions{ReplayDir: dir, ReceiptPath: external})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := sessionSnapshot(t, m)
	starts, ends := 0, 0
	for _, e := range s.Markers {
		if e.Type == "fault_started" {
			starts++
		}
		if e.Type == "fault_completed" {
			ends++
		}
	}
	if starts != 1 || ends != 1 || s.FaultEffective == nil || !*s.FaultEffective {
		t.Fatalf("fault markers=%+v effective=%v", s.Markers, s.FaultEffective)
	}
}

func TestSessionModelCredentialCounterKeysRedacted(t *testing.T) {
	key := []byte("dev-secret")
	m := &SessionModel{opts: SessionOptions{Secret: key}}
	s := SessionSnapshot{Agents: []SessionAgent{{ID: "a1", Evidence: map[string]int{"dev-secret": 2, "prefix-dev-secret": 3}}}, Timeline: []SessionBucket{{Counts: map[string]int{"rejected:dev-secret": 4, "rejected:dev-secreX": 1}}}}
	clean := m.redactedSnapshot(s)
	encoded, _ := json.Marshal(clean)
	if strings.Contains(string(encoded), string(key)) {
		t.Fatal("secret escaped through counter map keys")
	}
}

func TestSessionModelStatusCacheInvalidatedOnNewSession(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	sessionWrite(t, path, sessionEncodeEvents(t, sessionTestEvents(), nil))
	m, err := NewSessionModel(SessionOptions{EventsPath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	requests := []string{}
	var requestsMu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("session_id")
		requestsMu.Lock()
		requests = append(requests, id)
		requestsMu.Unlock()
		_ = json.NewEncoder(w).Encode(receiver.SessionStatus{SessionID: id, TotalChunks: 1, CompletedChunks: 0})
	}))
	defer srv.Close()
	source, err := NewSessionReceiverSource(m, "r1="+srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if _, err = source.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err = source.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	requestsMu.Lock()
	count := len(requests)
	requestsMu.Unlock()
	if count != 1 {
		t.Fatalf("two-second cache not used: %d", count)
	}
	// A new source generation starts a different session before that cache
	// expires. The status query must use its full new session identity.
	if err = os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	events := sessionTestEvents()
	for i := range events {
		events[i].SessionID = "new-test-session"
	}
	sessionWrite(t, path, sessionEncodeEvents(t, events, nil))
	if _, err = source.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	requestsMu.Lock()
	defer requestsMu.Unlock()
	if len(requests) != 2 || requests[1] != "new-test-session" {
		t.Fatalf("stale status cache across session rotation: %v", requests)
	}
}

func TestSessionModelStatusObservationCredentialRedacted(t *testing.T) {
	key := []byte("demo-value")
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	sessionWrite(t, path, sessionEncodeEvents(t, sessionTestEvents(), key))
	m, err := NewSessionModel(SessionOptions{EventsPath: path, Secret: key})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	status := receiver.SessionStatus{SessionID: "test-session", TotalChunks: 1, CompletedChunks: 0}
	status.Signature = transfercrypto.SignStatus(key, status.AuthFields())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(status) }))
	defer srv.Close()
	source, err := NewSessionReceiverSource(m, string(key)+"="+srv.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	s, err := source.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(s)
	if strings.Contains(string(encoded), string(key)) || strings.Contains(string(encoded), ShortID(string(key))) {
		t.Fatal("status observation disclosed known secret or its shortened ID")
	}
	if len(s.ReceiverStatus) != 1 || !s.ReceiverStatus[0].Available || s.ReceiverStatus[0].LaneID != "[redacted]" {
		t.Fatalf("status redaction=%+v", s.ReceiverStatus)
	}
}

func TestSessionDiagnosticExpiryWindowAcrossAgents(t *testing.T) {
	now := time.Date(2026, 10, 19, 0, 0, 0, 0, time.UTC)
	s := SessionSnapshot{Events: []SessionEvent{}}
	for i, id := range []string{"a1", "a2", "a3"} {
		s.Events = append(s.Events, SessionEvent{Sequence: i + 1, Timestamp: now.Add(time.Duration(i) * time.Second), AgentID: id, LaneID: "r1", Expired: true})
	}
	s.Diagnostics = sessionDiagnose(s)
	if !sessionHasDiagnostic(s, "concentrated_expiry") {
		t.Fatal("cross-agent expiry cluster missed")
	}
	for i := range s.Events {
		s.Events[i].Timestamp = now.Add(time.Duration(i) * 20 * time.Second)
	}
	s.Diagnostics = sessionDiagnose(s)
	if sessionHasDiagnostic(s, "concentrated_expiry") {
		t.Fatal("spread-out expiry falsely clustered")
	}
}

func TestSessionModelLongIdentifiersRemainDistinct(t *testing.T) {
	first, second := "receiverAAAA-one-ZZZZZZ", "receiverAAAA-two-ZZZZZZ"
	if ShortID(first) != ShortID(second) {
		t.Fatal("fixture does not reproduce legacy ShortID collision")
	}
	events := sessionTestEvents()[:1]
	events[0].Metrics = map[string]any{"receivers": []string{first, second}}
	for i, id := range []string{first, second} {
		events = append(events, metrics.Event{Timestamp: events[0].Timestamp.Add(time.Duration(i+1) * time.Second), Type: "assignment", SessionID: "test-session", AgentID: id, ChunkIndex: 0, Attempt: 1, Metrics: map[string]any{"receiver_id": id}})
	}
	path := filepath.Join(t.TempDir(), "events.jsonl")
	sessionWrite(t, path, sessionEncodeEvents(t, events, nil))
	m, err := NewSessionModel(SessionOptions{EventsPath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := sessionSnapshot(t, m)
	if len(s.Lanes) != 2 || s.Lanes[0].ID == s.Lanes[1].ID || len(s.Agents) != 2 || s.Agents[0].ID == s.Agents[1].ID || len(s.Attempts) != 2 {
		t.Fatalf("redacted identifiers collided: lanes=%+v agents=%+v attempts=%+v", s.Lanes, s.Agents, s.Attempts)
	}
	encoded, _ := json.Marshal(s)
	if strings.Contains(string(encoded), first) || strings.Contains(string(encoded), second) {
		t.Fatal("raw long IDs exposed")
	}
}

func TestSessionModelDoesNotInventMissingCheckpointTrust(t *testing.T) {
	for index, agent := range []string{`{"AgentState":"healthy"}`, `{"SecurityTrust":0.5,"OperationalReliability":0.5,"AgentState":"healthy"}`} {
		dir := t.TempDir()
		path := filepath.Join(dir, "events.jsonl")
		sessionWrite(t, path, sessionEncodeEvents(t, sessionTestEvents(), nil))
		// No saved_at timestamp in the second case, no values in the first.
		saved := ""
		if index == 0 {
			saved = `,"saved_at":"2026-10-19T00:00:09Z"`
		}
		cp := `{"session_id":"test-session"` + saved + `,"state":{"Chunks":{"0":{"State":"completed"}},"Agents":{"a9":` + agent + `}}}`
		if err := os.WriteFile(filepath.Join(dir, "coordinator-checkpoint.json.r1"), []byte(cp), 0o600); err != nil {
			t.Fatal(err)
		}
		m, err := NewSessionModel(SessionOptions{EventsPath: path, CheckpointDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		s := sessionSnapshot(t, m)
		m.Close()
		for _, a := range s.Agents {
			if a.ID == "a9" && (len(a.History) > 0 || a.SecurityTrust != nil || a.OperationalReliability != nil) {
				t.Fatalf("invented trust observation: %+v", a)
			}
		}
	}
}

func TestSessionModelMixedSessionsExcluded(t *testing.T) {
	events := sessionTestEvents()
	foreign := sessionTestEvents()
	for i := range foreign {
		foreign[i].SessionID = "foreign-session"
	}
	events = append(events, foreign...)
	path := filepath.Join(t.TempDir(), "events.jsonl")
	sessionWrite(t, path, sessionEncodeEvents(t, events, nil))
	m, err := NewSessionModel(SessionOptions{EventsPath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := sessionSnapshot(t, m)
	if s.Integrity.ChainStatus != "broken" || len(s.Events) != 8 || s.Lanes[0].Completed != 1 || s.Lanes[0].Requeue != 1 {
		t.Fatalf("foreign session evidence merged: integrity=%+v events=%d lanes=%+v", s.Integrity, len(s.Events), s.Lanes)
	}
}

func TestSessionModelReplayAppendedTerminalLF(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	lines := sessionEncodeEvents(t, sessionTestEvents(), nil)
	last := len(lines) - 1
	lines[last] = lines[last][:len(lines[last])-1]
	sessionWrite(t, path, lines)
	m, err := NewSessionModel(SessionOptions{ReplayDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	before := sessionSnapshot(t, m)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString("\n")
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	after := sessionSnapshot(t, m)
	if after.Integrity.ChainStatus != "verified" || len(after.Events) != len(before.Events) {
		t.Fatalf("terminal LF invented empty event: %+v", after.Integrity)
	}
}

func TestSessionModelCompleteLineOversize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	if err := os.WriteFile(path, []byte(strings.Repeat(" ", (8<<20)+1)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := NewSessionModel(SessionOptions{EventsPath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := sessionSnapshot(t, m)
	if !s.Integrity.Truncated || s.Integrity.Lines != 0 || len(s.Events) != 0 {
		t.Fatalf("oversize full line processed: %+v", s.Integrity)
	}
}

func TestSessionModelCombinedCheckpointAndEventLaneCap(t *testing.T) {
	dir := t.TempDir()
	events := sessionTestEvents()[:1]
	ids := []string{}
	for i := 0; i < maxReplayRuns; i++ {
		ids = append(ids, "r"+strconv.Itoa(i))
	}
	events[0].Metrics = map[string]any{"receivers": ids}
	path := filepath.Join(dir, "events.jsonl")
	sessionWrite(t, path, sessionEncodeEvents(t, events, nil))
	cp := `{"session_id":"test-session","saved_at":"2026-10-19T00:00:09Z","state":{"Chunks":{"0":{"State":"pending"}}}}`
	if err := os.WriteFile(filepath.Join(dir, "coordinator-checkpoint.json.extra"), []byte(cp), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := NewSessionModel(SessionOptions{EventsPath: path, CheckpointDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := sessionSnapshot(t, m)
	if len(s.Lanes) != maxReplayRuns {
		t.Fatalf("combined lane cap=%d", len(s.Lanes))
	}
}

func TestSessionModelPublicReasonCountersSurviveGenericRedaction(t *testing.T) {
	events := sessionTestEvents()
	events[2].Type = "result"
	events[2].Status = "rejected"
	events[2].Reason = "receipt_signature_invalid"
	path := filepath.Join(t.TempDir(), "events.jsonl")
	sessionWrite(t, path, sessionEncodeEvents(t, events, nil))
	m, err := NewSessionModel(SessionOptions{EventsPath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := sessionSnapshot(t, m)
	if s.Agents[0].Evidence["receipt_signature_invalid"] != 1 {
		t.Fatalf("public numeric reason counter was removed: %+v", s.Agents[0].Evidence)
	}
	found := false
	for _, bucket := range s.Timeline {
		if bucket.Counts["rejected:receipt_signature_invalid"] == 1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("timeline reason count no longer matches observed event: %+v", s.Timeline)
	}
}
