package transferctl

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/scheduler"
)

type featureTestSource struct{ consoleTestSource }

func (s *featureTestSource) Snapshot() ConsoleStatus {
	v := s.consoleTestSource.Snapshot()
	v.Files = []ConsoleFile{{TaskID: "task-known", Name: "safe.bin"}}
	return v
}
func featureLogin(t *testing.T, h *ConsoleHandler) (*http.Cookie, string) {
	t.Helper()
	w := consoleRequest(h, "POST", "/api/session", `{"token":"`+strings.Repeat("a", 43)+`"}`, nil, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var v struct {
		CSRF string `json:"csrf_token"`
	}
	if json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatal("login decode")
	}
	return w.Result().Cookies()[0], v.CSRF
}
func TestConsoleFeaturesShareSessionCSRFAndSchemaBounds(t *testing.T) {
	calls := 0
	f := ConsoleFeatures{Preflight: func(context.Context) (json.RawMessage, error) {
		calls++
		return json.RawMessage(`{"status":"inconclusive","checks":[]}`), nil
	}}
	h, e := NewConsoleHandlerWithFeatures(&featureTestSource{}, []byte(strings.Repeat("a", 43)), "127.0.0.1:8787", f)
	if e != nil {
		t.Fatal(e)
	}
	if w := consoleRequest(h, "GET", "/api/features", "", nil, ""); w.Code != 401 {
		t.Fatal("feature auth bypass", w.Code)
	}
	cookie, csrf := featureLogin(t, h)
	for _, tc := range []struct {
		body, token string
		status      int
	}{{`{}`, "", 403}, {`{"root":"C:/private"}`, csrf, 400}, {`{}`, csrf, 200}} {
		w := consoleRequest(h, "POST", "/api/preflight", tc.body, cookie, tc.token)
		if w.Code != tc.status {
			t.Fatal(w.Code, w.Body)
		}
	}
	if calls != 1 {
		t.Fatal("invalid request executed preflight", calls)
	}
	w := consoleRequest(h, "POST", "/api/network", `{}`, cookie, csrf)
	if w.Code != 405 {
		t.Fatal("network mutation accepted")
	}
}
func TestConsoleRollbackRoutesKnownTaskAndPreservesCAS(t *testing.T) {
	generation := uint64(4)
	hash := strings.Repeat("b", 64)
	calls := 0
	f := ConsoleFeatures{History: func(context.Context, string) (json.RawMessage, error) { return json.RawMessage(`[]`), nil }, Rollback: func(_ context.Context, task string, r ConsoleRollbackRequest) (json.RawMessage, error) {
		calls++
		if task != "task-known" || r.ExpectedGeneration != generation || r.ExpectedCurrentHash != hash {
			return nil, ConsoleFeatureError{409, "rollback_conflict"}
		}
		generation++
		return json.RawMessage(`{"generation":5}`), nil
	}}
	h, e := NewConsoleHandlerWithFeatures(&featureTestSource{}, []byte(strings.Repeat("a", 43)), "127.0.0.1:8787", f)
	if e != nil {
		t.Fatal(e)
	}
	cookie, csrf := featureLogin(t, h)
	body := `{"version_id":"` + strings.Repeat("a", 32) + `","expected_generation":4,"expected_current_hash":"` + hash + `"}`
	if w := consoleRequest(h, "POST", "/api/history/untrusted/rollback", body, cookie, csrf); w.Code != 404 || calls != 0 {
		t.Fatal("unknown task reached history")
	}
	if w := consoleRequest(h, "POST", "/api/history/task-known/rollback", body, cookie, ""); w.Code != 403 || calls != 0 {
		t.Fatal("history CSRF bypass")
	}
	if w := consoleRequest(h, "POST", "/api/history/task-known/rollback", body, cookie, csrf); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if w := consoleRequest(h, "POST", "/api/history/task-known/rollback", body, cookie, csrf); w.Code != 409 {
		t.Fatal("repeated stale rollback accepted", w.Code)
	}
	f.Rollback = func(context.Context, string, ConsoleRollbackRequest) (json.RawMessage, error) {
		return nil, errorsForFeature()
	}
	h.features = f
	w := consoleRequest(h, "POST", "/api/history/task-known/rollback", body, cookie, csrf)
	if strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "secret") {
		t.Fatal("raw backend error leaked")
	}
}
func errorsForFeature() error { return &featurePrivateError{} }

type featurePrivateError struct{}

func (*featurePrivateError) Error() string { return "C:/private/keys secret=hidden" }

func TestConsoleDecisionProjectionIsBoundedAndUnknownIsExplicit(t *testing.T) {
	trace := scheduler.CausalDecisionTrace{CaptureVersion: 1, Timestamp: time.Now(), PolicyVersion: "policy", ConfigDigest: strings.Repeat("a", 64), SelectionCriterion: "score", Reason: "C:/private/secret"}
	for i := 0; i < 300; i++ {
		trace.Candidates = append(trace.Candidates, scheduler.CandidateDecision{AgentID: "C:/private/path", Exclusion: "capability_token=secret", State: scheduler.AgentHealthy})
	}
	d, ok := consoleDecision(EventView{Type: "task_published", Timestamp: trace.Timestamp, TaskID: "task-known", ChunkIndex: 3, Decision: &trace})
	if !ok || len(d.Candidates) != maxConsoleCandidates || d.CandidateCount != 300 || d.Reason != "unknown" {
		t.Fatalf("projection = %+v", d)
	}
	if d.Candidates[0].VerifiedThroughputMbps != nil || d.Candidates[0].OperationEWMALatencyMS != nil || d.Candidates[0].PredictionFactor != nil {
		t.Fatal("missing measurement became zero or prediction")
	}
	b, e := json.Marshal(d)
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{"private", "secret", "capability_token", "nonce", "signature"} {
		if strings.Contains(string(b), bad) {
			t.Fatal("projection leaked", bad)
		}
	}
	trace.CaptureVersion = 0
	if _, ok = consoleDecision(EventView{Type: "task_published", Decision: &trace}); ok {
		t.Fatal("legacy snapshot became actual history")
	}
}
