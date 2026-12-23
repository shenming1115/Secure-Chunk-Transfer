package transferctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/scheduler"
)

type sessionLoadingStep struct {
	value   SessionSnapshot
	err     error
	release chan struct{}
}

type sessionLoadingTestSource struct {
	steps   chan sessionLoadingStep
	started chan int
	calls   atomic.Int64
	ended   chan struct{}
}

func newSessionLoadingTestSource() *sessionLoadingTestSource {
	return &sessionLoadingTestSource{steps: make(chan sessionLoadingStep, 8), started: make(chan int, 8), ended: make(chan struct{}, 8)}
}

func (s *sessionLoadingTestSource) Snapshot(ctx context.Context) (SessionSnapshot, error) {
	s.started <- int(s.calls.Add(1))
	defer func() { s.ended <- struct{}{} }()
	select {
	case <-ctx.Done():
		return SessionSnapshot{}, ctx.Err()
	case step := <-s.steps:
		if step.release != nil {
			select {
			case <-step.release:
			case <-ctx.Done():
				return SessionSnapshot{}, ctx.Err()
			}
		}
		return step.value, step.err
	}
}

func (s *sessionLoadingTestSource) LoadingProgress() SessionLoadingStatus {
	return SessionLoadingStatus{Phase: "verifying_event_chain", Percent: 63, BytesProcessed: 630, BytesTotal: 1000}
}

func sessionLoadingWait(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("background session observation did not reach the required state")
		}
		time.Sleep(time.Millisecond)
	}
}

func sessionLoadingStarted(t *testing.T, source *sessionLoadingTestSource, want int) {
	t.Helper()
	select {
	case got := <-source.started:
		if got != want {
			t.Fatalf("worker invocation %d, want %d", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("background worker did not start")
	}
}

func TestSessionLoaderInitialProgressAuthenticationAndSuccessSchema(t *testing.T) {
	source := newSessionLoadingTestSource()
	release := make(chan struct{})
	want := SessionSnapshot{Mode: "replay", SessionID: "public-session", ObservedAt: time.Date(2026, 10, 20, 1, 0, 0, 0, time.UTC), Integrity: SessionIntegrity{ChainStatus: "broken", MACStatus: "not_provided", FirstBreakLine: 3, Lines: 4}, Lanes: []SessionLane{{ID: "r1", State: "failed", Reason: "receiver_unreachable"}}, Events: []SessionEvent{}, DiagnosticRules: sessionDiagnosticRules()}
	source.steps <- sessionLoadingStep{value: want, release: release}
	loading, err := newSessionLoader(source, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer loading.Close()
	sessionLoadingStarted(t, source, 1)
	h, err := NewSessionHandler(loading, []byte(strings.Repeat("synthetic-login-value-", 2)), "127.0.0.1:8788")
	if err != nil {
		t.Fatal(err)
	}
	if got := sessionAuthRequest(h, http.MethodGet, "/api/loading", "", nil, ""); got.Code != 401 {
		t.Fatal("progress disclosed before authentication", got.Code)
	}
	cookie, _ := sessionAuthLogin(t, h)
	before := sessionAuthRequest(h, http.MethodGet, "/api/loading", "", cookie, "")
	var progress SessionLoadingStatus
	if before.Code != 200 || json.Unmarshal(before.Body.Bytes(), &progress) != nil || progress.Ready || !progress.Refreshing || progress.Percent != 63 || progress.BytesProcessed != 630 || progress.Phase != "verifying_event_chain" {
		t.Fatal("initial progress was blocked or advertised ready", before.Code, before.Body.String())
	}
	if got := sessionAuthRequest(h, http.MethodGet, "/api/status", "", cookie, ""); got.Code != 503 || strings.Contains(got.Body.String(), `"verified"`) || strings.Contains(got.Body.String(), "public-session") {
		t.Fatal("incomplete observation was published", got.Code, got.Body.String())
	}
	for _, method := range []string{http.MethodPost, http.MethodHead, http.MethodPut, http.MethodDelete} {
		if got := sessionAuthRequest(h, method, "/api/loading", "", cookie, ""); got.Code != 405 {
			t.Fatal("progress endpoint accepts non-GET", method, got.Code)
		}
	}
	close(release)
	sessionLoadingWait(t, func() bool { return loading.LoadingStatus().Ready })
	ready := loading.LoadingStatus()
	if ready.Phase != "ready" || ready.Percent != 100 || ready.Generation != 1 || !ready.ObservedAt.Equal(want.ObservedAt) {
		t.Fatal(ready)
	}
	got, err := loading.Snapshot(context.Background())
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("completed observation changed", err)
	}
	response := sessionAuthRequest(h, http.MethodGet, "/api/status", "", cookie, "")
	var actual map[string]any
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &actual) != nil {
		t.Fatal(response.Code, response.Body.String())
	}
	delete(actual, "csrf_token")
	encoded, _ := json.Marshal(want)
	var expected map[string]any
	if json.Unmarshal(encoded, &expected) != nil || !reflect.DeepEqual(actual, expected) {
		t.Fatal("successful HTTP DTO semantics changed")
	}
	// A completed invalid chain remains invalid: loading completion is never an
	// alternative integrity verdict or a reason to display a verified badge.
	if actual["integrity"].(map[string]any)["chain_status"] != "broken" {
		t.Fatal("invalid chain was promoted")
	}
	for i := 0; i < 10; i++ {
		if _, err := loading.Snapshot(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if source.calls.Load() != 1 {
		t.Fatal("HTTP readers triggered additional parsing")
	}
}

func TestSessionLoaderRefreshPublishesCompletedGenerationOnlyAndInvalidatesErrors(t *testing.T) {
	source := newSessionLoadingTestSource()
	first := SessionSnapshot{ObservedAt: time.Date(2026, 10, 20, 1, 0, 0, 0, time.UTC), Lanes: []SessionLane{{ID: "r1", Completed: 1}}, Integrity: SessionIntegrity{ChainStatus: "verified"}}
	second := cloneSessionSnapshot(first)
	second.ObservedAt = first.ObservedAt.Add(time.Second)
	second.Lanes[0].Completed = 2
	release := make(chan struct{})
	source.steps <- sessionLoadingStep{value: first}
	source.steps <- sessionLoadingStep{value: second, release: release}
	loading, err := newSessionLoader(source, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer loading.Close()
	sessionLoadingStarted(t, source, 1)
	sessionLoadingStarted(t, source, 2)
	status := loading.LoadingStatus()
	value, err := loading.Snapshot(context.Background())
	if err != nil || !status.Ready || !status.Refreshing || status.Generation != 1 || !status.ObservedAt.Equal(first.ObservedAt) || !reflect.DeepEqual(value, first) {
		t.Fatal("partial refresh leaked or previous timestamp was advanced", status, err)
	}
	close(release)
	sessionLoadingWait(t, func() bool { return loading.LoadingStatus().Generation == 2 })
	value, err = loading.Snapshot(context.Background())
	if err != nil || !reflect.DeepEqual(value, second) {
		t.Fatal("completed refresh changed", err)
	}
	source.steps <- sessionLoadingStep{err: errors.New("synthetic-private-path and credential must not escape")}
	sessionLoadingWait(t, func() bool {
		s := loading.LoadingStatus()
		// A subsequent retry may already be in flight when this reader is
		// scheduled. Cache invalidation, not a transient retry phase, is the
		// invariant; a failed read cannot publish a new completed generation.
		return !s.Ready && s.Generation == 2
	})
	if _, err := loading.Snapshot(context.Background()); err == nil || strings.Contains(err.Error(), "synthetic-private") {
		t.Fatal("cached green observation survived a failed read or raw error escaped", err)
	}
}

func TestSessionLoaderCacheOwnsAllNestedValues(t *testing.T) {
	index, security, reliability, effective := 7, .25, .75, false
	event := SessionEvent{ChunkIndex: &index, Reason: "hash_mismatch"}
	want := SessionSnapshot{
		Lanes: []SessionLane{{ID: "r1"}}, Agents: []SessionAgent{{ID: "a1", SecurityTrust: &security, OperationalReliability: &reliability, Evidence: map[string]int{"hash_mismatch": 1}, History: []SessionTrustPoint{{SecurityTrust: &security, OperationalReliability: &reliability}}, Transitions: []SessionEvent{event}}},
		Events: []SessionEvent{event}, Markers: []SessionEvent{event}, Timeline: []SessionBucket{{Counts: map[string]int{"completed": 1}}}, Attempts: []SessionAttempt{{EventSequences: []int{1}}}, Diagnostics: []SessionDiagnostic{{LaneIDs: []string{"r1"}}}, DiagnosticRules: []SessionDiagnosticRule{{Code: "test"}}, Warnings: []string{"test"}, ReceiverStatus: []SessionReceiverObservation{{LaneID: "r1"}}, FaultEffective: &effective,
	}
	source := newSessionLoadingTestSource()
	source.steps <- sessionLoadingStep{value: want}
	loading, err := newSessionLoader(source, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer loading.Close()
	sessionLoadingWait(t, func() bool { return loading.LoadingStatus().Ready })
	copy, err := loading.Snapshot(context.Background())
	if err != nil || !reflect.DeepEqual(copy, want) {
		t.Fatal(err)
	}
	copy.Lanes[0].ID = "changed"
	copy.Agents[0].ID = "changed"
	*copy.Agents[0].SecurityTrust = 1
	*copy.Agents[0].OperationalReliability = 1
	*copy.Agents[0].History[0].SecurityTrust = 1
	*copy.Agents[0].History[0].OperationalReliability = 1
	copy.Agents[0].Evidence["hash_mismatch"] = 99
	*copy.Agents[0].Transitions[0].ChunkIndex = 99
	*copy.Events[0].ChunkIndex, *copy.Markers[0].ChunkIndex = 99, 99
	copy.Timeline[0].Counts["completed"] = 99
	copy.Attempts[0].EventSequences[0] = 99
	copy.Diagnostics[0].LaneIDs[0] = "changed"
	copy.DiagnosticRules[0].Code, copy.Warnings[0], copy.ReceiverStatus[0].LaneID = "changed", "changed", "changed"
	*copy.FaultEffective = true
	again, err := loading.Snapshot(context.Background())
	if err != nil || !reflect.DeepEqual(again, want) {
		t.Fatal("reader mutated cached nested evidence", err)
	}
	// The writer's original objects are independent too.
	want.Agents[0].Evidence["hash_mismatch"] = 100
	if next, _ := loading.Snapshot(context.Background()); next.Agents[0].Evidence["hash_mismatch"] != 1 {
		t.Fatal("underlying source retained ownership of the cache")
	}
}

func TestSessionLoaderCloseCancelsAndJoinsWorker(t *testing.T) {
	source := newSessionLoadingTestSource()
	loading, err := newSessionLoader(source, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sessionLoadingStarted(t, source, 1)
	finished := make(chan struct{})
	go func() { loading.Close(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("close did not cancel and join source read")
	}
	select {
	case <-source.ended:
	default:
		t.Fatal("close returned while source worker was still running")
	}
	loading.Close()
	if loading.LoadingStatus().Ready || loading.LoadingStatus().Refreshing {
		t.Fatal("closed loader advertises ready")
	}
	if _, err := loading.Snapshot(context.Background()); err == nil {
		t.Fatal("closed loader still serves snapshots")
	}
	if _, err := NewSessionLoader(nil); err == nil {
		t.Fatal("nil source accepted")
	}
	if _, err := newSessionLoader(source, 0); err == nil {
		t.Fatal("unbounded busy refresh accepted")
	}
}

func TestSessionLoaderRealIncrementalTailAndTampering(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "events.jsonl")
	lines := sessionEncodeEvents(t, sessionTestEvents(), nil)
	sessionWrite(t, path, lines[:2])
	model, err := NewSessionModel(SessionOptions{EventsPath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer model.Close()
	loading, err := newSessionLoader(model, 5*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer loading.Close()
	sessionLoadingWait(t, func() bool {
		v, err := loading.Snapshot(context.Background())
		return err == nil && len(v.Events) == 2
	})
	model.mu.Lock()
	initialLines := model.totalLines
	model.mu.Unlock()
	if initialLines != 2 {
		t.Fatal("initial read did not consume the expected complete lines")
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range lines[2:] {
		if _, err := f.Write(line); err != nil {
			f.Close()
			t.Fatal(err)
		}
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	sessionLoadingWait(t, func() bool {
		v, err := loading.Snapshot(context.Background())
		return err == nil && len(v.Events) == len(lines)
	})
	loading.Close()
	if model.totalLines != len(lines) {
		t.Fatal("append reparsed or duplicated existing lines", model.totalLines)
	}
	final, err := model.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	replay, err := NewSessionModel(SessionOptions{ReplayDir: root})
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	saved, err := replay.Snapshot(context.Background())
	if err != nil || !reflect.DeepEqual(final.Events, saved.Events) || !reflect.DeepEqual(final.Attempts, saved.Attempts) || final.Integrity != saved.Integrity {
		t.Fatal("incremental cached reader differs from fresh replay", err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	bytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(bytes), `"completed"`, `"rejected "`, 1)
	if len(changed) != len(bytes) || changed == string(bytes) {
		t.Fatal("tamper fixture must retain its byte length")
	}
	if err = os.WriteFile(path, []byte(changed), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	tamperLoading, err := newSessionLoader(model, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer tamperLoading.Close()
	sessionLoadingWait(t, func() bool { return tamperLoading.LoadingStatus().Ready })
	tampered, err := tamperLoading.Snapshot(context.Background())
	if err != nil || tampered.Integrity.ChainStatus == "verified" || tampered.Integrity.FirstBreakLine == 0 {
		t.Fatal("same-size same-mtime edit retained a verified cache", err)
	}
}

func TestSessionLoaderModelCancellationCannotPublishPartialProjection(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "events.jsonl")
	sessionWrite(t, path, sessionEncodeEvents(t, sessionTestEvents(), nil))
	model, err := NewSessionModel(SessionOptions{EventsPath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer model.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := model.Snapshot(ctx); err == nil || model.LoadingProgress().Ready {
		t.Fatal("cancelled model published a completed observation", err)
	}
	if _, err := model.project(ctx); err == nil {
		t.Fatal("cancelled projection continued")
	}
	reader := sessionContextReader{ctx: ctx, r: strings.NewReader("public fixture")}
	if n, err := reader.Read(make([]byte, 1)); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled prefix rehash performed another read", n, err)
	}
}

func TestSessionRedactionCacheExactDTOAndDerivedClock(t *testing.T) {
	stamp := time.Date(2026, 10, 20, 2, 0, 0, 0, time.UTC)
	secret := []byte("public-unit-cache-audit-value")
	m := &SessionModel{opts: SessionOptions{Secret: secret}}
	defer m.Close()
	security, reliability, index := .23, .87, 7
	source := SessionSnapshot{Mode: "live", SessionID: string(secret), ObservedAt: stamp,
		Integrity: SessionIntegrity{ChainStatus: "verified", MACStatus: "verified"},
		Lanes: []SessionLane{{ID: "r1", State: "active", StartedAt: stamp.Add(-time.Second), DurationMS: 1000},
			{ID: "r2", State: "verified", StartedAt: stamp.Add(-5 * time.Second), EndedAt: stamp.Add(-time.Second), DurationMS: 4000},
			{ID: "r3", State: "active"}},
		Agents: []SessionAgent{{ID: string(secret), SecurityTrust: &security, OperationalReliability: &reliability,
			History:  []SessionTrustPoint{{Timestamp: stamp, SecurityTrust: &security, OperationalReliability: &reliability}},
			Evidence: map[string]int{"token": 1, "hash_mismatch": 2}}},
		Events:          []SessionEvent{{Sequence: 1, Timestamp: stamp, LaneID: "r1", ChunkIndex: &index, Reason: string(secret)}},
		Timeline:        []SessionBucket{{Timestamp: stamp, LaneID: "r1", Counts: map[string]int{"completed": 1}}},
		Attempts:        []SessionAttempt{{LaneID: "r1", ChunkIndex: 7, EventSequences: []int{1}}},
		Diagnostics:     []SessionDiagnostic{{Code: "receiver_write_failed", LaneIDs: []string{"r1"}}},
		DiagnosticRules: sessionDiagnosticRules(), Warnings: []string{"public_observation"}}
	want := m.redactedSnapshot(source)
	first, err := m.cachedRedactedSnapshot(context.Background(), source)
	if err != nil || !reflect.DeepEqual(first, want) || !m.redactionValid || m.redactionBuilds != 1 || m.redactionHits != 0 {
		t.Fatal("cache miss changed the exact successful DTO", err)
	}
	cacheBytes, _ := json.Marshal(m.redactionValue)
	if bytes.Contains(cacheBytes, secret) {
		t.Fatal("cache retained an unredacted supplied audit value")
	}
	// A reader must not own any mutable part of the one-generation cache.
	first.Agents[0].Evidence["hash_mismatch"] = 99
	*first.Events[0].ChunkIndex = 99
	first.Attempts[0].EventSequences[0] = 99
	first.Diagnostics[0].LaneIDs[0] = "changed"
	source.ObservedAt = stamp.Add(3 * time.Second)
	for i, lane := range source.Lanes {
		source.Lanes[i].DurationMS = sessionLaneDuration(lane, source.ObservedAt)
	}
	want = m.redactedSnapshot(source)
	second, err := m.cachedRedactedSnapshot(context.Background(), source)
	if err != nil || !reflect.DeepEqual(second, want) || m.redactionBuilds != 1 || m.redactionHits != 1 {
		t.Fatal("cache hit changed the exact DTO or rebuilt full redaction", err)
	}
	if !second.ObservedAt.Equal(source.ObservedAt) || second.Lanes[0].DurationMS != 4000 || second.Lanes[1].DurationMS != 4000 || second.Lanes[2].DurationMS != 0 {
		t.Fatal("cache froze the sampling clock or changed terminal/zero-start duration")
	}
}

func TestSessionRedactionCachePreservesNilAndEmptyCollections(t *testing.T) {
	m := &SessionModel{}
	defer m.Close()
	stamp := time.Date(2026, 10, 20, 2, 0, 0, 0, time.UTC)
	for _, empty := range []bool{false, true} {
		source := SessionSnapshot{ObservedAt: stamp}
		if empty {
			source.Lanes, source.Agents = []SessionLane{}, []SessionAgent{}
			source.Events, source.Markers = []SessionEvent{}, []SessionEvent{}
			source.Timeline, source.Attempts = []SessionBucket{}, []SessionAttempt{}
			source.Diagnostics, source.DiagnosticRules = []SessionDiagnostic{}, []SessionDiagnosticRule{}
			source.Warnings, source.ReceiverStatus = []string{}, []SessionReceiverObservation{}
		}
		for iteration := 0; iteration < 2; iteration++ {
			want := m.redactedSnapshot(source)
			got, err := m.cachedRedactedSnapshot(context.Background(), source)
			wantJSON, _ := json.Marshal(want)
			gotJSON, _ := json.Marshal(got)
			if err != nil || !reflect.DeepEqual(got, want) || !bytes.Equal(gotJSON, wantJSON) {
				t.Fatal("cache changed null/empty JSON collections", empty, iteration, err)
			}
		}
	}
	if m.redactionHits != 2 || m.redactionBuilds != 2 {
		t.Fatal("null and empty collections did not have separate content keys")
	}
}

func TestSessionRedactionCacheAppendAndSameMetadataTampering(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "events.jsonl")
	lines := sessionEncodeEvents(t, sessionTestEvents(), nil)
	sessionWrite(t, path, lines[:2])
	m, err := NewSessionModel(SessionOptions{EventsPath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	first := sessionSnapshot(t, m)
	second := sessionSnapshot(t, m)
	if !m.redactionValid || m.redactionHits != 1 || m.redactionBuilds != 1 || !reflect.DeepEqual(first.Events, second.Events) || !reflect.DeepEqual(first.Attempts, second.Attempts) {
		t.Fatal("unchanged validated evidence did not use the redaction cache")
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range lines[2:] {
		if _, err := f.Write(line); err != nil {
			f.Close()
			t.Fatal(err)
		}
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	appended := sessionSnapshot(t, m)
	if len(appended.Events) != len(lines) || m.redactionHits != 1 || m.redactionBuilds != 2 || appended.Integrity.ChainStatus != "verified" {
		t.Fatal("append reused an older projection")
	}
	_ = sessionSnapshot(t, m)
	if m.redactionHits != 2 {
		t.Fatal("completed appended projection was not cached")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(data, []byte(`"completed"`), []byte(`"rejected "`), 1)
	if len(changed) != len(data) || bytes.Equal(changed, data) {
		t.Fatal("historical tamper fixture changed length")
	}
	if err = os.WriteFile(path, changed, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	tampered := sessionSnapshot(t, m)
	if tampered.Integrity.ChainStatus == "verified" || tampered.Integrity.FirstBreakLine == 0 || m.redactionBuilds != 3 || m.redactionHits != 2 {
		t.Fatal("same-size same-mtime rewrite retained a green cached projection")
	}
}

func TestSessionRedactionCacheRechecksCheckpointMAC(t *testing.T) {
	root := t.TempDir()
	path, checkpoint := filepath.Join(root, "events.jsonl"), filepath.Join(root, "coordinator-checkpoint.json.r1")
	key := []byte("public-unit-checkpoint-cache-audit")
	sessionWrite(t, path, sessionEncodeEvents(t, sessionTestEvents()[:2], key))
	state := scheduler.NewState(1)
	state.Chunks[0].State = scheduler.StateCompleted
	if err := scheduler.SaveCheckpointWithMetadata(checkpoint, "file", "test-session", state, scheduler.CheckpointMetadata{AuthKey: key}); err != nil {
		t.Fatal(err)
	}
	m, err := NewSessionModel(SessionOptions{EventsPath: path, CheckpointDir: root, Secret: key})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	first := sessionSnapshot(t, m)
	second := sessionSnapshot(t, m)
	if first.Lanes[0].Completed != 1 || second.Lanes[0].Completed != 1 || m.redactionHits != 1 {
		t.Fatal("valid signed checkpoint did not populate the cache")
	}
	info, err := os.Stat(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	const marker = `"checkpoint_mac": "`
	position := bytes.Index(data, []byte(marker))
	if position < 0 {
		t.Fatal("signed checkpoint fixture lacks a MAC")
	}
	position += len(marker)
	if data[position] == '0' {
		data[position] = '1'
	} else {
		data[position] = '0'
	}
	if err = os.WriteFile(checkpoint, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chtimes(checkpoint, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	changed := sessionSnapshot(t, m)
	if changed.Lanes[0].Completed != 0 || m.redactionBuilds != 2 || m.redactionHits != 1 || !sessionCacheWarning(changed, "checkpoint_mac_failed") {
		t.Fatal("unchanged events bypassed changed checkpoint MAC verification")
	}
}

func sessionCacheWarning(value SessionSnapshot, warning string) bool {
	for _, item := range value.Warnings {
		if item == warning {
			return true
		}
	}
	return false
}

func TestSessionRedactionCacheErrorsCancellationAndCloseInvalidate(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "events.jsonl")
	sessionWrite(t, path, sessionEncodeEvents(t, sessionTestEvents(), nil))
	m, err := NewSessionModel(SessionOptions{EventsPath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	_ = sessionSnapshot(t, m)
	if !m.redactionValid {
		t.Fatal("initial complete view was not cached")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := m.Snapshot(ctx); err == nil || m.redactionValid || m.redactionKey != [32]byte{} || !reflect.DeepEqual(m.redactionValue, SessionSnapshot{}) {
		t.Fatal("cancelled observation retained or published cached evidence", err)
	}
	_ = sessionSnapshot(t, m)
	if !m.redactionValid {
		t.Fatal("valid read could not rebuild after cancellation")
	}
	if err = os.Rename(path, path+".preserved"); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Snapshot(context.Background()); err == nil || m.redactionValid || !reflect.DeepEqual(m.redactionValue, SessionSnapshot{}) {
		t.Fatal("source read error retained cached success", err)
	}
	// Close also clears a populated cache, independently of the error path.
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(path+".preserved", path); err != nil {
		t.Fatal(err)
	}
	_ = sessionSnapshot(t, m)
	if !m.redactionValid {
		t.Fatal("restored source did not rebuild")
	}
	m.Close()
	if m.redactionValid || m.redactionKey != [32]byte{} || !reflect.DeepEqual(m.redactionValue, SessionSnapshot{}) {
		t.Fatal("close retained cached evidence")
	}
}

func TestSessionRedactionCachePreservesScrubbedClockAndFallbackSemantics(t *testing.T) {
	stamp := time.Date(2026, 10, 20, 2, 0, 0, 0, time.UTC)
	for _, secret := range []string{"2026", "observed_at", "lanes", "duration_ms", "started_at"} {
		t.Run(secret, func(t *testing.T) {
			m := &SessionModel{opts: SessionOptions{Secret: []byte(secret)}}
			defer m.Close()
			for i := 0; i < 2; i++ {
				value := SessionSnapshot{ObservedAt: stamp.Add(time.Duration(i) * time.Second), Lanes: []SessionLane{{ID: "r1", StartedAt: stamp.Add(-time.Second), DurationMS: int64(i+1) * 1000}}}
				want := m.redactedSnapshot(value)
				got, err := m.cachedRedactedSnapshot(context.Background(), value)
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatal("cache restored a field/time removed by the original redactor", err)
				}
			}
			if secret != "started_at" && m.redactionValid {
				t.Fatal("dynamic field/clock collision must bypass the cache")
			}
		})
	}
	// Retain the old fallback for an unrepresentable typed value rather than
	// turning an auxiliary cache-key failure into a new successful-API error.
	m := &SessionModel{}
	defer m.Close()
	notFinite := math.NaN()
	value := SessionSnapshot{ObservedAt: stamp, Agents: []SessionAgent{{SecurityTrust: &notFinite}}}
	want := m.redactedSnapshot(value)
	got, err := m.cachedRedactedSnapshot(context.Background(), value)
	if err != nil || !reflect.DeepEqual(got, want) || m.redactionValid {
		t.Fatal("cache changed the existing JSON fallback", err)
	}
}
