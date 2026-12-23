package transferctl

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

type replayFixture struct {
	root    string
	key     []byte
	plan    *batch.Plan
	catalog *ReplayCatalog
}

func newReplayFixture(t *testing.T, secure bool) replayFixture {
	t.Helper()
	f := replayFixture{root: filepath.Join(t.TempDir(), "state"), key: []byte("unit-test-only-replay-authentication")}
	source := filepath.Join(t.TempDir(), "source")
	if err := os.MkdirAll(filepath.Join(source, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "nested", "test.bin"), []byte("test payload"), 0600); err != nil {
		t.Fatal(err)
	}
	opts := batch.PrepareOptions{SourceRoot: source, StateRoot: f.root, ChunkSize: 4}
	if secure {
		makeRing := func(id string) (*identity.Keyring, ed25519.PrivateKey) {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			ring, err := identity.New(identity.File{Version: 1, Keys: []identity.PublicKeyRecord{{AgentID: id, KeyID: id + "-key", PublicKey: base64.RawStdEncoding.EncodeToString(pub), Status: identity.KeyActive, ActivatedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(time.Hour)}}})
			if err != nil {
				t.Fatal(err)
			}
			return ring, priv
		}
		opts.Security.CoordinatorKeys, opts.Security.CoordinatorSigningKey = makeRing("coordinator")
		opts.Security.ReceiverEvidenceKeys, _ = makeRing("receiver")
		opts.Security.AgentKeys, _ = makeRing("agent")
		opts.SecurityPolicy = &batch.SecurityPolicy{CoordinatorID: "coordinator", CoordinatorKeyID: "coordinator-key", ReceiverID: "receiver", ReceiverEvidenceKeyID: "receiver-key", RequireAgentSignatures: true, RequireProvenanceV2: true}
		opts.ManifestVersion = 2
		opts.StorageProfile = manifest.StorageProfileReplicated
		opts.VerificationMode = manifest.VerificationFullList
	}
	var err error
	f.plan, err = batch.Prepare(context.Background(), opts, f.key)
	if err != nil {
		t.Fatal(err)
	}
	f.catalog, err = NewReplayCatalog(ReplayOptions{Root: f.root, Secret: f.key, Security: opts.Security})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.catalog.Close)
	return f
}
func (f replayFixture) write(t *testing.T, events ...metrics.Event) {
	t.Helper()
	all := append([]metrics.Event{{Type: "batch_started", Timestamp: f.plan.CreatedAt, SessionID: f.plan.BatchID, Metrics: map[string]any{"plan_digest": f.plan.Digest()}}}, events...)
	var data []byte
	previous := ""
	for _, event := range all {
		if event.Timestamp.IsZero() {
			event.Timestamp = f.plan.CreatedAt
		}
		event.PreviousHash = previous
		event.EventHash = metrics.ComputeEventHash(event)
		event.AuditMAC = metrics.ComputeEventMAC(event, f.key)
		line, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, line...)
		data = append(data, '\n')
		previous = event.EventHash
	}
	if err := os.WriteFile(filepath.Join(f.root, "events.jsonl"), data, 0600); err != nil {
		t.Fatal(err)
	}
}
func (f replayFixture) block(kind string) metrics.Event {
	e := f.plan.Entries[0]
	return metrics.Event{Type: kind, Timestamp: f.plan.CreatedAt, SessionID: e.SessionID, FileID: e.FileID, ChunkIndex: 0, Attempt: 1, AgentID: "agent", Metrics: map[string]any{"task_id": e.TaskID}}
}
func replayErrCode(err error) string {
	var e ConsoleFeatureError
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestReplayAuthenticatesEntireLogBeforeFilteringAndIdentityJoins(t *testing.T) {
	for _, mutation := range []string{"mac", "chain", "session", "file", "task", "chunk"} {
		t.Run(mutation, func(t *testing.T) {
			f := newReplayFixture(t, false)
			event := f.block("batch_result")
			switch mutation {
			case "session":
				event.SessionID = "foreign"
			case "file":
				event.FileID = "foreign"
			case "task":
				event.Metrics["task_id"] = strings.Repeat("b", 32)
			case "chunk":
				event.ChunkIndex = 999
			}
			f.write(t, event)
			if mutation == "mac" || mutation == "chain" {
				path := filepath.Join(f.root, "events.jsonl")
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				lines := strings.Split(strings.TrimSpace(string(data)), "\n")
				var e metrics.Event
				if json.Unmarshal([]byte(lines[1]), &e) != nil {
					t.Fatal("decode")
				}
				if mutation == "mac" {
					e.AuditMAC = strings.Repeat("0", 64)
				} else {
					e.PreviousHash = strings.Repeat("0", 64)
					e.EventHash = metrics.ComputeEventHash(e)
					e.AuditMAC = metrics.ComputeEventMAC(e, f.key)
				}
				line, _ := json.Marshal(e)
				lines[1] = string(line)
				if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			_, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{Kind: "allocation", Cursor: 2})
			if err == nil {
				t.Fatal("filtered invalid event accepted")
			}
		})
	}
}

func TestReplayFactsDoNotInventCompletionAttackOrRestoredBlocks(t *testing.T) {
	f := newReplayFixture(t, false)
	allocation := f.block("task_published")
	allocation.Attempt = 2
	allocation.Metrics["causal_trace"] = scheduler.CausalDecisionTrace{CaptureVersion: 1, Timestamp: f.plan.CreatedAt, SelectedAgent: "agent", Reason: "healthy_registered", SelectionCriterion: "score", Candidates: []scheduler.CandidateDecision{{AgentID: "agent", Eligible: true, Rank: 1, SelectionPool: "healthy"}}}
	legacy := f.block("batch_result")
	legacy.Status = "pending"
	legacy.Reason = "receiver_receipt_verified"
	legacy.Metrics["verified_transition"] = false
	duplicate := f.block("batch_result")
	duplicate.Status = "completed"
	duplicate.Metrics["verified_transition"] = false
	verified := f.block("batch_result")
	verified.Status = "completed"
	verified.Metrics["verified_transition"] = true
	unknownRejection := f.block("batch_result")
	unknownRejection.Metrics["receipt_verification_verdict"] = "authenticated_rejected"
	unknownRejection.Metrics["receipt_reason_code"] = "hash_mismatch"
	unknownRejection.Metrics["result_provenance"] = scheduler.ResultProvenance{Classification: "unknown_rejection_source"}
	resume := metrics.Event{Type: "batch_started", SessionID: f.plan.BatchID, Timestamp: f.plan.CreatedAt.Add(-time.Second), Metrics: map[string]any{"plan_digest": f.plan.Digest(), "resume": true, "verified_chunks": 123}}
	f.write(t, allocation, legacy, duplicate, verified, unknownRejection, resume)
	page, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if page.Facts != (ConsoleReplayFacts{Allocations: 1, RetryPublications: 1, VerifiedTransitions: 1, AuthenticatedRejections: 1, UnsuccessfulResults: 2, ResumeObservations: 1}) {
		t.Fatal(page.Facts)
	}
	if page.Events[2].Reason != "unknown" || page.Events[2].Kind != "unsuccessful" || page.Events[3].Kind == "verified" {
		t.Fatal("invented result evidence")
	}
	if page.Events[5].AgentID != "" || page.Events[5].SourceClassification != "unknown_rejection_source" {
		t.Fatal("unknown upload source attributed")
	}
	if page.Events[6].ChunkIndex != nil || page.Events[6].OffsetMS != -1000 || page.Events[6].Sequence != 7 {
		t.Fatal("invented restored chunk or reordered time")
	}
	if page.Events[1].Decision == nil || page.Events[1].Decision.Candidates[0].VerifiedThroughputMbps != nil {
		t.Fatal("decision missing or unknown measurement invented")
	}
	if page.Run.Completeness != "verified_prefix_terminal_unknown" || page.Run.Files[0].Name != "test.bin" {
		t.Fatal("terminal/full path invented")
	}
	data, _ := json.Marshal(page)
	for _, secret := range []string{string(f.key), f.root, "causal_trace", "audit_mac", "capability", "private_key", "nested/"} {
		if strings.Contains(string(data), secret) {
			t.Fatal("unsafe DTO", secret)
		}
	}
}

func TestReplayPaginationDigestAndTailCompleteness(t *testing.T) {
	f := newReplayFixture(t, false)
	events := make([]metrics.Event, 105)
	for i := range events {
		events[i] = f.block("task_published")
	}
	f.write(t, events...)
	first, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Events) != 100 || first.NextCursor == nil || *first.NextCursor != 100 || first.Facts.Allocations != 105 {
		t.Fatal("pagination", first.NextCursor, first.Facts)
	}
	next, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{Cursor: *first.NextCursor, Digest: first.Run.Digest})
	if err != nil || len(next.Events) != 6 || next.Events[0].Sequence != 101 || next.NextCursor != nil {
		t.Fatal("next page", err)
	}
	f.write(t, append(events, metrics.Event{Type: "batch_completed", SessionID: f.plan.BatchID, Metrics: map[string]any{"plan_digest": f.plan.Digest()}})...)
	if _, err = f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{Digest: first.Run.Digest}); replayErrCode(err) != "replay_artifact_changed" {
		t.Fatal("changed archive accepted", err)
	}
	terminal, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{})
	if err != nil || terminal.Run.Completeness != "terminal_event_observed" {
		t.Fatal("terminal", err)
	}
	f.write(t, events[:5]...)
	prefix, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{})
	if err != nil || prefix.Run.Completeness != "verified_prefix_terminal_unknown" {
		t.Fatal("truncated suffix claimed completion", err)
	}
}

func TestReplayHistoricalValidityHonorsCurrentRevocation(t *testing.T) {
	f := newReplayFixture(t, true)
	f.write(t)
	for _, ring := range []*identity.Keyring{f.catalog.opts.Security.CoordinatorKeys, f.catalog.opts.Security.ReceiverEvidenceKeys} {
		records := ring.Records()
		records[0].ExpiresAt = f.plan.CreatedAt.Add(time.Nanosecond)
		replacement, err := identity.New(identity.File{Version: 1, Generation: 1, Keys: records})
		if err != nil {
			t.Fatal(err)
		}
		if err := ring.Replace(replacement); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{}); err != nil {
		t.Fatal("expired now but valid at creation denied", err)
	}
	ring := f.catalog.opts.Security.CoordinatorKeys
	records := ring.Records()
	records[0].Status = identity.KeyRevoked
	records[0].RevokedAt = f.plan.CreatedAt.Add(time.Second)
	replacement, err := identity.New(identity.File{Version: 1, Generation: 2, Keys: records})
	if err != nil {
		t.Fatal(err)
	}
	if err := ring.Replace(replacement); err != nil {
		t.Fatal(err)
	}
	if _, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{}); err == nil {
		t.Fatal("current revocation bypassed with historical timestamp")
	}
}

func TestReplayLimitsCancellationAndConcurrentClose(t *testing.T) {
	f := newReplayFixture(t, false)
	f.write(t, f.block("task_published"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.catalog.Page(ctx, f.catalog.ids[0], ConsoleReplayQuery{}); err == nil {
		t.Fatal("cancel ignored")
	}
	var wg sync.WaitGroup
	started := make(chan struct{})
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-started
			_, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{})
			if err != nil && replayErrCode(err) != "replay_closed" {
				t.Errorf("unexpected close result %v", err)
			}
		}()
	}
	close(started)
	f.catalog.Close()
	wg.Wait()
	if _, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{}); replayErrCode(err) != "replay_closed" {
		t.Fatal("catalog still open", err)
	}
	f = newReplayFixture(t, false)
	path := filepath.Join(f.root, "events.jsonl")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = file.Truncate(maxReplayBytes + 1); err != nil {
		t.Fatal(err)
	}
	file.Close()
	if _, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{}); replayErrCode(err) != "replay_artifact_limit" {
		t.Fatal("size limit ignored", err)
	}
}

func TestReplayHTTPRejectsUntrustedPathsAndMutation(t *testing.T) {
	f := newReplayFixture(t, false)
	f.write(t, f.block("task_published"))
	h, err := NewConsoleHandlerWithFeatures(&consoleTestSource{}, []byte(strings.Repeat("a", 43)), "127.0.0.1:8787", ConsoleFeatures{Replay: f.catalog})
	if err != nil {
		t.Fatal(err)
	}
	if w := consoleRequest(h, "GET", "/api/replays", "", nil, ""); w.Code != 401 {
		t.Fatal("unauthenticated replay")
	}
	cookie, csrf := featureLogin(t, h)
	for _, path := range []string{"/api/replays?path=C:/private", "/api/replays/" + f.catalog.ids[0] + "?cursor%7Ctask=0", "/api/replays/../../private", "/api/replays/" + f.catalog.ids[0] + "?root=C:/private", "/api/replays/" + f.catalog.ids[0] + "?cursor=-1", "/api/replays/" + f.catalog.ids[0] + "?cursor=0&cursor=1"} {
		w := consoleRequest(h, "GET", path, "", cookie, "")
		if w.Code != 400 {
			t.Fatal(path, w.Code, w.Body)
		}
	}
	if w := consoleRequest(h, "POST", "/api/replays", `{}`, cookie, csrf); w.Code != 405 {
		t.Fatal("replay mutation allowed")
	}
	if w := consoleRequest(h, "GET", "/api/replays/"+f.catalog.ids[0], "", cookie, ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
}

func TestReplayRejectsAmbiguousSchemaAndPartialOrInteriorTruncation(t *testing.T) {
	for _, mutation := range []string{"unknown", "case_alias", "duplicate", "nested_duplicate", "partial", "omit_interior", "repeat_line", "future_time", "zero_time"} {
		t.Run(mutation, func(t *testing.T) {
			f := newReplayFixture(t, false)
			f.write(t, f.block("task_published"), f.block("batch_result"))
			path := filepath.Join(f.root, "events.jsonl")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			switch mutation {
			case "unknown":
				lines[1] = strings.TrimSuffix(lines[1], "}") + `,"injected":"changed"}`
			case "case_alias":
				lines[1] = strings.Replace(lines[1], `"type":`, `"Type":`, 1)
			case "duplicate":
				lines[1] = strings.TrimSuffix(lines[1], "}") + `,"type":"task_published"}`
			case "nested_duplicate":
				lines[1] = strings.Replace(lines[1], `"metrics":{`, `"metrics":{"task_id":"discarded",`, 1)
			case "partial":
				lines[2] = lines[2][:len(lines[2])/2]
			case "omit_interior":
				lines = append(lines[:1], lines[2:]...)
			case "repeat_line":
				lines = append(lines[:2], append([]string{lines[1]}, lines[2:]...)...)
			case "future_time", "zero_time":
				event := f.block("task_published")
				if mutation == "future_time" {
					event.Timestamp = time.Now().Add(time.Hour)
				} else {
					event.Timestamp = time.Time{}
				}
				var previous metrics.Event
				json.Unmarshal([]byte(lines[0]), &previous)
				event.PreviousHash = previous.EventHash
				event.EventHash = metrics.ComputeEventHash(event)
				event.AuditMAC = metrics.ComputeEventMAC(event, f.key)
				encoded, _ := json.Marshal(event)
				lines = []string{lines[0], string(encoded)}
			}
			if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{Kind: "verified"}); err == nil {
				t.Fatal("ambiguous or modified audit accepted")
			}
		})
	}
}

func TestReplayRequiresTaskIdentityForTaskScopedFacts(t *testing.T) {
	for _, kind := range []string{"task_published", "batch_result", "scheduler_suppressed", "lease_timeout", "batch_reconciled"} {
		for _, value := range []string{"absent", "null", "empty", "number"} {
			t.Run(kind+"/"+value, func(t *testing.T) {
				f := newReplayFixture(t, false)
				event := f.block(kind)
				event.SessionID = f.plan.BatchID
				event.FileID = "foreign"
				switch value {
				case "absent":
					delete(event.Metrics, "task_id")
				case "null":
					event.Metrics["task_id"] = nil
				case "empty":
					event.Metrics["task_id"] = ""
				case "number":
					event.Metrics["task_id"] = 7
				}
				event.Metrics["verified_transition"] = true
				f.write(t, event)
				if _, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{Kind: "resume"}); replayErrCode(err) != "replay_event_identity_failed" {
					t.Fatal("task identity bypass", err)
				}
			})
		}
	}
}

func TestReplayMissingVerificationTransitionIsUnknownRatherThanFailure(t *testing.T) {
	f := newReplayFixture(t, false)
	result := f.block("batch_result")
	result.Status = "completed"
	result.Reason = "receiver_receipt_verified"
	f.write(t, result)
	page, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{})
	if err != nil {
		t.Fatal(err)
	}
	observation := page.Events[1]
	if observation.Kind != "observation" || observation.Status != "completed" || observation.Reason != "unknown" || observation.ChunkIndex == nil || *observation.ChunkIndex != 0 {
		t.Fatal("missing transition evidence reclassified", observation)
	}
	if page.Facts.VerifiedTransitions != 0 || page.Facts.UnsuccessfulResults != 0 {
		t.Fatal("unknown became a success/failure counter", page.Facts)
	}
}
