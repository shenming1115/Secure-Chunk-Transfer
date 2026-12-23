package batch

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/metrics"
)

func TestReceiverConfirmationObservationsAuthenticateAndBindActualOperation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	key := []byte("test-only-diagnostic-authentication")
	recorder, err := metrics.NewRecorderWithKey(path, key)
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{TaskID: "task", SessionID: "session", FileID: "file"}
	if err := emitReceiverConfirmation(recorder, "batch", &entry, "file_final_status", "started", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := emitReceiverConfirmation(recorder, "batch", &entry, "file_final_status", "unconfirmed", time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := emitReceiverConfirmation(recorder, "batch", nil, "batch_attestation", "verified", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	previous := ""
	for i, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var event metrics.Event
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		if !metrics.VerifyEventMAC(event, key) || metrics.ComputeEventHash(event) != event.EventHash || event.PreviousHash != previous {
			t.Fatal("diagnostic observation lost authenticated chain")
		}
		previous = event.EventHash
		if event.Type != "receiver_confirmation" || event.Reason != "" || event.AgentID != "" {
			t.Fatal("unexpected unbounded or attributed diagnostic evidence", event)
		}
		if i < 2 && (event.SessionID != entry.SessionID || event.FileID != entry.FileID || event.Metrics["task_id"] != entry.TaskID) {
			t.Fatal("file confirmation identity unbound", event)
		}
		if i == 1 && event.DurationMS < 1000 {
			t.Fatal("operation elapsed time missing", event)
		}
		if i == 2 && (event.SessionID != "batch" || event.Metrics["confirmation_stage"] != "batch_attestation") {
			t.Fatal("batch confirmation identity unbound", event)
		}
	}
}

func TestCompletionFailureBeforeAttestationDoesNotInventAttestationOperation(t *testing.T) {
	f := newFixture(t, map[string]string{"a": "abcd"})
	entry := f.plan.Entries[0]
	manifest, err := LoadFile(f.state, entry, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	plan := *f.plan
	plan.Version = SecureVersion
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer server.Close()
	audit := filepath.Join(t.TempDir(), "events.jsonl")
	recorder, err := metrics.NewRecorderWithKey(audit, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	_, completionErr := buildCompletion(context.Background(), RunOptions{ReceiverURL: server.URL, Client: server.Client()}, &plan, []*fileRun{{Entry: entry, Manifest: manifest}}, f.secret, recorder)
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	if completionErr == nil {
		t.Fatal("unavailable file status produced completion")
	}
	data, err := os.ReadFile(audit)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 0 {
		t.Fatal("attestation operation was recorded before file status validation", string(data))
	}
}
