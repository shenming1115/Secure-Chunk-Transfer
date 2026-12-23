package transferctl

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/receiver"
)

func TestSessionReceiverSourcesRejectCredentialsAndDuplicates(t *testing.T) {
	for _, text := range []string{"r1=http://user:password@example.test", "r1=http://example.test?secret=value", "r1=file:///tmp/secret", "r1=http://example.test,r1=http://example.test", "../r1=http://example.test"} {
		if _, err := ParseSessionReceivers(text); err == nil {
			t.Fatal("invalid receiver accepted")
		}
	}
}

func TestSessionReceiverObservationDoesNotPromoteLane(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	sessionWrite(t, path, sessionEncodeEvents(t, sessionTestEvents(), nil))
	m, err := NewSessionModel(SessionOptions{EventsPath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	key := []byte("public-fixture-authentication")
	status := receiver.SessionStatus{SessionID: "test-session", TotalChunks: 1, CompletedChunks: 1, FinalFileVerified: true}
	status.Signature = transfercrypto.SignStatus(key, status.AuthFields())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/status" || r.URL.Query().Get("session_id") != "test-session" {
			t.Error("non-read-only status request")
		}
		_ = json.NewEncoder(w).Encode(status)
	}))
	defer srv.Close()
	source, err := NewSessionReceiverSource(m, "r2="+srv.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	v, err := source.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(v.ReceiverStatus) != 1 || !v.ReceiverStatus[0].FinalVerified || v.ReceiverStatus[0].Authentication != "verified" {
		t.Fatal(v.ReceiverStatus)
	}
	for _, lane := range v.Lanes {
		if lane.ID == "r2" && lane.Verified {
			t.Fatal("status observation promoted Coordinator lane")
		}
	}
}

func TestSessionReceiverReadTimeoutAndNoRedirect(t *testing.T) {
	done := make(chan struct{})
	defer close(done)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-done:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	source, _ := NewSessionReceiverSource(&SessionModel{}, "r1="+srv.URL, nil)
	defer source.Close()
	source.client.Timeout = 30 * time.Millisecond
	start := time.Now()
	v := source.observe(context.Background(), "r1", srv.URL, "session")
	if v.Available || v.Reason != "status_unavailable" || time.Since(start) > time.Second {
		t.Fatal(v)
	}
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, srv.URL, 302) }))
	defer redirect.Close()
	v = source.observe(context.Background(), "r1", redirect.URL, "session")
	if v.Available {
		t.Fatal("followed status redirect")
	}
}

func TestSessionReceiverAuthenticationAndClosedState(t *testing.T) {
	status := receiver.SessionStatus{SessionID: "session", TotalChunks: 1, CompletedChunks: 1, FinalFileVerified: true, Signature: "bad-mac"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(status) }))
	defer srv.Close()
	for _, tc := range []struct {
		key            []byte
		authentication string
		available      bool
	}{
		{nil, "not_provided", true}, {[]byte("public-test-value"), "failed", false},
	} {
		source, _ := NewSessionReceiverSource(&SessionModel{}, "r1="+srv.URL, tc.key)
		v := source.observe(context.Background(), "r1", srv.URL, "session")
		if v.Authentication != tc.authentication || v.Available != tc.available {
			t.Fatal(v)
		}
		source.Close()
		if _, err := source.Snapshot(context.Background()); err == nil {
			t.Fatal("closed status source still available")
		}
	}
}
