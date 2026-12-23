package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/qos"
)

func qosTelemetryFixture(t *testing.T) (*Plan, []byte, *qos.Controller) {
	t.Helper()
	p := &Plan{Version: Version, BatchID: "limiter-fixture", CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Hour), Entries: []Entry{{TaskID: "task-a"}}}
	key := []byte("test-private-limiter-telemetry-key")
	c, err := qos.New(qos.Config{RateBytesPerSecond: 4096, BurstBytes: 128})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Register(qos.TaskConfig{ID: "task-a", RateBytesPerSecond: 4096}); err != nil {
		t.Fatal(err)
	}
	return p, key, c
}

func TestSenderQoSTelemetryReportsActualReaderAdmission(t *testing.T) {
	p, key, c := qosTelemetryFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	payload := bytes.Repeat([]byte("x"), 1024)
	started := time.Now()
	if n, err := io.Copy(io.Discard, c.Reader(ctx, "task-a", bytes.NewReader(payload))); err != nil || n != int64(len(payload)) {
		t.Fatalf("actual reader n=%d err=%v", n, err)
	}
	srv := httptest.NewServer(NewSenderQoSHandler(p, key, c))
	defer srv.Close()
	s, err := FetchSenderQoS(ctx, nil, srv.URL, p, key, false)
	if err != nil {
		t.Fatal(err)
	}
	// Either bucket may do the pacing: waiting on one refills the other.
	task := s.Tasks["task-a"]
	if s.Source != "sender_payload_reader" || s.Global.ChargedBytes != 1024 || task.ChargedBytes != 1024 || s.Global.RefundedBytes != 0 || s.Global.WaitedRequests+task.WaitedRequests == 0 || s.Global.WaitNanoseconds+task.WaitNanoseconds == 0 || s.Global.CurrentWaiters+task.CurrentWaiters != 0 {
		t.Fatalf("actual reader counters missing: %+v", s)
	}
	if s.Global.RateBytesPerSecond != 4096 || s.Global.BurstBytes != 128 || time.Since(started) < 100*time.Millisecond {
		t.Fatalf("configured rate mistaken for measured wait: %+v", s)
	}
	t.Logf("actual Sender reader charged=%d global_wait_ns=%d task_wait_ns=%d (admission only, no delivery claim)", s.Global.ChargedBytes, s.Global.WaitNanoseconds, task.WaitNanoseconds)
}

func TestSenderQoSRequestAuthenticationScopeAndReplay(t *testing.T) {
	p, key, c := qosTelemetryFixture(t)
	h := NewSenderQoSHandler(p, key, c)
	n, _ := senderQoSNonce()
	base := senderQoSRequest{Kind: "sender-qos-request-v1", Version: 1, BatchID: p.BatchID, PlanDigest: p.Digest(), Nonce: n, IssuedAt: time.Now().UTC()}
	request := func(q senderQoSRequest, want int) {
		t.Helper()
		q.MAC = senderQoSMAC("request", q, key)
		b, _ := json.Marshal(q)
		r := httptest.NewRequest(http.MethodPost, "http://localhost/batch/qos", bytes.NewReader(b))
		r.RemoteAddr = "127.0.0.1:45678"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("scope/replay status=%d want=%d", w.Code, want)
		}
	}
	wrong := base
	wrong.PlanDigest = strings.Repeat("f", 64)
	request(wrong, http.StatusUnauthorized)
	request(base, http.StatusOK) // Scope failures cannot consume the valid nonce.
	request(base, http.StatusConflict)
	future := base
	future.Nonce, _ = senderQoSNonce()
	future.IssuedAt = time.Now().Add(2 * time.Second)
	request(future, http.StatusUnauthorized)
	b, _ := json.Marshal(base)
	r := httptest.NewRequest(http.MethodPost, "http://localhost/batch/qos", bytes.NewReader(b))
	r.RemoteAddr = "192.0.2.1:45678"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatal("nonlocal unauthenticated transport allowed")
	}
}

func TestSenderQoSRejectsAuthenticatedMisboundOrFalseTelemetry(t *testing.T) {
	p, key, _ := qosTelemetryFixture(t)
	for _, mutation := range []string{"nonce", "plan", "mac", "source", "future", "task", "negative_rate", "trailing"} {
		t.Run(mutation, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var q senderQoSRequest
				if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
					t.Error(err)
					return
				}
				v := senderQoSResponse{Kind: "sender-qos-response-v1", Version: 1, BatchID: q.BatchID, PlanDigest: q.PlanDigest, Nonce: q.Nonce, ConfirmedAt: time.Now().UTC(), Stats: SenderQoSStats{At: time.Now().UTC(), Source: "sender_payload_reader", Tasks: map[string]qos.LimiterSnapshot{"task-a": {}}}}
				switch mutation {
				case "nonce":
					v.Nonce, _ = senderQoSNonce()
				case "plan":
					v.PlanDigest = strings.Repeat("f", 64)
				case "source":
					v.Stats.Source = "coordinator_dispatch_estimate"
				case "future":
					v.ConfirmedAt = time.Now().Add(2 * time.Second)
				case "task":
					v.Stats.Tasks = map[string]qos.LimiterSnapshot{"foreign-task": {}}
				case "negative_rate":
					v.Stats.Global.RateBytesPerSecond = -1
				}
				v.MAC = senderQoSMAC("response", v, key)
				if mutation == "mac" {
					v.MAC = "invalid"
				}
				_ = json.NewEncoder(w).Encode(v)
				if mutation == "trailing" {
					_, _ = io.WriteString(w, "{}")
				}
			}))
			defer srv.Close()
			if _, err := FetchSenderQoS(context.Background(), nil, srv.URL, p, key, false); err == nil {
				t.Fatal("misbound or false telemetry accepted")
			}
		})
	}
	for _, origin := range []string{"http://192.0.2.1:9000", "https://example.invalid", "http://user:secret@127.0.0.1", "http://127.0.0.1/?private=token"} {
		if _, err := FetchSenderQoS(context.Background(), nil, origin, p, key, true); err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "192.") {
			t.Fatal("unsafe remote identity or error disclosure")
		}
	}
}

func TestReceiverConfigurationPreflightRequiresStartupPrivateIdentity(t *testing.T) {
	f := newSecureFixture(t, 3, map[string]string{"a": "receiver-private-key-check"}, false)
	if err := ValidateReceiverConfiguration(f.plan, f.options); err != nil {
		t.Fatal(err)
	}
	for _, missing := range []string{"signer", "unwrap", "mismatched_signer"} {
		o := f.options
		switch missing {
		case "signer":
			o.ReceiverSigningKey = nil
		case "unwrap":
			o.ReceiverPrivateKeys = nil
		case "mismatched_signer":
			o.ReceiverSigningKey = f.agentKey
		}
		if _, err := NewSecurityRuntime(f.plan, o); err != nil {
			t.Fatal("public trust fixture invalid", err)
		}
		if err := ValidateReceiverConfiguration(f.plan, o); err == nil {
			t.Fatalf("public-only checks hid missing Receiver %s", missing)
		}
	}
}
