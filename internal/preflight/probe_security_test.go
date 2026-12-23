package preflight

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/taskack"
	"github.com/nats-io/nats.go"
)

func TestAgentProbeRejectsInvalidRequestsBeforeDataWorkerAndReplay(t *testing.T) {
	url := startACLBroker(t, []string{protocol.TargetedTaskSubject("agent-a")}, []string{protocol.SubjectChunkResults, taskack.Subject}, []string{protocol.SubjectChunkResults, taskack.Subject})
	agentConn, e := nats.Connect(url, nats.UserInfo("agent", "owned-fixture-only"))
	if e != nil {
		t.Fatal(e)
	}
	defer agentConn.Close()
	observer, e := nats.Connect(url, nats.UserInfo("coordinator", "owned-fixture-only"))
	if e != nil {
		t.Fatal(e)
	}
	defer observer.Close()
	results, e := observer.SubscribeSync(protocol.SubjectChunkResults)
	if e != nil {
		t.Fatal(e)
	}
	acks, e := observer.SubscribeSync(taskack.Subject)
	if e != nil {
		t.Fatal(e)
	}
	if e := observer.FlushTimeout(time.Second); e != nil {
		t.Fatal(e)
	}
	key := []byte("test-agent-probe-private-hmac-key")
	h := NewAgentProbeHandler(AgentProbeOptions{AgentID: "agent-a", HeartbeatKey: key})
	q, e := newProbe("batch", strings.Repeat("a", 64), "agent-a", "", "", nil, key)
	if e != nil {
		t.Fatal(e)
	}
	data, _ := json.Marshal(q)
	if !h.Handle(agentConn, &nats.Msg{Subject: q.Route, Data: data}) {
		t.Fatal("valid probe fell through")
	}
	if e := agentConn.FlushTimeout(time.Second); e != nil {
		t.Fatal(e)
	}
	for _, subject := range []struct {
		s     *nats.Subscription
		route string
	}{{results, protocol.SubjectChunkResults}, {acks, taskack.Subject}} {
		m, e := subject.s.NextMsg(time.Second)
		if e != nil {
			t.Fatal(e)
		}
		var response ProbeResponse
		if decodeStrict(m.Data, &response) != nil || verifyResponse(response, q, subject.route, nil, key, time.Now()) != nil {
			t.Fatal("actual probe proof not bound to receiving subject")
		}
	}
	// A replay must be rejected before Publish; nil conn intentionally exposes
	// accidental acceptance as a test failure without another network operation.
	if !h.Handle(nil, &nats.Msg{Subject: q.Route, Data: data}) {
		t.Fatal("replayed probe fell through to worker")
	}
	for _, which := range []string{"wrong_domain", "wrong_route", "wrong_subject", "future", "stale", "disabled", "unknown_field"} {
		request, _ := newProbe("batch", strings.Repeat("a", 64), "agent-a", "", "", nil, key)
		handler := h
		subject := request.Route
		switch which {
		case "wrong_route":
			request.Route = protocol.SubjectChunkResults
		case "wrong_subject":
			subject = protocol.SubjectChunkResults
		case "future":
			request.IssuedAt = time.Now().Add(2 * time.Second)
		case "stale":
			request.IssuedAt = time.Now().Add(-3 * time.Minute)
		case "disabled":
			handler = NewAgentProbeHandler(AgentProbeOptions{AgentID: "agent-a"})
		}
		request.MAC = macBytes(key, canonical("agent-request", requestValue(request)))
		if which == "wrong_domain" {
			request.MAC = macBytes(key, canonical("agent-response", requestValue(request)))
		}
		body, _ := json.Marshal(request)
		if which == "unknown_field" {
			body = append(body[:len(body)-1], []byte(`,"worker":true}`)...)
		}
		if !handler.Handle(nil, &nats.Msg{Subject: subject, Data: body}) {
			t.Fatalf("%s probe reached ordinary worker", which)
		}
	}
	if _, e := results.NextMsg(50 * time.Millisecond); e != nats.ErrTimeout {
		t.Fatalf("rejected probe emitted result: %v", e)
	}
	if _, e := acks.NextMsg(50 * time.Millisecond); e != nats.ErrTimeout {
		t.Fatalf("rejected probe emitted task ack: %v", e)
	}
}

func TestProbeCoordinatorReloadKeepsMonotonicCurrentTrust(t *testing.T) {
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	_, agentKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	record := identity.PublicKeyRecord{AgentID: "coordinator", KeyID: "coordinator-key", PublicKey: base64.RawStdEncoding.EncodeToString(pub), ActivatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Status: identity.KeyActive}
	path := filepath.Join(t.TempDir(), "coordinator-public.json")
	write := func(generation uint64, r identity.PublicKeyRecord) {
		t.Helper()
		b, _ := json.Marshal(identity.File{Version: 1, Generation: generation, Keys: []identity.PublicKeyRecord{r}})
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(2, record)
	h := NewAgentProbeHandler(AgentProbeOptions{AgentID: "agent-a", PrivateKey: agentKey, CoordinatorKeyringPath: path})
	if !h.Enabled() {
		t.Fatal("valid authority unconfigured")
	}
	if _, e := h.currentCoordinatorKey("coordinator", "coordinator-key", now); e != nil {
		t.Fatal(e)
	}
	for _, which := range []string{"downgrade", "equivocation", "revoked", "revoked_rollback", "reactivated", "removed_tombstone"} {
		generation := uint64(2)
		r := record
		switch which {
		case "downgrade":
			generation = 1
		case "equivocation":
			r.ExpiresAt = r.ExpiresAt.Add(time.Hour)
		case "revoked":
			generation = 3
			r.Status = identity.KeyRevoked
			r.RevokedAt = now.Add(-time.Second)
		case "revoked_rollback":
			generation = 2
		case "reactivated":
			generation = 4
		case "removed_tombstone":
			b, _ := json.Marshal(identity.File{Version: 1, Generation: 4})
			if e := os.WriteFile(path, b, 0600); e != nil {
				t.Fatal(e)
			}
		}
		if which != "removed_tombstone" {
			write(generation, r)
		}
		if _, e := h.currentCoordinatorKey("coordinator", "coordinator-key", now); e == nil {
			t.Fatalf("current trust bypass %s", which)
		}
		q, _ := newProbe("batch", strings.Repeat("a", 64), "agent-a", "coordinator", "coordinator-key", priv, nil)
		b, _ := json.Marshal(q)
		if !h.Handle(nil, &nats.Msg{Subject: q.Route, Data: b}) {
			t.Fatalf("invalid current trust reached worker %s", which)
		}
	}
}
