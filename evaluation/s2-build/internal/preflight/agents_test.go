package preflight

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/natsutil"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/taskack"
	"github.com/nats-io/nats.go"
)

func probePlan(t *testing.T) (*batch.Plan, Options) {
	t.Helper()
	root := t.TempDir()
	source := filepath.Join(root, "source")
	if e := os.Mkdir(source, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(source, "a"), []byte(strings.Repeat("payload", 8)), 0600); e != nil {
		t.Fatal(e)
	}
	o := Options{StateRoot: filepath.Join(root, "state"), SourceRoot: source, Secret: []byte("test-only-private-preflight-key-32"), HeartbeatTTL: time.Second, ObserveTimeout: 450 * time.Millisecond}
	p, e := batch.Prepare(context.Background(), batch.PrepareOptions{SourceRoot: source, StateRoot: o.StateRoot, ChunkSize: 16}, o.Secret)
	if e != nil {
		t.Fatal(e)
	}
	return p, o
}

func startACLBroker(t *testing.T, coordinatorPublish, coordinatorSubscribe, agentPublish []string) string {
	t.Helper()
	executable := os.Getenv("NATS_SERVER")
	if executable == "" {
		if p, e := exec.LookPath("nats-server"); e == nil {
			executable = p
		}
	}
	if executable == "" {
		t.Skip("local nats-server executable unavailable")
	}
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	list := func(v []string) string { b, _ := json.Marshal(v); return string(b) }
	config := fmt.Sprintf("listen: \"127.0.0.1:%d\"\nauthorization { users: [ { user: \"coordinator\", password: \"owned-fixture-only\", permissions: { publish: { allow: %s }, subscribe: { allow: %s } } }, { user: \"agent\", password: \"owned-fixture-only\", permissions: { publish: { allow: %s }, subscribe: { allow: [%q] } } } ] }\n", port, list(coordinatorPublish), list(coordinatorSubscribe), list(agentPublish), protocol.TargetedTaskSubject("agent-a"))
	path := filepath.Join(t.TempDir(), "nats.conf")
	if e := os.WriteFile(path, []byte(config), 0600); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(executable, "-c", path)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	wait := make(chan error, 1)
	go func() { wait <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		select {
		case <-wait:
		case <-time.After(5 * time.Second):
			t.Error("owned NATS child did not terminate")
		}
	})
	endpoint := fmt.Sprintf("nats://127.0.0.1:%d", port)
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 50*time.Millisecond)
		if e == nil {
			conn.Close()
			return endpoint
		}
		if time.Now().After(deadline) {
			t.Fatal("owned NATS broker did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestActualNATSProbeRequiresBothAuthenticatedReturnRoutes(t *testing.T) {
	for _, which := range []string{"allowed", "coordinator_publish_denied", "coordinator_result_subscription_denied", "agent_done_publish_denied"} {
		t.Run(which, func(t *testing.T) {
			p, o := probePlan(t)
			cp := []string{protocol.TargetedTaskSubject("agent-a")}
			cs := []string{protocol.SubjectAgentHeartbeat, protocol.SubjectChunkResults, taskack.Subject}
			ap := []string{protocol.SubjectAgentHeartbeat, protocol.SubjectChunkResults, taskack.Subject}
			switch which {
			case "coordinator_publish_denied":
				cp = []string{"unrelated.subject"}
			case "coordinator_result_subscription_denied":
				cs = []string{protocol.SubjectAgentHeartbeat, taskack.Subject}
			case "agent_done_publish_denied":
				ap = []string{protocol.SubjectAgentHeartbeat, protocol.SubjectChunkResults}
			}
			o.NATS = natsutil.Config{URL: startACLBroker(t, cp, cs, ap), User: "coordinator", Password: "owned-fixture-only"}
			key := []byte("test-only-agent-heartbeat-key-32")
			o.HeartbeatKeys = map[string][]byte{"agent-a": key}
			conn, e := nats.Connect(o.NATS.URL, nats.UserInfo("agent", "owned-fixture-only"), nats.ErrorHandler(func(*nats.Conn, *nats.Subscription, error) {}))
			if e != nil {
				t.Fatal(e)
			}
			defer conn.Close()
			handler := NewAgentProbeHandler(AgentProbeOptions{AgentID: "agent-a", HeartbeatKey: key})
			sub, e := conn.Subscribe(protocol.TargetedTaskSubject("agent-a"), func(m *nats.Msg) {
				if !handler.Handle(conn, m) {
					t.Error("probe reached ordinary task path")
				}
			})
			if e != nil {
				t.Fatal(e)
			}
			defer sub.Unsubscribe()
			if e = conn.FlushTimeout(time.Second); e != nil {
				t.Fatal(e)
			}
			stop := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				timer := time.NewTimer(350 * time.Millisecond)
				defer timer.Stop()
				ticker := time.NewTicker(25 * time.Millisecond)
				defer ticker.Stop()
				for {
					select {
					case <-stop:
						return
					case <-timer.C:
						return
					case <-ticker.C:
						h := protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "agent-a", Timestamp: time.Now().UTC(), Status: "ready", Capacity: 1, MaxConcurrency: 1, AvailableSlots: 1, MaxChunkBytes: 16, Capabilities: []string{"chunk-transfer", EvidenceV0Capability, ProbeCapability, taskack.Capability}}
						h.Signature = transfercrypto.SignHeartbeat(key, h)
						b, _ := json.Marshal(h)
						_ = conn.Publish(protocol.SubjectAgentHeartbeat, b)
					}
				}
			}()
			r := Report{Version: Version, BatchID: p.BatchID, PlanDigest: p.Digest()}
			observeAgents(context.Background(), o, p, &r)
			close(stop)
			<-done
			r.finish()
			var route Check
			for _, c := range r.Checks {
				if c.ID == "agent_routes" {
					route = c
				}
			}
			if which == "allowed" {
				if !r.Ready || route.Status != "pass" || len(r.Agents) != 1 || r.Agents[0].RouteStatus != "pass" {
					t.Fatalf("actual authenticated routes not verified: %+v", r)
				}
			} else {
				if r.Ready || route.Status == "pass" {
					t.Fatalf("connection alone hid missing ACL route: %+v", r)
				}
				if strings.HasPrefix(which, "coordinator_") && (route.Status != "fail" || route.Code != "broker_acl_denied") {
					t.Fatalf("actual Coordinator ACL denial not recorded: %+v", r)
				}
			}
			t.Logf("actual NATS ACL case=%s report=%s route=%s code=%s", which, r.Status, route.Status, route.Code)
		})
	}
}

func TestProbeBindingFreshnessAndCurrentIdentity(t *testing.T) {
	pub, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	q, e := newProbe("batch", strings.Repeat("a", 64), "agent-a", "coordinator", "coord-key", private, nil)
	if e != nil {
		t.Fatal(e)
	}
	response := ProbeResponse{Kind: "preflight-response-v1", Version: Version, RequestDigest: digestRequest(q), Nonce: q.Nonce, AgentID: q.AgentID, AgentKeyID: "agent-key", Route: protocol.SubjectChunkResults, ConfirmedAt: time.Now().UTC()}
	response.Signature = signBytes(private, canonical("agent-response", responseValue(response)))
	if e := verifyResponse(response, q, protocol.SubjectChunkResults, pub, nil, time.Now()); e != nil {
		t.Fatal(e)
	}
	for _, which := range []string{"nonce", "route", "digest", "future", "stale", "request_replay"} {
		v := response
		request := q
		switch which {
		case "nonce":
			v.Nonce, _ = nonce()
		case "route":
			v.Route = taskack.Subject
		case "digest":
			v.RequestDigest = strings.Repeat("b", 64)
		case "future":
			v.ConfirmedAt = time.Now().Add(2 * time.Second)
		case "stale":
			v.ConfirmedAt = q.IssuedAt.Add(-2 * time.Second)
		case "request_replay":
			request, _ = newProbe("batch", strings.Repeat("a", 64), "agent-a", "coordinator", "coord-key", private, nil)
		}
		v.Signature = signBytes(private, canonical("agent-response", responseValue(v)))
		if e := verifyResponse(v, request, protocol.SubjectChunkResults, pub, nil, time.Now()); e == nil {
			t.Fatalf("binding/freshness bypass: %s", which)
		}
	}
	now := time.Now()
	record := identity.PublicKeyRecord{AgentID: "agent-a", KeyID: "agent-key", PublicKey: base64.RawStdEncoding.EncodeToString(pub), ActivatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Status: identity.KeyActive}
	ring, e := identity.New(identity.File{Version: 1, Keys: []identity.PublicKeyRecord{record}})
	if e != nil {
		t.Fatal(e)
	}
	h := protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "agent-a", AgentKeyID: "agent-key", Timestamp: now, RequestID: "nonce-for-signed-heartbeat"}
	h.AgentSignature = transfercrypto.SignAgentHeartbeat(private, h)
	o := Options{Security: batch.SecurityOptions{AgentKeys: ring}}
	p := &batch.Plan{Version: batch.SecureVersion, Security: &batch.SecurityPolicy{RequireAgentSignatures: true}}
	if _, ok := heartbeatAuth(o, p, h, now); !ok {
		t.Fatal("current signed identity rejected")
	}
	record.Status = identity.KeyRevoked
	record.RevokedAt = now.Add(-time.Second)
	revoked, _ := identity.New(identity.File{Version: 1, Keys: []identity.PublicKeyRecord{record}})
	o.Security.AgentKeys = revoked
	if _, ok := heartbeatAuth(o, p, h, now); ok {
		t.Fatal("revoked current identity accepted")
	}
}

func TestCompatibilityUsesRepresentationSizeAndRequiredCapabilities(t *testing.T) {
	h := protocol.AgentHeartbeat{Capacity: 2, AvailableSlots: 2, MaxChunkBytes: 64, Capabilities: []string{"chunk-transfer", ProbeCapability, taskack.Capability}}
	p := &batch.Plan{Security: &batch.SecurityPolicy{RequireProvenanceV2: true}}
	if ok, _ := heartbeatCompatibility(Options{}, p, h, 64); ok {
		t.Fatal("routing probe mistaken for production provenance capability")
	}
	h.Capabilities = append(h.Capabilities, ProvenanceV2Capability)
	if ok, _ := heartbeatCompatibility(Options{RequireTaskDone: true}, p, h, 65); ok {
		t.Fatal("encoded representation exceeded advertised limit")
	}
	if ok, _ := heartbeatCompatibility(Options{RequireTaskDone: true}, p, h, 64); !ok {
		t.Fatal("exact encoded representation rejected")
	}
	if ok, reason := heartbeatCompatibility(Options{}, &batch.Plan{}, h, 64); ok || reason != "agent_evidence_mode_incompatible" {
		t.Fatal("V2-only worker accepted for legacy task evidence")
	}
	h.Capabilities = []string{"chunk-transfer", taskack.Capability}
	if ok, reason := heartbeatCompatibility(Options{}, &batch.Plan{}, h, 64); ok || reason != "agent_evidence_mode_unconfirmed" {
		t.Fatal("older binary absence of capability mistaken for known mode")
	}
	h.Capabilities = append(h.Capabilities, EvidenceV0Capability)
	if ok, _ := heartbeatCompatibility(Options{}, &batch.Plan{}, h, 64); !ok {
		t.Fatal("explicit legacy worker mode rejected")
	}
	if NewAgentProbeHandler(AgentProbeOptions{AgentID: "a"}).Enabled() {
		t.Fatal("unconfigured authority enabled")
	}
	for _, body := range []string{`{"kind":"preflight-request-v1"}`, `{"kind":"preflight-response-v1"}`, `{"kind":"preflight-request-v1","padding":"` + strings.Repeat("x", 65536) + `"}`} {
		if !IsProbeMessage([]byte(body)) {
			t.Fatal("recognized probe fell through to task/security accounting")
		}
	}
}
