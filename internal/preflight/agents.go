package preflight

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/natsutil"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/taskack"
	"github.com/nats-io/nats.go"
)

type observedAgent struct {
	heartbeat                            protocol.AgentHeartbeat
	key                                  ed25519.PublicKey
	authenticated, compatible, available bool
	reason                               string
	request                              *ProbeRequest
	routes                               map[string]bool
}
type probeMessage struct {
	subject string
	data    []byte
}

func hasCapability(h protocol.AgentHeartbeat, want string) bool {
	for _, c := range h.Capabilities {
		if c == want {
			return true
		}
	}
	return false
}
func safeAgentID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
func heartbeatAuth(o Options, p *batch.Plan, h protocol.AgentHeartbeat, now time.Time) (ed25519.PublicKey, bool) {
	mustEd := p.Version == batch.SecureVersion || p.Security != nil && p.Security.RequireAgentSignatures
	if mustEd && h.ProtocolVersion < 2 {
		return nil, false
	}
	if h.AgentSignature != "" && o.Security.AgentKeys != nil {
		key, e := o.Security.AgentKeys.PublicKey(h.AgentID, h.AgentKeyID, now)
		if e == nil && h.RequestID != "" && len(h.RequestID) <= 256 && transfercrypto.VerifyAgentHeartbeatSignature(key, h) {
			return key, true
		}
		return nil, false
	}
	if mustEd {
		return nil, false
	}
	key := o.HeartbeatKeys[h.AgentID]
	if len(key) > 0 && transfercrypto.VerifyHeartbeat(key, h) {
		return nil, true
	}
	return nil, false
}
func taskByteRequirement(o Options, p *batch.Plan) (int64, error) {
	var largest int64
	for _, e := range p.Entries {
		m, err := batch.LoadFile(o.StateRoot, e, o.Secret)
		if err != nil {
			return 0, err
		}
		for _, c := range m.Chunks {
			if c.Size > largest {
				largest = c.Size
			}
		}
	}
	return largest, nil
}
func heartbeatCompatibility(o Options, p *batch.Plan, h protocol.AgentHeartbeat, largest int64) (bool, string) {
	if h.Capacity <= 0 || h.InFlight < 0 || h.InFlight > h.Capacity || h.AvailableSlots < 0 || h.AvailableSlots > h.Capacity-h.InFlight || h.MaxChunkBytes < largest {
		return false, "agent_capacity_incompatible"
	}
	if !hasCapability(h, "chunk-transfer") {
		return false, "chunk_transfer_not_advertised"
	}
	v2, v0 := hasCapability(h, ProvenanceV2Capability), hasCapability(h, EvidenceV0Capability)
	if !v2 && !v0 {
		return false, "agent_evidence_mode_unconfirmed"
	}
	requiresV2 := p.Security != nil && p.Security.RequireProvenanceV2
	if v2 == v0 || requiresV2 != v2 {
		return false, "agent_evidence_mode_incompatible"
	}
	if o.RequireTaskDone && !hasCapability(h, taskack.Capability) {
		return false, "task_done_not_advertised"
	}
	return true, "compatible"
}
func loopbackNATS(raw string) bool {
	if raw == "" {
		return true
	}
	if strings.Contains(raw, ",") {
		return false
	}
	u, e := url.Parse(raw)
	if e != nil || u.User != nil {
		return false
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}

func observeAgents(ctx context.Context, o Options, p *batch.Plan, r *Report) {
	runtime, e := batch.NewSecurityRuntime(p, o.Security)
	if e != nil {
		r.add("agent_identity_policy", "agent", "fail", "current_authorization_invalid", true)
		return
	}
	if !loopbackNATS(o.NATS.URL) {
		r.add("nats_connection", "coordinator", "unknown", "remote_broker_proof_not_enabled", true)
		r.add("agent_availability", "agent", "unknown", "agent_observation_unavailable", true)
		return
	}
	largest, e := taskByteRequirement(o, p)
	if e != nil {
		r.add("agent_compatibility", "agent", "fail", "manifest_task_size_unavailable", true)
		return
	}
	nc, e := natsutil.Connect(o.NATS)
	if e != nil {
		r.add("nats_connection", "coordinator", "unknown", "broker_connection_unavailable", true)
		r.add("agent_availability", "agent", "unknown", "agent_observation_unavailable", true)
		return
	}
	defer nc.Close()
	r.add("nats_connection", "coordinator", "pass", "coordinator_connection_established", true)
	var mu sync.Mutex
	aclDenied, callbackOverflow := false, false
	nc.SetErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, e error) {
		if e != nil && strings.Contains(strings.ToLower(e.Error()), "permission") {
			mu.Lock()
			aclDenied = true
			mu.Unlock()
		}
	})
	hbCh := make(chan protocol.AgentHeartbeat, 512)
	replyCh := make(chan probeMessage, 1024)
	hbSub, e := nc.Subscribe(protocol.SubjectAgentHeartbeat, func(m *nats.Msg) {
		var h protocol.AgentHeartbeat
		if len(m.Data) > 65536 || json.Unmarshal(m.Data, &h) != nil {
			return
		}
		select {
		case hbCh <- h:
		default:
			mu.Lock()
			callbackOverflow = true
			mu.Unlock()
		}
	})
	if e != nil {
		r.add("agent_availability", "agent", "unknown", "heartbeat_subscription_unavailable", true)
		return
	}
	defer hbSub.Unsubscribe()
	for _, subject := range []string{protocol.SubjectChunkResults, taskack.Subject} {
		sub, e := nc.Subscribe(subject, func(m *nats.Msg) {
			var discriminator struct {
				Kind string `json:"kind"`
			}
			if len(m.Data) > 65536 || json.Unmarshal(m.Data, &discriminator) != nil || discriminator.Kind != "preflight-response-v1" {
				return
			}
			copyData := append([]byte(nil), m.Data...)
			select {
			case replyCh <- probeMessage{m.Subject, copyData}:
			default:
				mu.Lock()
				callbackOverflow = true
				mu.Unlock()
			}
		})
		if e != nil {
			r.add("agent_routes", "agent", "unknown", "response_subscription_unavailable", true)
			return
		}
		defer sub.Unsubscribe()
	}
	if nc.FlushTimeout(time.Second) != nil {
		r.add("agent_availability", "agent", "unknown", "broker_flush_unavailable", true)
		return
	}
	duration := o.ObserveTimeout
	if duration <= 0 {
		duration = 3 * time.Second
	}
	if duration > 30*time.Second {
		duration = 30 * time.Second
	}
	ttl := o.HeartbeatTTL
	if ttl <= 0 {
		ttl = 5 * time.Second
	}
	if ttl > time.Minute {
		ttl = time.Minute
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	agents := map[string]*observedAgent{}
	seenHeartbeats := map[string]bool{}
	acceptResponse := func(m probeMessage) {
		var v ProbeResponse
		if decodeStrict(m.data, &v) != nil {
			return
		}
		a := agents[v.AgentID]
		if a == nil || a.request == nil || !a.authenticated || !a.compatible {
			return
		}
		if m.subject != protocol.SubjectChunkResults && m.subject != taskack.Subject {
			return
		}
		key := a.key
		if key != nil {
			if v.AgentKeyID != a.heartbeat.AgentKeyID {
				return
			}
			var err error
			key, err = o.Security.AgentKeys.PublicKey(v.AgentID, v.AgentKeyID, time.Now())
			if err != nil {
				a.reason = "agent_current_identity_failed"
				return
			}
		}
		if verifyResponse(v, *a.request, m.subject, key, o.HeartbeatKeys[v.AgentID], time.Now()) != nil {
			return
		}
		a.routes[m.subject] = true
		if a.routes[protocol.SubjectChunkResults] && a.routes[taskack.Subject] {
			a.reason = "authenticated_targeted_routes_verified"
		}
	}
	for observing := true; observing; {
		select {
		case <-ctx.Done():
			observing = false
		case <-timer.C:
			observing = false
		case h := <-hbCh:
			now := time.Now().UTC()
			if !safeAgentID(h.AgentID) || h.Timestamp.IsZero() || h.Timestamp.Before(now.Add(-ttl)) || h.Timestamp.After(now.Add(time.Second)) {
				continue
			}
			if len(agents) >= 512 && agents[h.AgentID] == nil {
				mu.Lock()
				callbackOverflow = true
				mu.Unlock()
				continue
			}
			pub, authenticated := heartbeatAuth(o, p, h, now)
			if authenticated && p.Version == batch.SecureVersion && runtime.ValidateHeartbeat(h, now) != nil {
				authenticated = false
			}
			a := agents[h.AgentID]
			if a == nil {
				a = &observedAgent{routes: map[string]bool{}}
				agents[h.AgentID] = a
			}
			if !authenticated {
				if !a.authenticated {
					a.reason = "heartbeat_authentication_failed"
					a.heartbeat = h
				}
				continue
			}
			replayKey := h.AgentID + "\x00" + h.AgentKeyID + "\x00" + h.RequestID + "\x00" + h.Timestamp.Format(time.RFC3339Nano)
			if seenHeartbeats[replayKey] {
				continue
			}
			if len(seenHeartbeats) >= 4096 {
				mu.Lock()
				callbackOverflow = true
				mu.Unlock()
				continue
			}
			seenHeartbeats[replayKey] = true
			// Older signed heartbeats cannot replace a more recent capacity view.
			if a.authenticated && !h.Timestamp.After(a.heartbeat.Timestamp) {
				continue
			}
			// Route proofs belong to the challenged identity and worker mode.
			// A fresh heartbeat changing either must obtain a fresh challenge.
			if a.authenticated && (h.AgentKeyID != a.heartbeat.AgentKeyID ||
				hasCapability(h, ProvenanceV2Capability) != hasCapability(a.heartbeat, ProvenanceV2Capability) ||
				hasCapability(h, EvidenceV0Capability) != hasCapability(a.heartbeat, EvidenceV0Capability)) {
				a.request = nil
				a.routes = map[string]bool{}
			}
			a.heartbeat = h
			a.key = pub
			a.authenticated = true
			a.compatible, a.reason = heartbeatCompatibility(o, p, h, largest)
			a.available = a.compatible && h.Status == "ready" && h.InFlight < h.Capacity && h.AvailableSlots > 0
			if !a.compatible || a.request != nil {
				continue
			}
			if !hasCapability(h, ProbeCapability) {
				a.reason = "routing_probe_not_advertised"
				continue
			}
			var coordinatorID, keyID string
			var signing ed25519.PrivateKey
			if p.Security != nil {
				coordinatorID, keyID = p.Security.CoordinatorID, p.Security.CoordinatorKeyID
				signing = o.Security.CoordinatorSigningKey
			}
			heartbeatKey := o.HeartbeatKeys[h.AgentID]
			if len(signing) != ed25519.PrivateKeySize && len(heartbeatKey) == 0 {
				a.reason = "routing_probe_authentication_unconfigured"
				continue
			}
			q, e := newProbe(p.BatchID, p.Digest(), h.AgentID, coordinatorID, keyID, signing, heartbeatKey)
			if e != nil {
				a.reason = "routing_probe_unavailable"
				continue
			}
			data, e := json.Marshal(q)
			if e != nil || nc.Publish(q.Route, data) != nil {
				a.reason = "routing_probe_publish_unavailable"
				continue
			}
			a.request = &q
			a.reason = "routing_probe_pending"
		case m := <-replyCh:
			acceptResponse(m)
		}
	}
	_ = nc.FlushTimeout(time.Second)
	done := make(chan struct{})
	barrierComplete := false
	if nc.Barrier(func() { close(done) }) == nil {
		select {
		case <-done:
			barrierComplete = true
		case <-time.After(time.Second):
		}
	}
	for draining := true; draining; {
		select {
		case m := <-replyCh:
			acceptResponse(m)
		default:
			draining = false
		}
	}
	if !barrierComplete || len(hbCh) > 0 {
		mu.Lock()
		callbackOverflow = true
		mu.Unlock()
	}
	ids := make([]string, 0, len(agents))
	for id := range agents {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	available, compatible, authenticated, unconfirmed := 0, 0, 0, 0
	routesComplete := true
	now := time.Now().UTC()
	for _, id := range ids {
		a := agents[id]
		if a.authenticated {
			_, ok := heartbeatAuth(o, p, a.heartbeat, now)
			if !ok {
				a.authenticated = false
				a.available = false
				a.reason = "agent_current_identity_failed"
			}
		}
		fresh := !a.heartbeat.Timestamp.Before(now.Add(-ttl)) && !a.heartbeat.Timestamp.After(now.Add(time.Second))
		if !fresh {
			a.available = false
			a.reason = "heartbeat_stale"
		}
		if a.authenticated && fresh {
			authenticated++
			if a.reason == "agent_evidence_mode_unconfirmed" {
				unconfirmed++
			}
			if a.compatible {
				compatible++
				if a.available {
					available++
				}
			}
		}
		routeStatus := "unknown"
		if a.authenticated && a.compatible && fresh && a.routes[protocol.SubjectChunkResults] && a.routes[taskack.Subject] {
			routeStatus = "pass"
		}
		if a.authenticated && a.compatible && fresh && routeStatus != "pass" {
			routesComplete = false
		}
		r.Agents = append(r.Agents, Agent{ID: id, Authenticated: a.authenticated && fresh, Compatible: a.compatible, RouteStatus: routeStatus, Reason: a.reason})
	}
	if available > 0 {
		r.add("agent_availability", "agent", "pass", "fresh_authenticated_agent_available", true)
	} else if authenticated > 0 && compatible == 0 && unconfirmed == 0 {
		r.add("agent_availability", "agent", "fail", "no_compatible_authenticated_agent", true)
	} else {
		r.add("agent_availability", "agent", "unknown", "no_available_authenticated_agent", true)
	}
	if authenticated > compatible+unconfirmed {
		r.add("agent_compatibility", "agent", "fail", "observed_authenticated_agent_incompatible", true)
	} else if unconfirmed > 0 {
		r.add("agent_compatibility", "agent", "unknown", "agent_evidence_mode_unconfirmed", true)
	} else if compatible > 0 {
		r.add("agent_compatibility", "agent", "pass", "observed_authenticated_agents_compatible", true)
	} else {
		r.add("agent_compatibility", "agent", "unknown", "agent_compatibility_unconfirmed", true)
	}
	mu.Lock()
	denied, overflow := aclDenied, callbackOverflow
	mu.Unlock()
	if denied {
		r.add("agent_routes", "agent", "fail", "broker_acl_denied", true)
	} else if overflow {
		r.add("agent_routes", "agent", "unknown", "observation_incomplete", true)
	} else if compatible > 0 && routesComplete {
		r.add("agent_routes", "agent", "pass", "all_observed_fresh_compatible_targeted_routes_verified", true)
	} else {
		r.add("agent_routes", "agent", "unknown", "agent_route_permissions_unconfirmed", true)
	}
	if ctx.Err() != nil {
		r.add("preflight_context", "coordinator", "unknown", "cancelled", true)
	}
}
