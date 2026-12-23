package scheduler

import (
	"bytes"
	"encoding/json"
	"github.com/capstone/secure-transfer/internal/protocol"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCheckpointManifestDigestAndExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checkpoint.json")
	state := NewState(1)
	meta := CheckpointMetadata{ManifestDigest: "manifest-a", Lifecycle: "active", ExpiresAt: time.Now().Add(time.Hour)}
	if err := SaveCheckpointWithMetadata(path, "file", "session", state, meta); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCheckpointWithMetadata(path, "file", "session", CheckpointMetadata{ManifestDigest: "manifest-b"}); err == nil {
		t.Fatal("manifest substitution accepted")
	}
	meta.ExpiresAt = time.Now().Add(-time.Second)
	if err := SaveCheckpointWithMetadata(path, "file", "session", state, meta); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCheckpointWithMetadata(path, "file", "session", CheckpointMetadata{ManifestDigest: "manifest-a"}); err == nil {
		t.Fatal("expired checkpoint accepted")
	}
}

func TestCheckpointResumeReleasesCapacityOneLeaseWithoutChangingHistory(t *testing.T) {
	for _, authenticated := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "authenticated"}[authenticated], func(t *testing.T) {
			now := time.Now().UTC()
			s := NewStateWithOptions(2, 4, time.Minute)
			h := protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "capacity-one", Status: "ready", Capacity: 1, MaxConcurrency: 1, InFlight: 0, AvailableSlots: 1, MaxChunkBytes: 1024}
			s.RegisterHeartbeat(h, now)
			s.MarkPublishedTo(0, h.AgentID, now)
			s.Chunks[0].AssignedDomain = "rack-active"
			s.Chunks[0].PlacementGroup = "replica-set:0"
			s.Chunks[1].State = StateCompleted
			s.Chunks[1].ReceiptVerified = true
			s.Chunks[1].AssignedAgent = h.AgentID
			s.Chunks[1].AssignedDomain = "rack-completed"
			stats := s.Agents[h.AgentID]
			stats.Completed = 7
			stats.SecurityObservations = 2
			stats.SecurityTrust = .95
			stats.OperationalObservations = 3
			stats.OperationalReliability = .9
			stats.SecurityEvidence = []EvidenceRecord{{ID: "preserved-security", Timestamp: now, Class: EvidenceSecurity, Reason: "hash_mismatch", Severity: .2, Authenticated: true}}
			stats.EWMALatencyMS = 123
			stats.EWMAThroughput = 456
			stats.ForecastObservations = 9
			before := *stats
			before.ActiveAssignments = 0
			want, _ := json.Marshal(before)
			path := filepath.Join(t.TempDir(), "checkpoint.json")
			meta := CheckpointMetadata{ManifestDigest: "manifest", Lifecycle: "active", ExpiresAt: now.Add(time.Hour)}
			if authenticated {
				meta.AuthKey = []byte("checkpoint-test-key")
			}
			if err := SaveCheckpointWithMetadata(path, "file", "session", s, meta); err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadCheckpointWithMetadata(path, "file", "session", meta)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := json.Marshal(loaded.Agents[h.AgentID])
			if !bytes.Equal(got, want) {
				t.Fatalf("restoring lease changed Agent history: got=%s want=%s", got, want)
			}
			chunk := loaded.Chunks[0]
			if chunk.State != StatePending || chunk.AssignedAgent != "" || chunk.AssignedDomain != "" || !chunk.LeaseDeadline.IsZero() || chunk.Attempt != 1 || chunk.PlacementGroup != "replica-set:0" {
				t.Fatalf("obsolete lease/placement reservation retained: %+v", chunk)
			}
			if loaded.Chunks[1].AssignedDomain != "rack-completed" || loaded.Chunks[1].State != StateCompleted {
				t.Fatal("completed placement history was reset")
			}
			loaded.RegisterHeartbeat(h, now.Add(time.Millisecond))
			agent, reason, ok := loaded.SelectAgentForChunk(0, 1024, now.Add(2*time.Millisecond), time.Second)
			if !ok || agent != h.AgentID {
				t.Fatalf("capacity-one Agent remained blocked after fresh heartbeat: agent=%q reason=%q", agent, reason)
			}
			if attempt, ok := loaded.MarkPublishedTo(0, agent, now.Add(2*time.Millisecond)); !ok || attempt != 2 || loaded.Agents[agent].ActiveAssignments != 1 {
				t.Fatal("resumed assignment did not acquire exactly one new lease")
			}
		})
	}
}

func TestBatchSecurityCheckpointReleasesBudgetsAndPreservesSharedQuarantine(t *testing.T) {
	now := time.Now().UTC()
	global := NewStateWithOptions(0, 3, time.Second)
	if err := global.SetPolicy(PolicyDualTrustAdaptive); err != nil {
		t.Fatal(err)
	}
	stats := global.agentStats("quarantined")
	stats.ActiveAssignments = 5
	stats.Assigned = 12
	stats.Completed = 3
	stats.SecurityFailures = 4
	stats.TransportFailures = 2
	stats.SecurityObservations = 4
	stats.OperationalObservations = 2
	stats.SecurityTrust = .2
	stats.OperationalReliability = .7
	stats.ReliabilityPenalty = 6
	stats.Quarantined = true
	stats.QuarantinedUntil = now.Add(time.Hour)
	stats.AgentState = AgentQuarantined
	stats.StateSince = now
	stats.Revoked = true
	stats.RevokedAt = now.Add(-time.Minute)
	stats.OperationalCooldownUntil = now.Add(time.Minute)
	stats.Transitions = []StateTransition{{Timestamp: now, From: AgentHealthy, To: AgentQuarantined, Reason: "authenticated_integrity"}}
	stats.SecurityEvidence = []EvidenceRecord{{ID: "retained", Timestamp: now, Class: EvidenceSecurity, Reason: "hash_mismatch", Severity: 1, Authenticated: true}}
	stats.EWMAThroughput = 33
	stats.EWMALatencyMS = 55
	stats.ForecastObservations = 7
	before := *stats
	before.ActiveAssignments = 0
	want, _ := json.Marshal(before)
	meta := CheckpointMetadata{ManifestDigest: "batch-plan", AuthKey: []byte("batch-checkpoint-key"), ExpiresAt: now.Add(time.Hour)}
	path := filepath.Join(t.TempDir(), "security.checkpoint.json")
	if err := SaveCheckpointWithMetadata(path, "batch-file", "batch-session", global, meta); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadCheckpointWithMetadata(path, "batch-file", "batch-session", meta)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(loaded.Agents["quarantined"])
	if !bytes.Equal(got, want) {
		t.Fatalf("global security history changed on resume: got=%s want=%s", got, want)
	}
	for _, file := range []*State{NewState(1), NewState(1)} {
		file.Agents = loaded.Agents
		file.RegisterHeartbeat(protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "quarantined", Capacity: 1, AvailableSlots: 1}, now)
		if _, _, ok := file.SelectAgent(0, now, time.Second); ok {
			t.Fatal("shared resumed security restriction lost in another file")
		}
		if file.Agents["quarantined"].ActiveAssignments != 0 || !file.Agents["quarantined"].Revoked || !file.Agents["quarantined"].Quarantined {
			t.Fatal("batch shared gate or released budget was lost")
		}
	}
}

func TestAuthenticatedCheckpointRejectsTamperingAndLegacyDowngrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checkpoint.json")
	key := []byte("trusted-checkpoint-key")
	state := NewState(1)
	state.Agents["honest"] = &AgentStats{Registered: true, SecurityTrust: 1}
	meta := CheckpointMetadata{ManifestDigest: "digest", AuthKey: key}
	if err := SaveCheckpointWithMetadata(path, "file", "session", state, meta); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCheckpointMAC(data, key); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCheckpointWithMetadata(path, "file", "session", meta); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCheckpointWithMetadata(path, "file", "session", CheckpointMetadata{ManifestDigest: "digest", AuthKey: []byte("wrong")}); err == nil {
		t.Fatal("wrong key accepted")
	}
	tampered := bytes.Replace(data, []byte(`"SecurityTrust": 1`), []byte(`"SecurityTrust": 0`), 1)
	if bytes.Equal(tampered, data) {
		t.Fatal("test did not modify checkpoint")
	}
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCheckpointWithMetadata(path, "file", "session", meta); err == nil {
		t.Fatal("tampered trust accepted")
	}
	if err := SaveCheckpoint(path, "file", "session", state); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCheckpointWithMetadata(path, "file", "session", meta); err == nil {
		t.Fatal("unsigned legacy checkpoint accepted for authenticated resume")
	}
}

func TestCheckpointResumesInProgressChunkAsPending(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checkpoint.json")
	state := NewStateWithOptions(2, 4, 3*time.Second)
	state.MarkPublishedTo(0, "agent-a", time.Now())
	state.Chunks[1].State = StateCompleted
	if err := SaveCheckpoint(path, "file", "session", state); err != nil {
		t.Fatal(err)
	}
	// Exercise atomic replacement, including Windows destination semantics.
	if err := SaveCheckpoint(path, "file", "session", state); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadCheckpoint(path, "file", "session")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Chunks[0].State != StatePending || loaded.Chunks[0].AssignedAgent != "" {
		t.Fatalf("in-progress chunk not safely requeued: %+v", loaded.Chunks[0])
	}
	if loaded.Chunks[0].Attempt != 1 || loaded.Chunks[1].State != StateCompleted {
		t.Fatalf("checkpoint state was not preserved: %+v", loaded.Chunks)
	}
}

func TestCheckpointRejectsDifferentSession(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checkpoint.json")
	if err := SaveCheckpoint(path, "file", "session", NewState(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCheckpoint(path, "file", "other"); err == nil {
		t.Fatal("expected session mismatch")
	}
}
