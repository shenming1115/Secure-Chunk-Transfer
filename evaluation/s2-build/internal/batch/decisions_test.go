package batch

import (
	"errors"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/qos"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

func TestDecisionFeedbackSeparatesAuthenticatedOperationalFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result protocol.ChunkResult
		apply  error
		auth   bool
		want   qos.FailureKind
	}{
		{"authenticated accepted", protocol.ChunkResult{Status: protocol.ResultCompleted}, nil, true, ""},
		{"duplicate completed", protocol.ChunkResult{Status: protocol.ResultCompleted}, scheduler.ErrDuplicateResult, true, qos.FailureSecurity},
		{"legacy receipt completed", protocol.ChunkResult{Status: protocol.ResultCompleted}, nil, false, ""},
		{"accepted not terminal", protocol.ChunkResult{Status: protocol.ResultAccepted}, nil, true, qos.FailureUnavailable},
		{"authenticated transport", protocol.ChunkResult{Status: protocol.ResultFailed, Error: "connection reset by peer"}, nil, true, qos.FailureTransport},
		{"unsigned transport", protocol.ChunkResult{Status: protocol.ResultFailed, Error: "connection reset by peer"}, nil, false, qos.FailureUnavailable},
		{"storage timeout", protocol.ChunkResult{Status: protocol.ResultFailed, ReceiverReason: string(protocol.RejectWriteFailed), Error: "timeout"}, nil, true, qos.FailureStorage},
		{"security rejection", protocol.ChunkResult{Status: protocol.ResultRejected, Error: "timeout"}, nil, true, qos.FailureSecurity},
		{"missing receipt", protocol.ChunkResult{Status: protocol.ResultFailed, Error: "timeout waiting for missing receipt"}, nil, true, qos.FailureUnavailable},
		{"tls configuration", protocol.ChunkResult{Status: protocol.ResultFailed, Error: "TLS certificate timeout"}, nil, true, qos.FailureUnavailable},
		{"result apply error", protocol.ChunkResult{Status: protocol.ResultFailed, Error: "timeout"}, errors.New("assignment mismatch"), true, qos.FailureSecurity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := networkFailureKind(tc.result, tc.apply, tc.auth); got != tc.want {
				t.Fatalf("got %s want %s", got, tc.want)
			}
		})
	}
}

func TestAcceptedCurrentPermitFeedsVerifiedNetworkMeasurementExactlyOnce(t *testing.T) {
	now := time.Now()
	ctl, e := qos.New(qos.Config{MaxInFlight: 2, MinInFlight: 1, AdaptiveNetwork: true})
	if e != nil {
		t.Fatal(e)
	}
	if e = ctl.Register(qos.TaskConfig{ID: "task", Priority: qos.PriorityNormal, Weight: 1, MaxInFlight: 2}); e != nil {
		t.Fatal(e)
	}
	if e = ctl.UpdateAgent(qos.AgentConfig{ID: "agent", Capacity: 2, Authenticated: true, Eligible: true, LastSeen: now, HeartbeatTTL: time.Minute}, now); e != nil {
		t.Fatal(e)
	}
	grants := ctl.Next(now, []qos.Candidate{{TaskID: "task", ChunkIndex: 0, Bytes: 1024}})
	if len(grants) == 0 {
		t.Fatal("expected actual admission")
	}
	permit := grants[0]
	if e = ctl.BindAgent(permit, "agent", now); e != nil {
		t.Fatal(e)
	}
	failure := networkFailureKind(protocol.ChunkResult{Status: protocol.ResultCompleted}, nil, true)
	sample := qos.Sample{Verified: true, AgentID: "agent", Duration: 20 * time.Millisecond, ObservedAt: now.Add(20 * time.Millisecond), Failure: failure}
	if !ctl.Complete(permit, sample) {
		t.Fatal("accepted current permit was not completed")
	}
	after := ctl.Snapshot().Network.Global.Measured
	if after.VerifiedSamples != 1 || after.VerifiedBytes != 1024 || after.ExcludedSamples != 0 {
		t.Fatalf("accepted receipt excluded or wrong representation denominator: %+v", after)
	}
	if ctl.Complete(permit, sample) {
		t.Fatal("duplicate permit accepted")
	}
	repeated := ctl.Snapshot().Network.Global.Measured
	if repeated != after {
		t.Fatal("duplicate sample changed measurement")
	}
	grants = ctl.Next(now.Add(30*time.Millisecond), []qos.Candidate{{TaskID: "task", ChunkIndex: 1, Bytes: 2048}})
	if len(grants) == 0 {
		t.Fatal("expected second admission")
	}
	unverified := grants[0]
	if e = ctl.BindAgent(unverified, "agent", now.Add(30*time.Millisecond)); e != nil {
		t.Fatal(e)
	}
	sample.Verified = false
	sample.ObservedAt = now.Add(50 * time.Millisecond)
	if !ctl.Complete(unverified, sample) {
		t.Fatal("unverified permit could not be released")
	}
	final := ctl.Snapshot().Network.Global.Measured
	if final.VerifiedBytes != 1024 || final.VerifiedSamples != 1 || final.ExcludedSamples != 1 {
		t.Fatalf("unverified result received credit: %+v", final)
	}
}

func TestLegacyAuthenticatedHeartbeatSurvivesUnsignedVerifiedCompletion(t *testing.T) {
	now := time.Now()
	key := []byte("independent-agent-heartbeat-key-123456")
	keys := map[string][]byte{"agent": key}
	seen := map[string]time.Time{}
	h := protocol.AgentHeartbeat{AgentID: "agent", Timestamp: now, Capacity: 2, AvailableSlots: 2}
	h.Signature = transfercrypto.SignHeartbeat(key, h)
	if !acceptHeartbeat(h, keys, true, time.Minute, seen, now) {
		t.Fatal("real HMAC heartbeat rejected")
	}
	hbAt, authenticated := acceptedCapacityHeartbeat("agent", false, false, true, keys, seen)
	if !authenticated || hbAt != now {
		t.Fatal("verified heartbeat lost capacity authorization")
	}
	ctl, e := qos.New(qos.Config{MaxInFlight: 2, MinInFlight: 1, AdaptiveNetwork: true})
	if e != nil {
		t.Fatal(e)
	}
	if e = ctl.Register(qos.TaskConfig{ID: "task", Priority: qos.PriorityNormal, Weight: 1, MaxInFlight: 2}); e != nil {
		t.Fatal(e)
	}
	config := qos.AgentConfig{ID: "agent", Capacity: 2, Authenticated: authenticated, Eligible: true, LastSeen: hbAt, HeartbeatTTL: time.Minute}
	if e = ctl.UpdateAgent(config, now); e != nil {
		t.Fatal(e)
	}
	grants := ctl.Next(now, []qos.Candidate{{TaskID: "task", ChunkIndex: 0, Bytes: 1024}})
	if len(grants) != 1 {
		t.Fatal("expected actual grant")
	}
	if e = ctl.BindAgent(grants[0], "agent", now); e != nil {
		t.Fatal(e)
	}
	// Result ingestion has no Agent signature in this supported legacy branch;
	// the caller independently verifies the current Receiver receipt.
	failure := networkFailureKind(protocol.ChunkResult{Status: protocol.ResultCompleted}, nil, false)
	if e = ctl.UpdateAgent(config, now.Add(20*time.Millisecond)); e != nil {
		t.Fatal(e)
	}
	if !ctl.Complete(grants[0], qos.Sample{Verified: true, AgentID: "agent", Duration: 20 * time.Millisecond, ObservedAt: now.Add(20 * time.Millisecond), Failure: failure}) {
		t.Fatal("current verified completion rejected")
	}
	s := ctl.Snapshot().Network
	if s.Global.Measured.VerifiedSamples != 1 || s.Global.Measured.VerifiedBytes != 1024 || s.Agents["agent"].Measured.VerifiedSamples != 1 {
		t.Fatal("authenticated legacy completion excluded")
	}
	if reason := ctl.AgentAdmission("agent", now.Add(25*time.Millisecond)); reason != "" {
		t.Fatal("heartbeat eligibility wiped", reason)
	}
	if networkFailureKind(protocol.ChunkResult{Status: protocol.ResultFailed, Error: "connection reset by peer"}, nil, false) != qos.FailureUnavailable {
		t.Fatal("unsigned operational failure became attributed loss")
	}
	if _, ok := acceptedCapacityHeartbeat("agent", false, false, true, keys, map[string]time.Time{}); ok {
		t.Fatal("missing accepted heartbeat upgraded")
	}
}
func TestProbeFramesAndKnownModeMismatchDoNotBecomeDataFeedback(t *testing.T) {
	if !isPreflightResponse([]byte(`{"kind":"preflight-response-v1","version":1}`)) || isPreflightResponse([]byte(`{"status":"completed"}`)) || isPreflightResponse([]byte(`invalid`)) {
		t.Fatal("probe frame boundary")
	}
	if compatibleEvidenceMode([]string{"evidence-provenance-v2"}, false) || compatibleEvidenceMode([]string{"task-evidence-protocol-v0"}, true) {
		t.Fatal("known opposite evidence mode admitted")
	}
	if !compatibleEvidenceMode(nil, false) || !compatibleEvidenceMode(nil, true) {
		t.Fatal("older unknown capability silently changed legacy admission")
	}
	if !compatibleEvidenceMode([]string{"evidence-provenance-v2"}, true) || !compatibleEvidenceMode([]string{"task-evidence-protocol-v0"}, false) {
		t.Fatal("matching evidence mode rejected")
	}
}
