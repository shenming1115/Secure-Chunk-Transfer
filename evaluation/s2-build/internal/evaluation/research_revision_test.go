package evaluation

import (
	"github.com/capstone/secure-transfer/internal/metrics"
	"path/filepath"
	"testing"
	"time"
)

func TestOperationalDeprioritizationIsNotSecurityDetection(t *testing.T) {
	s := testScenario()
	now := time.Now()
	events := []rawEvent{{metrics.Event{Timestamp: now, Type: "agent_state_transition", AgentID: "normal-agent", Status: "deprioritized", Reason: "operational_evidence:timeout"}, 1}, {metrics.Event{Timestamp: now.Add(time.Second), Type: "agent_state_transition", AgentID: "evil-agent", Status: "deprioritized", Reason: "security_evidence:hash_mismatch"}, 2}}
	out := deriveMetrics(s, events, metrics.EventAnalysis{})
	assertValue(t, out["suspicious_agent_false_positive_rate"], 0)
	assertValue(t, out["suspicious_agent_precision"], 1)
	assertValue(t, out["suspicious_agent_recall"], 1)
	events[0].Event.Reason = "security_evidence:hash_mismatch"
	out = deriveMetrics(s, events, metrics.EventAnalysis{})
	assertValue(t, out["suspicious_agent_false_positive_rate"], 1)
}

func TestFixedBaselineAndMetricVersionIsolation(t *testing.T) {
	s := testScenario()
	s.Modes = []string{"verification-driven-fixed"}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if s.RuntimePlan("").Runs[0].SchedulerMode != "verification-driven-fixed" {
		t.Fatal("wrong policy")
	}
	a := ResultBundle{ScenarioFamily: "x", ConfigurationDigest: "x"}
	b := a
	b.MetricDefinitionVersion = "security-evidence-v2"
	if Compatible(a, b) {
		t.Fatal("historical metrics mixed")
	}
}

func TestAuditPresenceDoesNotProveAuthentication(t *testing.T) {
	root := t.TempDir()
	key := []byte("test-key")
	recorder, err := metrics.NewRecorderWithKey(filepath.Join(root, "raw", "events.jsonl"), key)
	if err != nil {
		t.Fatal(err)
	}
	if err = recorder.Emit(metrics.Event{Type: "final", Status: "verified"}); err != nil {
		t.Fatal(err)
	}
	recorder.Close()
	_, problems := AuthenticateBundle(filepath.Join(root, "result-bundle.json"), []byte("wrong-key"))
	found := false
	for _, p := range problems {
		if p == "audit MAC authentication failed" {
			found = true
		}
	}
	if !found {
		t.Fatal("wrong audit key was not rejected")
	}
}

func TestUnquarantinedFaultIsRightCensored(t *testing.T) {
	s := testScenario()
	now := time.Now()
	events := []rawEvent{{Event: metrics.Event{Timestamp: now, Type: "result", Status: "rejected", AgentID: "evil-agent", Reason: "hash_mismatch"}, Line: 1}}
	out := deriveMetrics(s, events, metrics.EventAnalysis{})
	assertValue(t, out["security_fault_agents_observed"], 1)
	assertValue(t, out["security_fault_agents_not_quarantined"], 1)
	if out["fault_to_quarantine_time"].Applicability != "not_applicable" {
		t.Fatal("an unquarantined fault must not become a zero latency")
	}
}

func TestCryptoTimingRequiresCompleteReceiverMeasurement(t *testing.T) {
	s := testScenario()
	event := metrics.Event{Timestamp: time.Now(), Type: "final", Status: "verified", Metrics: map[string]any{"receiver_crypto_timing_complete": true, "receiver_crypto_timing_scope": "v2_chunk_payload_blake3_chunk_hmac_final_blake3_excludes_io", "receiver_chunk_hash_nanoseconds": float64(2e6), "receiver_chunk_auth_nanoseconds": float64(1e6), "receiver_final_hash_nanoseconds": float64(3e6)}}
	out := deriveMetrics(s, []rawEvent{{Event: event, Line: 1}}, metrics.EventAnalysis{})
	assertValue(t, out["cryptographic_verification_time"], 6)
	event.Metrics["receiver_crypto_timing_complete"] = false
	out = deriveMetrics(s, []rawEvent{{Event: event, Line: 1}}, metrics.EventAnalysis{})
	if out["cryptographic_verification_time"].Applicability != "not_applicable" {
		t.Fatal("incomplete timing should remain unavailable")
	}
}
