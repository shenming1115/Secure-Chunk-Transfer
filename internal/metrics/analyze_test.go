package metrics

import (
	"strings"
	"testing"
)

func TestAnalyzeJSONLCalculatesRecoveryAndRetransmission(t *testing.T) {
	input := strings.Join([]string{
		`{"timestamp":"2026-01-01T00:00:00Z","type":"assignment","session_id":"s","attempt":1,"agent_id":"bad","bytes":100}`,
		`{"timestamp":"2026-01-01T00:00:01Z","type":"result","session_id":"s","attempt":1,"agent_id":"bad","status":"rejected","bytes":100}`,
		`{"timestamp":"2026-01-01T00:00:02Z","type":"assignment","session_id":"s","attempt":2,"agent_id":"good","bytes":100}`,
		`{"timestamp":"2026-01-01T00:00:03Z","type":"result","session_id":"s","attempt":2,"agent_id":"good","status":"completed","duration_ms":900,"bytes":100}`,
		`{"timestamp":"2026-01-01T00:00:04Z","type":"final","session_id":"s","status":"verified","bytes":100}`,
	}, "\n")
	got, err := AnalyzeJSONL(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if got.VerificationFailures != 1 || got.ReassignmentSuccesses != 1 || got.RetransmittedBytes != 100 || got.RetransmissionRatio != 1 || got.AssignmentFairness != 1 || !got.FinalVerified {
		t.Fatalf("unexpected analysis: %+v", got)
	}
	if got.DetectionLatencyMS.Median != 1000 || got.RecoveryLatencyMS.Median != 2000 {
		t.Fatalf("unexpected latency distributions: %+v %+v", got.DetectionLatencyMS, got.RecoveryLatencyMS)
	}
}

func TestAnalyzeJSONLClassifiesQuarantineAgainstGroundTruth(t *testing.T) {
	input := strings.Join([]string{
		`{"timestamp":"2026-01-01T00:00:00Z","type":"assignment","agent_id":"malicious","ground_truth":"persistent-malicious"}`,
		`{"timestamp":"2026-01-01T00:00:01Z","type":"agent_state_transition","agent_id":"malicious","status":"quarantined","reason":"adaptive security evidence threshold reached","ground_truth":"persistent-malicious"}`,
		`{"timestamp":"2026-01-01T00:00:00Z","type":"assignment","agent_id":"honest","ground_truth":"honest"}`,
	}, "\n")
	got, err := AnalyzeJSONL(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if got.Classification.TruePositive != 1 || got.Classification.TrueNegative != 1 || got.Classification.F1 != 1 {
		t.Fatalf("unexpected classification: %+v", got.Classification)
	}
}

func TestCanonicalRetryMetricsAreBackwardCompatible(t *testing.T) {
	input := strings.Join([]string{
		`{"timestamp":"2026-01-01T00:00:00Z","type":"assignment","session_id":"s","chunk_index":0,"attempt":1,"agent_id":"a"}`,
		`{"timestamp":"2026-01-01T00:00:01Z","type":"assignment","session_id":"s","chunk_index":1,"attempt":1,"agent_id":"b"}`,
		`{"timestamp":"2026-01-01T00:00:02Z","type":"assignment","session_id":"s","chunk_index":0,"attempt":2,"agent_id":"b"}`,
		`{"timestamp":"2026-01-01T00:00:03Z","type":"assignment","session_id":"s","chunk_index":0,"attempt":3,"agent_id":"a"}`,
		`{"timestamp":"2026-01-01T00:00:04Z","type":"result","session_id":"s","chunk_index":0,"attempt":1,"agent_id":"a","status":"ignored","reason":"stale result ignored"}`,
		`{"timestamp":"2026-01-01T00:00:05Z","type":"final","session_id":"s","status":"verified"}`,
	}, "\n")
	got, err := AnalyzeJSONL(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if got.OriginalAssignments != 2 || got.RetryAttempts != 2 || got.UniqueChunksRetried != 1 {
		t.Fatalf("canonical retry counts: %+v", got)
	}
	if got.RetryAmplificationRatio != 1 || got.RetryDuplicationRatio != 2 || got.LateResultsRejected != 1 {
		t.Fatalf("canonical retry ratios: %+v", got)
	}
}

func TestCanonicalRetryMetricsUseFinalCountersWhenPresent(t *testing.T) {
	input := strings.Join([]string{
		`{"timestamp":"2026-01-01T00:00:00Z","type":"assignment","session_id":"s","chunk_index":0,"attempt":1,"agent_id":"a"}`,
		`{"timestamp":"2026-01-01T00:00:01Z","type":"final","session_id":"s","status":"verified","metrics":{"original_assignments":4,"retry_attempts":3,"unique_chunks_retried":2,"duplicate_retry_attempts_prevented":1,"cooldown_activations":2,"correlated_degradation_detections":1,"late_results_received":1,"late_results_accepted":0,"late_results_rejected":1,"agent_eligibility_recoveries":2}}`,
	}, "\n")
	got, err := AnalyzeJSONL(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if got.OriginalAssignments != 4 || got.RetryAttempts != 3 || got.UniqueChunksRetried != 2 || got.DuplicateRetriesPrevented != 1 || got.CooldownActivations != 2 || got.AgentEligibilityRecoveries != 2 {
		t.Fatalf("final counters not applied: %+v", got)
	}
	if got.RetryAmplificationRatio != 0.75 || got.RetryDuplicationRatio != 1.5 {
		t.Fatalf("canonical ratios: %+v", got)
	}
}
