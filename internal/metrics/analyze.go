package metrics

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

type GroundTruth map[string]string

type ClassificationMetrics struct {
	TruePositive      int          `json:"true_positive"`
	TrueNegative      int          `json:"true_negative"`
	FalsePositive     int          `json:"false_positive"`
	FalseNegative     int          `json:"false_negative"`
	Precision         float64      `json:"precision"`
	Recall            float64      `json:"recall"`
	F1                float64      `json:"f1"`
	FalsePositiveRate float64      `json:"false_positive_rate"`
	FalseNegativeRate float64      `json:"false_negative_rate"`
	DetectionLatency  Distribution `json:"detection_latency_ms"`
	QuarantineLatency Distribution `json:"quarantine_latency_ms"`
	Definition        string       `json:"identified_definition"`
}

type EventAnalysis struct {
	Events                          int                   `json:"events"`
	Assignments                     int                   `json:"assignments"`
	Results                         int                   `json:"results"`
	VerificationFailures            int                   `json:"verification_failures"`
	Quarantines                     int                   `json:"quarantines"`
	Timeouts                        int                   `json:"timeouts"`
	SchedulerWaits                  int                   `json:"scheduler_waits"`
	ReassignmentSuccesses           int                   `json:"reassignment_successes"`
	AssignmentFairness              float64               `json:"assignment_fairness"`
	AcceptedBytes                   int64                 `json:"accepted_bytes"`
	RetransmittedBytes              int64                 `json:"retransmitted_bytes"`
	RetransmissionRatio             float64               `json:"retransmission_ratio"`
	VerifiedThroughput              float64               `json:"verified_throughput_mbps"`
	RawThroughput                   float64               `json:"raw_throughput_mbps"`
	Goodput                         float64               `json:"goodput_mbps"`
	WastedMaliciousBytes            int64                 `json:"wasted_malicious_bytes"`
	UnnecessaryRetries              int                   `json:"unnecessary_retries"`
	OriginalAssignments             int                   `json:"original_assignments"`
	RetryAttempts                   int                   `json:"retry_attempts"`
	UniqueChunksRetried             int                   `json:"unique_chunks_retried"`
	DuplicateRetriesPrevented       int                   `json:"duplicate_retry_attempts_prevented"`
	CooldownActivations             int                   `json:"cooldown_activations"`
	CorrelatedDegradationDetections int                   `json:"correlated_degradation_detections"`
	LateResultsReceived             int                   `json:"late_results_received"`
	LateResultsAccepted             int                   `json:"late_results_accepted"`
	LateResultsRejected             int                   `json:"late_results_rejected"`
	AgentEligibilityRecoveries      int                   `json:"agent_eligibility_recoveries"`
	RetryAmplificationRatio         float64               `json:"retry_amplification_ratio"`
	RetryDuplicationRatio           float64               `json:"retry_duplication_ratio"`
	CanonicalMetricsSource          string                `json:"canonical_metrics_source"`
	SchedulerDecisionUS             Distribution          `json:"scheduler_decision_us"`
	AgentAssignments                map[string]int        `json:"agent_assignment_distribution"`
	JetStreamRedeliveries           int                   `json:"jetstream_redeliveries"`
	DeadLetters                     int                   `json:"dead_letters"`
	ChunkDurationMS                 Distribution          `json:"chunk_duration_ms"`
	DetectionLatencyMS              Distribution          `json:"detection_latency_ms"`
	RecoveryLatencyMS               Distribution          `json:"recovery_latency_ms"`
	FinalVerified                   bool                  `json:"final_verified"`
	Classification                  ClassificationMetrics `json:"classification"`
	EventChainValidated             bool                  `json:"event_chain_validated"`
	EventChainValid                 bool                  `json:"event_chain_valid"`
	EventChainErrors                int                   `json:"event_chain_errors"`
	AuditMACValidated               bool                  `json:"audit_mac_validated"`
	AuditMACValid                   bool                  `json:"audit_mac_valid"`
	AuditMACErrors                  int                   `json:"audit_mac_errors"`
}

func AnalyzeJSONL(r io.Reader) (EventAnalysis, error) {
	return analyzeJSONL(r, nil, nil)
}

func AnalyzeJSONLWithGroundTruth(r io.Reader, groundTruth GroundTruth) (EventAnalysis, error) {
	return analyzeJSONL(r, groundTruth, nil)
}

func AnalyzeJSONLWithAuditKey(r io.Reader, groundTruth GroundTruth, auditKey []byte) (EventAnalysis, error) {
	return analyzeJSONL(r, groundTruth, auditKey)
}

func analyzeJSONL(r io.Reader, groundTruth GroundTruth, auditKey []byte) (EventAnalysis, error) {
	var analysis EventAnalysis
	if groundTruth == nil {
		groundTruth = make(GroundTruth)
	}
	analysis.AgentAssignments = make(map[string]int)
	assignments := make(map[string]Event)
	retriedChunks := make(map[string]bool)
	finalCountersSeen := false
	firstRejection := make(map[string]Event)
	var chunkDurations, detectionLatencies, recoveryLatencies []float64
	var first, last time.Time
	var originalBytes int64
	assignmentCounts := make(map[string]float64)
	firstAgentEvent := make(map[string]time.Time)
	firstSecurityEvidence := make(map[string]time.Time)
	firstQuarantine := make(map[string]time.Time)
	identified := make(map[string]bool)
	var schedulerDecision []float64
	chainSeen := false
	chainValid := true
	chainErrors := 0
	macSeen := false
	macValid := true
	macErrors := 0
	macEvents := 0
	expectedPreviousHash := ""
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	for scanner.Scan() {
		var event Event
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			return EventAnalysis{}, fmt.Errorf("decode event %d: %w", analysis.Events+1, err)
		}
		if event.EventHash != "" || event.PreviousHash != "" {
			chainSeen = true
			if event.PreviousHash != expectedPreviousHash || event.EventHash != ComputeEventHash(event) {
				chainValid = false
				chainErrors++
			}
			expectedPreviousHash = event.EventHash
		} else if chainSeen {
			chainValid = false
			chainErrors++
		}
		if event.AuditMAC != "" {
			macSeen = true
			macEvents++
			if len(auditKey) == 0 || !VerifyEventMAC(event, auditKey) {
				macValid = false
				macErrors++
			}
		} else if macSeen || len(auditKey) > 0 {
			macValid = false
			macErrors++
		}
		analysis.Events++
		if first.IsZero() || event.Timestamp.Before(first) {
			first = event.Timestamp
		}
		if event.Timestamp.After(last) {
			last = event.Timestamp
		}
		chunkKey := fmt.Sprintf("%s/%d", event.SessionID, event.ChunkIndex)
		attemptKey := fmt.Sprintf("%s/%d", chunkKey, event.Attempt)
		if event.AgentID != "" {
			if event.GroundTruth != "" {
				groundTruth[event.AgentID] = event.GroundTruth
			}
			if _, ok := firstAgentEvent[event.AgentID]; !ok {
				firstAgentEvent[event.AgentID] = event.Timestamp
			}
		}
		switch event.Type {
		case "assignment":
			analysis.Assignments++
			assignmentCounts[event.AgentID]++
			analysis.AgentAssignments[event.AgentID]++
			assignments[attemptKey] = event
			if event.Attempt > 1 {
				analysis.RetryAttempts++
				retriedChunks[chunkKey] = true
				analysis.RetransmittedBytes += event.Bytes
				if !isMaliciousLabel(groundTruth[event.AgentID]) {
					analysis.UnnecessaryRetries++
				}
			} else {
				analysis.OriginalAssignments++
			}
			if value, ok := metricFloat(event.Metrics, "scheduler_decision_us"); ok {
				schedulerDecision = append(schedulerDecision, value)
			}
		case "result":
			analysis.Results++
			if event.Status == "ignored" && (strings.Contains(event.Reason, "stale result") || strings.Contains(event.Reason, "duplicate result")) {
				analysis.LateResultsReceived++
				analysis.LateResultsRejected++
			}
			if assignment, ok := assignments[attemptKey]; ok && !event.Timestamp.Before(assignment.Timestamp) {
				detectionLatencies = append(detectionLatencies, float64(event.Timestamp.Sub(assignment.Timestamp).Milliseconds()))
			}
			if event.Status == "rejected" {
				analysis.VerificationFailures++
				if _, ok := firstSecurityEvidence[event.AgentID]; !ok {
					firstSecurityEvidence[event.AgentID] = event.Timestamp
				}
				if isMaliciousLabel(groundTruth[event.AgentID]) {
					analysis.WastedMaliciousBytes += event.Bytes
				}
				if _, exists := firstRejection[chunkKey]; !exists {
					firstRejection[chunkKey] = event
				}
			}
			if event.Status == "completed" {
				analysis.AcceptedBytes += event.Bytes
				chunkDurations = append(chunkDurations, float64(event.DurationMS))
				if rejected, exists := firstRejection[chunkKey]; exists && !event.Timestamp.Before(rejected.Timestamp) {
					recoveryLatencies = append(recoveryLatencies, float64(event.Timestamp.Sub(rejected.Timestamp).Milliseconds()))
					if rejected.AgentID != "" && event.AgentID != rejected.AgentID {
						analysis.ReassignmentSuccesses++
					}
				}
			}
		case "quarantine":
			analysis.Quarantines++
			identified[event.AgentID] = true
			if _, ok := firstQuarantine[event.AgentID]; !ok {
				firstQuarantine[event.AgentID] = event.Timestamp
			}
		case "agent_state_transition":
			if event.Status == "quarantined" {
				identified[event.AgentID] = true
				if _, ok := firstQuarantine[event.AgentID]; !ok {
					firstQuarantine[event.AgentID] = event.Timestamp
				}
			}
			if event.Reason != "" && containsSecurityReason(event.Reason) {
				if _, ok := firstSecurityEvidence[event.AgentID]; !ok {
					firstSecurityEvidence[event.AgentID] = event.Timestamp
				}
			}
		case "timeout":
			analysis.Timeouts++
		case "scheduler_wait":
			analysis.SchedulerWaits++
		case "jetstream_redelivery":
			analysis.JetStreamRedeliveries++
		case "dead_letter":
			analysis.DeadLetters++
		case "final":
			analysis.FinalVerified = event.Status == "verified"
			originalBytes = event.Bytes
			if value, ok := metricInt(event.Metrics, "original_assignments"); ok {
				analysis.OriginalAssignments = value
				finalCountersSeen = true
			}
			if value, ok := metricInt(event.Metrics, "retry_attempts"); ok {
				analysis.RetryAttempts = value
			}
			if value, ok := metricInt(event.Metrics, "unique_chunks_retried"); ok {
				analysis.UniqueChunksRetried = value
			}
			if value, ok := metricInt(event.Metrics, "duplicate_retry_attempts_prevented"); ok {
				analysis.DuplicateRetriesPrevented = value
			}
			if value, ok := metricInt(event.Metrics, "cooldown_activations"); ok {
				analysis.CooldownActivations = value
			}
			if value, ok := metricInt(event.Metrics, "correlated_degradation_detections"); ok {
				analysis.CorrelatedDegradationDetections = value
			}
			if value, ok := metricInt(event.Metrics, "late_results_received"); ok {
				analysis.LateResultsReceived = value
			}
			if value, ok := metricInt(event.Metrics, "late_results_accepted"); ok {
				analysis.LateResultsAccepted = value
			}
			if value, ok := metricInt(event.Metrics, "late_results_rejected"); ok {
				analysis.LateResultsRejected = value
			}
			if value, ok := metricInt(event.Metrics, "agent_eligibility_recoveries"); ok {
				analysis.AgentEligibilityRecoveries = value
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return EventAnalysis{}, err
	}
	analysis.RetransmissionRatio = Ratio(analysis.RetransmittedBytes, originalBytes)
	if analysis.UniqueChunksRetried == 0 {
		analysis.UniqueChunksRetried = len(retriedChunks)
	}
	analysis.RetryAmplificationRatio = floatRatio(analysis.RetryAttempts, analysis.OriginalAssignments)
	analysis.RetryDuplicationRatio = float64(analysis.RetryAttempts) / float64(maxInt(analysis.UniqueChunksRetried, 1))
	if finalCountersSeen {
		analysis.CanonicalMetricsSource = "event-derived assignments plus authenticated final counters"
	} else {
		analysis.CanonicalMetricsSource = "backward-compatible event-derived assignments"
	}
	analysis.VerifiedThroughput = ThroughputMbps(analysis.AcceptedBytes, last.Sub(first))
	analysis.Goodput = analysis.VerifiedThroughput
	analysis.RawThroughput = ThroughputMbps(analysis.AcceptedBytes+analysis.RetransmittedBytes, last.Sub(first))
	analysis.ChunkDurationMS = Summarize(chunkDurations)
	analysis.DetectionLatencyMS = Summarize(detectionLatencies)
	analysis.RecoveryLatencyMS = Summarize(recoveryLatencies)
	var perAgent []float64
	for _, count := range assignmentCounts {
		perAgent = append(perAgent, count)
	}
	analysis.AssignmentFairness = JainFairness(perAgent)
	analysis.SchedulerDecisionUS = Summarize(schedulerDecision)
	analysis.Classification = classifyGroundTruth(groundTruth, identified, firstAgentEvent, firstSecurityEvidence, firstQuarantine)
	analysis.EventChainValidated = chainSeen
	analysis.EventChainValid = chainSeen && chainValid
	analysis.EventChainErrors = chainErrors
	analysis.AuditMACValidated = macSeen
	if macSeen && macEvents != analysis.Events {
		macValid = false
		macErrors++
	}
	analysis.AuditMACValid = macSeen && macValid
	analysis.AuditMACErrors = macErrors
	return analysis, nil
}

func isMaliciousLabel(label string) bool {
	label = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(label)), "-", "_")
	return label == "persistent_malicious" || label == "persistently_malicious" || label == "on_off_malicious"
}

func classifyGroundTruth(truth GroundTruth, identified map[string]bool, first, evidence, quarantine map[string]time.Time) ClassificationMetrics {
	result := ClassificationMetrics{Definition: "identified when authenticated security evidence causes transition to quarantined"}
	var detection, quarantineLatency []float64
	for agentID, label := range truth {
		positive := isMaliciousLabel(label)
		predicted := identified[agentID]
		switch {
		case positive && predicted:
			result.TruePositive++
		case positive && !predicted:
			result.FalseNegative++
		case !positive && predicted:
			result.FalsePositive++
		default:
			result.TrueNegative++
		}
		if start, ok := first[agentID]; ok {
			if detected, ok := quarantine[agentID]; ok && !detected.Before(start) {
				detection = append(detection, float64(detected.Sub(start).Milliseconds()))
			}
		}
		if seen, ok := evidence[agentID]; ok {
			if quarantined, ok := quarantine[agentID]; ok && !quarantined.Before(seen) {
				quarantineLatency = append(quarantineLatency, float64(quarantined.Sub(seen).Milliseconds()))
			}
		}
	}
	result.Precision = floatRatio(result.TruePositive, result.TruePositive+result.FalsePositive)
	result.Recall = floatRatio(result.TruePositive, result.TruePositive+result.FalseNegative)
	if result.Precision+result.Recall > 0 {
		result.F1 = 2 * result.Precision * result.Recall / (result.Precision + result.Recall)
	}
	result.FalsePositiveRate = floatRatio(result.FalsePositive, result.FalsePositive+result.TrueNegative)
	result.FalseNegativeRate = floatRatio(result.FalseNegative, result.FalseNegative+result.TruePositive)
	result.DetectionLatency = Summarize(detection)
	result.QuarantineLatency = Summarize(quarantineLatency)
	return result
}

func floatRatio(numerator, denominator int) float64 {
	if denominator == 0 {
		return 0
	}
	return float64(numerator) / float64(denominator)
}

func metricFloat(values map[string]any, key string) (float64, bool) {
	if values == nil {
		return 0, false
	}
	value, ok := values[key]
	if !ok {
		return 0, false
	}
	switch typed := value.(type) {
	case float64:
		return typed, true
	case int64:
		return float64(typed), true
	default:
		return 0, false
	}
}

func metricInt(values map[string]any, key string) (int, bool) {
	value, ok := metricFloat(values, key)
	return int(value), ok
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func containsSecurityReason(reason string) bool {
	for _, marker := range []string{"security", "hash_mismatch", "invalid_receipt", "identity_mismatch", "replay", "manifest"} {
		if strings.Contains(reason, marker) {
			return true
		}
	}
	return false
}
