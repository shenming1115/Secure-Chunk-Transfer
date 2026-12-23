package transferctl

import (
	"encoding/json"
	"math"
	"time"

	"github.com/capstone/secure-transfer/internal/metrics"
)

// Diagnoses describe recorded observations, never a root cause inferred from
// missing results or elapsed time. Only ReplayCatalog's verified chain feeds
// this projection; it must not be used on unauthenticated arbitrary events.
type ConsoleDiagnosis struct {
	RootCause       string                   `json:"root_cause"`
	Reason          string                   `json:"reason"`
	Scope           string                   `json:"scope"`
	RunID           string                   `json:"run_id"`
	AuditDigest     string                   `json:"audit_digest"`
	ObservedThrough int                      `json:"observed_through"`
	Completeness    string                   `json:"completeness"`
	Stages          []ConsoleDiagnosticStage `json:"stages"`
	Limits          []string                 `json:"limits"`
}

type ConsoleDiagnosticStage struct {
	Category     string                   `json:"category"`
	State        string                   `json:"state"`
	Observations int                      `json:"observations"`
	Latest       *ConsoleDiagnosticSignal `json:"latest,omitempty"`
	Check        string                   `json:"check"`
}

type ConsoleDiagnosticSignal struct {
	Category   string           `json:"category"`
	Code       string           `json:"code"`
	Meaning    string           `json:"meaning"`
	Sequence   int              `json:"sequence"`
	EventHash  string           `json:"event_hash"`
	Timestamp  time.Time        `json:"timestamp"`
	Source     string           `json:"source"`
	SourceCode string           `json:"source_code"`
	Fields     []string         `json:"fields"`
	TaskID     string           `json:"task_id,omitempty"`
	ChunkIndex *int             `json:"chunk_index,omitempty"`
	Attempt    int              `json:"attempt,omitempty"`
	TimingsUS  map[string]int64 `json:"timings_us,omitempty"`
	DurationMS *int64           `json:"duration_ms,omitempty"`
}

func newConsoleDiagnosis(id string) ConsoleDiagnosis {
	return ConsoleDiagnosis{RootCause: "unknown", Reason: "insufficient_causal_evidence", Scope: "entire_available_authenticated_audit", RunID: id, Stages: []ConsoleDiagnosticStage{
		{Category: "waiting_agent", State: "unknown", Check: "Check the captured candidate exclusions, authenticated Agent heartbeat freshness, advertised slots and task admission settings. Publication does not prove Agent receipt."},
		{Category: "persistence", State: "unknown", Check: "Compare the named whole-function timings with a repeat run and OS disk/CPU/lock measurements. Preserve durability checks; these timings cannot isolate disk latency."},
		{Category: "network_retry", State: "unknown", Check: "Match task/chunk/attempt across authenticated results and retry publications, then check broker, Sender and Receiver reachability. A lease timeout or retry alone does not establish network failure."},
		{Category: "receiver_confirmation", State: "unknown", Check: "Check the recorded confirmation outcome, fresh authenticated Receiver status and final attestation. A recorded verified chunk transition does not independently establish whole-file completion."},
	}, Limits: []string{
		"Root cause remains unknown: observations and timings do not establish causation.",
		"Stages summarize recorded history, not the current location of a blocked process. Missing legacy fields mean unmeasured or unknown, never zero.",
		"The audit authenticates a prefix. Complete trailing record removal cannot be detected without an independent trusted tail commitment.",
		"Receiver verdicts are Coordinator-authenticated observations; this view does not independently reverify an absent raw receipt or final attestation.",
	}}
}

func (d *ConsoleDiagnosis) observe(signals []ConsoleDiagnosticSignal) {
	for _, signal := range signals {
		for i := range d.Stages {
			if d.Stages[i].Category == signal.Category {
				copy := signal
				d.Stages[i].Latest = &copy
				d.Stages[i].Observations++
				d.Stages[i].State = "observed"
				break
			}
		}
	}
}

func diagnosticInteger(value any) (int64, bool) {
	var v int64
	switch n := value.(type) {
	case int64:
		v = n
	case int:
		v = int64(n)
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > 1<<53-1 || math.Trunc(n) != n {
			return 0, false
		}
		v = int64(n)
	case json.Number:
		var err error
		v, err = n.Int64()
		if err != nil {
			return 0, false
		}
	default:
		return 0, false
	}
	return v, v >= 0 && v <= 1<<53-1
}

func diagnosticSignals(e metrics.Event, v ConsoleReplayEvent) []ConsoleDiagnosticSignal {
	signals := []ConsoleDiagnosticSignal{}
	add := func(category, code, meaning, sourceCode string, fields ...string) *ConsoleDiagnosticSignal {
		signals = append(signals, ConsoleDiagnosticSignal{Category: category, Code: code, Meaning: meaning, Sequence: v.Sequence, EventHash: e.EventHash, Timestamp: e.Timestamp, Source: "events.jsonl", SourceCode: sourceCode, Fields: fields, TaskID: v.TaskID, ChunkIndex: v.ChunkIndex, Attempt: e.Attempt})
		return &signals[len(signals)-1]
	}
	switch e.Type {
	case "scheduler_suppressed":
		if v.Decision != nil {
			switch v.Decision.Reason {
			case "fallback_suppressed", "heartbeat_expired", "not_registered", "shared_queue_no_registered_agent", "capacity_exhausted", "advertised_slots_exhausted", "agent_evidence_mode_incompatible", "probation_inflight_limit", "diversity_constraint_wait":
				add("waiting_agent", v.Decision.Reason, "The captured scheduling decision withheld this publication; inspect its candidate exclusions. This does not prove why an Agent was unavailable.", "internal/batch/decisions.go:decisionRecorder.suppressed", "metrics.causal_trace", "metrics.decision_reason")
			}
		}
	case "task_published":
		add("waiting_agent", "assignment_published", "The Coordinator published this assignment. Broker publication does not prove that the Agent received it or locate a later wait.", "internal/batch/run.go:Run", "type", "task_id", "attempt")
		if e.Attempt > 1 {
			add("network_retry", "retry_published", "An additional attempt was published. A retry does not by itself establish a network cause.", "internal/batch/run.go:Run", "type", "attempt")
		}
	case "lease_timeout":
		add("waiting_agent", "lease_timeout_observed", "The assignment lease expired. This observation cannot distinguish Agent execution, transport, persistence or Receiver confirmation delays.", "internal/batch/run.go:Run", "type", "attempt")
	case "batch_result":
		authenticated, _ := e.Metrics["result_authenticated"].(bool)
		transition, transitionKnown := e.Metrics["verified_transition"].(bool)
		rawStatus, _ := e.Metrics["raw_result_status"].(string)
		failure, _ := e.Metrics["operational_failure_kind"].(string)
		duplicate, _ := e.Metrics["duplicate_result"].(bool)
		if authenticated && transitionKnown && !transition && !duplicate && rawStatus == "failed" && failure == "transport" {
			add("network_retry", "authenticated_transport_failure_report", "An authenticated Agent result was classified as a transport failure by the existing operational classifier. This is a report, not independent proof of a network root cause.", "internal/batch/decisions.go:networkFailureKind", "metrics.result_authenticated", "metrics.raw_result_status", "metrics.operational_failure_kind", "metrics.verified_transition")
		}
		if v.Kind == "rejection" && (v.Reason == "write_failed" || v.Reason == "receiver_storage_failure") {
			add("persistence", "authenticated_receiver_write_rejection", "The Coordinator recorded an authenticated Receiver storage rejection. The verdict does not identify the disk, capacity, permission or other underlying cause.", "internal/batch/run_evidence.go:resultReceiptVerdict", "metrics.receipt_verification_verdict", "metrics.receipt_reason_code")
		}
		if transitionKnown && transition {
			add("receiver_confirmation", "verified_chunk_transition", "The Coordinator recorded a verified chunk transition; a fresh final Receiver attestation is still required to establish whole-file completion.", "internal/batch/run.go:Run", "metrics.verified_transition")
		}
	case "receiver_confirmation":
		stage, _ := e.Metrics["confirmation_stage"].(string)
		if stage == "file_final_status" || stage == "batch_attestation" || stage == "completion_verification" {
			switch e.Status {
			case "started", "verified", "unconfirmed":
				s := add("receiver_confirmation", stage+"_"+e.Status, "The Coordinator recorded this Receiver confirmation operation and outcome. Started means an operation began; unconfirmed means its verified outcome could not be established and does not identify the cause.", "internal/batch/run.go:Run", "type", "status", "metrics.confirmation_stage")
				if duration, measured := diagnosticInteger(e.Metrics["confirmation_duration_ms"]); e.Status != "started" && measured {
					s.DurationMS = &duration
					s.Fields = append(s.Fields, "metrics.confirmation_duration_ms")
				}
			}
		}
	}
	if raw, ok := e.Metrics["storage_timing_us"]; ok && (e.Type == "task_published" || e.Type == "batch_completed") {
		// Marshal handles both the producer's typed struct and decoded JSON maps.
		data, err := json.Marshal(raw)
		var values map[string]any
		if err == nil && json.Unmarshal(data, &values) == nil {
			timings := map[string]int64{}
			fields := []string{}
			for _, field := range []string{"control_pulse", "control_reserve", "prepublish_checkpoint", "result_checkpoint", "heartbeat_checkpoint", "done_ack_release", "audit_event"} {
				if value, ok := diagnosticInteger(values[field]); ok {
					timings[field] = value
					fields = append(fields, "metrics.storage_timing_us."+field)
				}
			}
			if len(timings) > 0 {
				s := add("persistence", "whole_function_timings", "Microseconds accumulated since the previous publication, or the final remaining interval. Each named operation includes CPU, locks, encoding and I/O; these values are not pure disk latency or proof of a disk bottleneck.", "internal/batch/run_evidence.go:runStorageTiming", fields...)
				s.TimingsUS = timings
			}
		}
	}
	return signals
}
