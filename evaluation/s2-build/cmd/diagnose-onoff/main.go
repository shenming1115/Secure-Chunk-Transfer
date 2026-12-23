// Command diagnose-onoff produces read-only, event-hash-linked evidence for
// intermittent-malicious local runs. It never reads or emits key material.
package main

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/capstone/secure-transfer/internal/scheduler"
)

const maliciousAgent = "on-off-agent"

type event struct {
	Timestamp    time.Time                  `json:"timestamp"`
	Type         string                     `json:"type"`
	EventHash    string                     `json:"event_hash"`
	AssignmentID string                     `json:"assignment_id"`
	ReceiptID    string                     `json:"receipt_id"`
	TraceID      string                     `json:"trace_id"`
	AgentID      string                     `json:"agent_id"`
	GroundTruth  string                     `json:"ground_truth"`
	Status       string                     `json:"status"`
	Reason       string                     `json:"reason"`
	ChunkIndex   int                        `json:"chunk_index"`
	Attempt      int                        `json:"attempt"`
	Metrics      map[string]json.RawMessage `json:"metrics"`
}

type candidate struct {
	AgentID                string  `json:"agent_id"`
	Eligible               bool    `json:"eligible"`
	Exclusion              string  `json:"exclusion"`
	State                  string  `json:"state"`
	SecurityTrust          float64 `json:"security_trust"`
	OperationalReliability float64 `json:"operational_reliability"`
	PerformanceScore       float64 `json:"performance_score"`
	FinalScore             float64 `json:"final_score"`
	ExplorationCandidate   bool    `json:"exploration_candidate"`
}

type causalTrace struct {
	ConfigDigest  string      `json:"config_digest"`
	SelectedAgent string      `json:"selected_agent"`
	Reason        string      `json:"reason"`
	Candidates    []candidate `json:"candidates"`
}

type checkpoint struct {
	State struct {
		Config scheduler.Config `json:"Config"`
		Agents map[string]struct {
			Assigned                    int     `json:"Assigned"`
			Completed                   int     `json:"Completed"`
			Rejected                    int     `json:"Rejected"`
			SecurityObservations        int     `json:"SecurityObservations"`
			SecurityFailures            int     `json:"SecurityFailures"`
			ConsecutiveSecurityFailures int     `json:"ConsecutiveSecurityFailures"`
			SecurityTrust               float64 `json:"SecurityTrust"`
			SecuritySuspicionScore      float64 `json:"SecuritySuspicionScore"`
			AgentState                  string  `json:"AgentState"`
			SecurityEvidence            []struct {
				Class string `json:"class"`
			} `json:"SecurityEvidence"`
		} `json:"Agents"`
	} `json:"state"`
}

type observation struct {
	Class      string
	Severity   float64
	Confidence float64
	At         time.Time
	EventHash  string
}

type terms struct {
	Observations   int      `json:"security_observations"`
	Failures       int      `json:"security_failures"`
	WindowFailures int      `json:"window_failures"`
	Consecutive    int      `json:"consecutive_failures"`
	Window         []string `json:"window_event_hashes"`
	D              float64  `json:"D_failure_density"`
	C              float64  `json:"C_consecutive"`
	V              float64  `json:"V_severity"`
	B              float64  `json:"B_on_off_pattern"`
	R              float64  `json:"R_suspicion"`
	S              float64  `json:"S_security_trust"`
}

type replay struct {
	Window       []observation
	Observations int
	Failures     int
	Consecutive  int
	Terms        terms
}

func (r *replay) append(o observation, cfg scheduler.Config) {
	r.Window = append(r.Window, o)
	cutoff := o.At.Add(-time.Duration(cfg.EvidenceWindowSeconds) * time.Second)
	start := 0
	for start < len(r.Window) && (r.Window[start].At.Before(cutoff) || len(r.Window)-start > cfg.EvidenceWindowSize) {
		start++
	}
	r.Window = append([]observation(nil), r.Window[start:]...)
	r.Observations++
	if o.Class == "security" {
		r.Failures++
		r.Consecutive++
	} else {
		r.Consecutive = 0
	}
	r.Terms = calculate(r.Window, r.Observations, r.Failures, r.Consecutive, o.Class == "success", cfg)
}

func calculate(window []observation, observations, totalFailures, consecutive int, success bool, cfg scheduler.Config) terms {
	t := terms{Observations: observations, Failures: totalFailures, Consecutive: consecutive}
	if len(window) == 0 {
		t.S = cfg.InitialSecurityTrust
		return t
	}
	var failures, severity, transitions float64
	previous := false
	for i, o := range window {
		failure := o.Class == "security"
		if failure {
			failures++
			severity += clamp(o.Severity) * clamp(o.Confidence)
		}
		if i > 0 && failure != previous {
			transitions++
		}
		previous = failure
		t.Window = append(t.Window, o.EventHash)
	}
	t.D = failures / float64(len(window))
	t.WindowFailures = int(failures)
	if failures > 0 {
		t.V = severity / failures
	}
	t.C = clamp(float64(consecutive) / float64(cfg.MinimumSecurityEvidence))
	if cfg.EnablePatternDetection && int(transitions) >= cfg.OnOffTransitionThreshold && failures >= 2 {
		t.B = 1
	}
	weight := cfg.FailureDensityWeight + cfg.ConsecutiveFailureWeight + cfg.SeverityWeight + cfg.PatternWeight
	t.R = (t.D*cfg.FailureDensityWeight + t.C*cfg.ConsecutiveFailureWeight + t.V*cfg.SeverityWeight + t.B*cfg.PatternWeight) / weight
	t.S = clamp(1 - t.R)
	if success && cfg.EnableEvidenceDecay {
		t.S = clamp(t.S + cfg.SecurityRecoveryStep)
	}
	return t
}

func clamp(v float64) float64 { return math.Max(0, math.Min(1, v)) }

type runSummary struct {
	ExperimentID             string  `json:"experiment_id"`
	Mode                     string  `json:"mode"`
	Repetition               int     `json:"repetition"`
	TraceDirectory           string  `json:"trace_directory"`
	ConfigDigest             string  `json:"config_digest"`
	InputDigest              string  `json:"input_digest"`
	Threshold                float64 `json:"adaptive_threshold"`
	ValidDeliveries          int     `json:"valid_deliveries"`
	InvalidDeliveries        int     `json:"invalid_deliveries"`
	AttributedInvalid        int     `json:"attributed_invalid"`
	Assignments              int     `json:"assignments"`
	PostRejectionAssignments int     `json:"post_rejection_assignments"`
	Decisions                int     `json:"decision_points"`
	VerifiedReplayDecisions  int     `json:"verified_replay_decisions"`
	UnverifiableDecisions    int     `json:"unverifiable_decisions"`
	MaxSuspicion             float64 `json:"max_replayed_suspicion"`
	MaxGateEligibleSuspicion float64 `json:"max_gate_eligible_suspicion"`
	GateCrossed              bool    `json:"adaptive_gate_crossed"`
	FirstGateCrossHash       string  `json:"first_gate_cross_event_hash,omitempty"`
	MaxConsecutive           int     `json:"max_consecutive_failures"`
	FirstRejectionHash       string  `json:"first_rejection_event_hash,omitempty"`
	FirstDeprioritizedHash   string  `json:"first_deprioritization_event_hash,omitempty"`
	FirstQuarantineHash      string  `json:"first_quarantine_event_hash,omitempty"`
	Quarantined              bool    `json:"quarantined"`
	Completed                bool    `json:"completed"`
	CheckpointMatched        bool    `json:"checkpoint_matched"`
	CheckpointMismatch       string  `json:"checkpoint_mismatch,omitempty"`
}

type detail struct {
	ExperimentID    string   `json:"experiment_id"`
	Repetition      int      `json:"repetition"`
	EventHash       string   `json:"event_hash"`
	Timestamp       string   `json:"timestamp_utc"`
	Kind            string   `json:"kind"`
	AssignmentID    string   `json:"assignment_id,omitempty"`
	ReceiptID       string   `json:"receipt_id,omitempty"`
	Status          string   `json:"status,omitempty"`
	Reason          string   `json:"reason,omitempty"`
	Attributed      *bool    `json:"authenticated_attribution,omitempty"`
	Terms           *terms   `json:"replayed_terms,omitempty"`
	TermsStatus     string   `json:"terms_status"`
	ObservedS       *float64 `json:"observed_security_trust,omitempty"`
	ObservedO       *float64 `json:"observed_operational_reliability,omitempty"`
	ObservedP       *float64 `json:"observed_performance_score,omitempty"`
	Eligible        *bool    `json:"eligible,omitempty"`
	Exclusion       string   `json:"exclusion,omitempty"`
	CandidateState  string   `json:"candidate_state,omitempty"`
	CandidateScore  *float64 `json:"candidate_final_score,omitempty"`
	Selected        *bool    `json:"selected,omitempty"`
	SelectionReason string   `json:"selection_reason,omitempty"`
}

func main() {
	inputs := flag.String("inputs", "", "comma-separated fault-run-level.csv paths")
	outDir := flag.String("out", "", "new diagnostic output directory")
	flag.Parse()
	if *inputs == "" || *outDir == "" {
		fatal(errors.New("-inputs and -out are required"))
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		fatal(err)
	}
	runsFile, err := os.Create(filepath.Join(*outDir, "run-diagnosis.jsonl"))
	if err != nil {
		fatal(err)
	}
	defer runsFile.Close()
	detailsFile, err := os.Create(filepath.Join(*outDir, "chronological-traces.jsonl"))
	if err != nil {
		fatal(err)
	}
	defer detailsFile.Close()
	runEnc, detailEnc := json.NewEncoder(runsFile), json.NewEncoder(detailsFile)
	var all []runSummary
	for _, path := range strings.Split(*inputs, ",") {
		rows, err := readCSV(strings.TrimSpace(path))
		if err != nil {
			fatal(err)
		}
		for _, row := range rows {
			if row["scenario"] != "shared-network-malicious-control" {
				continue
			}
			summary, err := diagnose(row, detailEnc)
			if err != nil {
				fatal(fmt.Errorf("%s: %w", row["trace_directory"], err))
			}
			if err := runEnc.Encode(summary); err != nil {
				fatal(err)
			}
			all = append(all, summary)
		}
	}
	if len(all) == 0 {
		fatal(errors.New("no shared-network malicious runs"))
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Mode != all[j].Mode {
			return all[i].Mode < all[j].Mode
		}
		return all[i].ExperimentID < all[j].ExperimentID
	})
	report := map[string]any{"schema_version": 1, "run_count": len(all), "runs": all, "note": "Replayed D/C/V/B/R are exact only where an assignment S matches the replay; otherwise terms_status is unverifiable. The event hash identifies the immutable raw record under the stated audit boundary."}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*outDir, "diagnosis.json"), data, 0o600); err != nil {
		fatal(err)
	}
	fmt.Printf("Diagnosed %d shared-network runs: %s\n", len(all), *outDir)
}

func fatal(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }

func readCSV(path string) ([]map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})))
	headers, err := r.Read()
	if err != nil {
		return nil, err
	}
	var rows []map[string]string
	for {
		values, err := r.Read()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		row := map[string]string{}
		for i, header := range headers {
			if i < len(values) {
				row[strings.TrimPrefix(header, "\ufeff")] = values[i]
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func diagnose(row map[string]string, output *json.Encoder) (runSummary, error) {
	dir := row["trace_directory"]
	repetition, err := strconv.Atoi(row["run_index"])
	if err != nil {
		return runSummary{}, err
	}
	var cp checkpoint
	data, err := os.ReadFile(filepath.Join(dir, "coordinator-checkpoint.json"))
	if err != nil {
		return runSummary{}, err
	}
	if err := json.Unmarshal(data, &cp); err != nil {
		return runSummary{}, err
	}
	cfg := cp.State.Config
	final, ok := cp.State.Agents[maliciousAgent]
	if !ok {
		return runSummary{}, errors.New("malicious Agent absent from checkpoint")
	}
	s := runSummary{ExperimentID: row["experiment_id"], Mode: row["mode"], Repetition: repetition, TraceDirectory: dir, ConfigDigest: row["config_digest"], InputDigest: row["source_sha256"], Threshold: cfg.AdaptiveQuarantineScore, Completed: row["completed"] == "True"}
	f, err := os.Open(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		return s, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	assignmentOwners := map[string]string{}
	var state replay
	state.Terms.S = cfg.InitialSecurityTrust
	seenRejection := false
	firstDecisionDigest := ""
	for scanner.Scan() {
		var e event
		if err := json.Unmarshal(scanner.Bytes(), &e); err != nil {
			return s, err
		}
		if e.Type == "assignment" && e.AssignmentID != "" {
			assignmentOwners[e.AssignmentID] = e.AgentID
		}
		if e.Type == "result" && e.AgentID == maliciousAgent {
			item := detail{ExperimentID: s.ExperimentID, Repetition: repetition, EventHash: e.EventHash, Timestamp: e.Timestamp.UTC().Format(time.RFC3339Nano), Kind: "delivery", AssignmentID: e.AssignmentID, ReceiptID: e.ReceiptID, Status: e.Status, Reason: e.Reason, TermsStatus: "not_applicable"}
			if e.Status == "completed" || e.Status == "rejected" {
				attributed := assignmentOwners[e.AssignmentID] == maliciousAgent && e.ReceiptID != "" && e.GroundTruth == "on-off-malicious" && row["audit_valid"] == "True"
				item.Attributed = &attributed
				if e.Status == "completed" {
					s.ValidDeliveries++
				} else {
					s.InvalidDeliveries++
					if attributed {
						s.AttributedInvalid++
					}
					if !seenRejection {
						seenRejection = true
						s.FirstRejectionHash = e.EventHash
					}
				}
				if s.Mode != "performance-only" && attributed {
					o := observation{At: e.Timestamp, EventHash: e.EventHash, Confidence: 1}
					if e.Status == "completed" {
						o.Class = "success"
					} else if e.Reason == "hash_mismatch" {
						o.Class = "security"
						o.Severity = clamp(float64(cfg.Penalties["hash_mismatch"]) / float64(cfg.QuarantinePenalty))
					} else {
						item.TermsStatus = "unverifiable_unknown_rejection_reason"
					}
					if o.Class != "" {
						state.append(o, cfg)
						snapshot := state.Terms
						item.Terms = &snapshot
						item.TermsStatus = "replayed_from_attributed_result"
						s.MaxSuspicion = math.Max(s.MaxSuspicion, snapshot.R)
						if o.Class == "security" && snapshot.WindowFailures >= cfg.MinimumSecurityEvidence {
							s.MaxGateEligibleSuspicion = math.Max(s.MaxGateEligibleSuspicion, snapshot.R)
							if snapshot.R >= cfg.AdaptiveQuarantineScore {
								s.GateCrossed = true
								if s.FirstGateCrossHash == "" {
									s.FirstGateCrossHash = e.EventHash
								}
							}
						}
						s.MaxConsecutive = max(s.MaxConsecutive, snapshot.Consecutive)
					}
				}
			}
			if err := output.Encode(item); err != nil {
				return s, err
			}
		}
		if e.Type == "agent_state_transition" && e.AgentID == maliciousAgent {
			if e.Status == "deprioritized" && s.FirstDeprioritizedHash == "" {
				s.FirstDeprioritizedHash = e.EventHash
			}
			if e.Status == "quarantined" && s.FirstQuarantineHash == "" {
				s.FirstQuarantineHash = e.EventHash
				s.Quarantined = true
			}
			if err := output.Encode(detail{ExperimentID: s.ExperimentID, Repetition: repetition, EventHash: e.EventHash, Timestamp: e.Timestamp.UTC().Format(time.RFC3339Nano), Kind: "state_transition", Status: e.Status, Reason: e.Reason, TermsStatus: "checkpoint_event"}); err != nil {
				return s, err
			}
		}
		if e.Type == "assignment" {
			var trace causalTrace
			if raw := e.Metrics["causal_trace"]; len(raw) == 0 {
				continue
			} else if err := json.Unmarshal(raw, &trace); err != nil {
				return s, err
			}
			if firstDecisionDigest == "" {
				firstDecisionDigest = trace.ConfigDigest
			}
			for _, c := range trace.Candidates {
				if c.AgentID == maliciousAgent {
					s.Decisions++
					selected := trace.SelectedAgent == maliciousAgent
					if selected {
						s.Assignments++
						if seenRejection {
							s.PostRejectionAssignments++
						}
					}
					item := detail{ExperimentID: s.ExperimentID, Repetition: repetition, EventHash: e.EventHash, Timestamp: e.Timestamp.UTC().Format(time.RFC3339Nano), Kind: "scheduler_decision", AssignmentID: e.AssignmentID, ObservedS: &c.SecurityTrust, ObservedO: &c.OperationalReliability, ObservedP: &c.PerformanceScore, Eligible: &c.Eligible, Exclusion: c.Exclusion, CandidateState: c.State, CandidateScore: &c.FinalScore, Selected: &selected, SelectionReason: trace.Reason, TermsStatus: "unverifiable"}
					if s.Mode != "performance-only" && math.Abs(c.SecurityTrust-state.Terms.S) <= 1e-6 && firstDecisionDigest == trace.ConfigDigest {
						snapshot := state.Terms
						item.Terms = &snapshot
						item.TermsStatus = "verified_against_assignment_S"
						s.VerifiedReplayDecisions++
					} else {
						s.UnverifiableDecisions++
					}
					if err := output.Encode(item); err != nil {
						return s, err
					}
					break
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return s, err
	}
	s.CheckpointMatched = final.Assigned == s.Assignments && final.Completed == s.ValidDeliveries && final.Rejected == s.InvalidDeliveries
	if s.Mode != "performance-only" {
		s.CheckpointMatched = s.CheckpointMatched && final.SecurityObservations == state.Observations && final.SecurityFailures == state.Failures && math.Abs(final.SecuritySuspicionScore-state.Terms.R) <= 1e-6
	}
	if !s.CheckpointMatched {
		s.CheckpointMismatch = fmt.Sprintf("checkpoint assigned/completed/rejected=%d/%d/%d security observations/failures=%d/%d; replay=%d/%d/%d %d/%d", final.Assigned, final.Completed, final.Rejected, final.SecurityObservations, final.SecurityFailures, s.Assignments, s.ValidDeliveries, s.InvalidDeliveries, state.Observations, state.Failures)
	}
	return s, nil
}
