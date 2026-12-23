package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	transfermetrics "github.com/capstone/secure-transfer/internal/metrics"
)

type resultRecord struct {
	Scenario           string  `json:"scenario"`
	Mode               string  `json:"mode"`
	RunIndex           int     `json:"run_index"`
	Result             string  `json:"result"`
	DurationMS         float64 `json:"duration_ms"`
	Timeouts           int     `json:"timeouts"`
	Requeues           int     `json:"requeues"`
	HashMatch          bool    `json:"hash_match"`
	CompletedAll       bool    `json:"completed_all"`
	FailedZero         bool    `json:"failed_zero"`
	HarnessStatus      string  `json:"harness_status"`
	SystemOutcome      string  `json:"system_outcome"`
	ExpectedOutcome    string  `json:"expected_outcome"`
	ExpectationMatched bool    `json:"expectation_matched"`
}

type profileRecord struct {
	ExperimentID        string `json:"experiment_id"`
	RandomSeed          int64  `json:"random_seed"`
	FileSizeMB          int    `json:"file_size_mb"`
	ChunkSizeKB         int    `json:"chunk_size_kb"`
	ChunkCount          int    `json:"chunk_count"`
	AgentCount          int    `json:"agent_count"`
	ConfigurationDigest string `json:"configuration_digest_sha256"`
	TestFileSHA256      string `json:"test_file_sha256"`
}
type checkpointEnvelope struct {
	State struct {
		Chunks map[string]struct {
			State string `json:"State"`
		} `json:"Chunks"`
		Agents map[string]struct {
			SecurityTrust          float64 `json:"SecurityTrust"`
			OperationalReliability float64 `json:"OperationalReliability"`
			Quarantined            bool    `json:"Quarantined"`
			GroundTruth            string  `json:"GroundTruth"`
		} `json:"Agents"`
	} `json:"state"`
}

type row struct {
	ExperimentID                          string  `json:"experiment_id"`
	Scenario                              string  `json:"scenario"`
	RunIndex                              int     `json:"run_index"`
	Seed                                  int64   `json:"seed"`
	Passed                                bool    `json:"passed"`
	SystemCompleted                       bool    `json:"system_completed"`
	HarnessStatus                         string  `json:"harness_status"`
	SystemOutcome                         string  `json:"system_outcome"`
	ExpectedOutcome                       string  `json:"expected_outcome"`
	ExpectationMatched                    bool    `json:"expectation_matched"`
	DurationMS                            float64 `json:"duration_ms"`
	TimeoutEvents                         int     `json:"timeout_events"`
	LeaseExpirations                      int     `json:"lease_expirations"`
	Requeues                              int     `json:"requeues"`
	OriginalAssignments                   int     `json:"original_assignments"`
	RetryAttempts                         int     `json:"retry_attempts"`
	UniqueChunksRetried                   int     `json:"unique_chunks_retried"`
	UnnecessaryRetries                    int     `json:"unnecessary_retries"`
	DuplicateRetriesPrevented             int     `json:"duplicate_retry_attempts_prevented"`
	CooldownActivations                   int     `json:"cooldown_activations"`
	CorrelatedDetections                  int     `json:"correlated_degradation_detections"`
	RetryAmplification                    float64 `json:"retry_amplification_ratio"`
	RetryDuplication                      float64 `json:"retry_duplication_ratio"`
	LateResultsReceived                   int     `json:"late_results_received"`
	LateResultsAccepted                   int     `json:"late_results_accepted"`
	LateResultsRejected                   int     `json:"late_results_rejected"`
	EligibilityRecoveries                 int     `json:"agent_eligibility_recoveries"`
	FinalHashMatch                        bool    `json:"final_hash_match"`
	AuditChainValid                       bool    `json:"audit_chain_valid"`
	AuditMACValid                         bool    `json:"audit_mac_valid"`
	HonestQuarantineCount                 int     `json:"honest_quarantine_count"`
	HonestFPR                             float64 `json:"honest_fpr"`
	HonestSecurityTrustDecreases          int     `json:"honest_security_trust_decreases"`
	HonestOperationalReliabilityDecreases int     `json:"honest_operational_reliability_decreases"`
	PermanentlyPendingChunks              int     `json:"permanently_pending_chunks"`
	CanonicalMetricsSource                string  `json:"canonical_metrics_source"`
	ResultPath                            string  `json:"result_path"`
}

type distribution struct {
	Count  int     `json:"count"`
	Median float64 `json:"median"`
	IQR    float64 `json:"iqr"`
	Mean   float64 `json:"mean"`
	SD     float64 `json:"sd"`
}
type summary struct {
	Scenario                  string       `json:"scenario"`
	Runs                      int          `json:"runs"`
	LegacyHarnessPasses       int          `json:"legacy_harness_passes"`
	Completions               int          `json:"completions"`
	CompletionRate            float64      `json:"completion_rate"`
	ExactBinomialCI95Low      float64      `json:"exact_binomial_ci95_low"`
	ExactBinomialCI95High     float64      `json:"exact_binomial_ci95_high"`
	DurationMS                distribution `json:"duration_ms"`
	TimeoutEvents             distribution `json:"timeout_events"`
	Requeues                  distribution `json:"requeues"`
	OriginalAssignments       int          `json:"original_assignments_total"`
	RetryAttempts             int          `json:"retry_attempts_total"`
	UniqueChunksRetried       int          `json:"unique_chunks_retried_total"`
	UnnecessaryRetries        int          `json:"unnecessary_retries_total"`
	DuplicateRetriesPrevented int          `json:"duplicate_retry_attempts_prevented_total"`
	CooldownActivations       int          `json:"cooldown_activations_total"`
	CorrelatedDetections      int          `json:"correlated_degradation_detections_total"`
	RetryAmplification        float64      `json:"retry_amplification_ratio"`
	RetryDuplication          float64      `json:"retry_duplication_ratio"`
	HonestQuarantines         int          `json:"honest_quarantine_total"`
	HonestFPR                 float64      `json:"honest_fpr"`
	PendingChunks             int          `json:"permanently_pending_chunks_total"`
	AllHashesMatch            bool         `json:"all_completed_hashes_match"`
	AllAuditsValid            bool         `json:"all_audits_valid"`
	SecurityTrustInvariant    bool         `json:"timeout_never_decreased_honest_security_trust"`
}

func main() {
	root := flag.String("results", "results/stage5-live", "results root")
	prefix := flag.String("experiment-prefix", "", "experiment id prefix")
	out := flag.String("out", "", "output JSON")
	flag.Parse()
	if *prefix == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "-experiment-prefix and -out are required")
		os.Exit(2)
	}
	rows, err := collect(*root, *prefix)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if len(rows) == 0 {
		fmt.Fprintln(os.Stderr, "no matching rows")
		os.Exit(1)
	}
	groups := summarize(rows)
	report := map[string]any{"schema": "postfix-canonical-validation-v1", "experiment_prefix": *prefix, "metric_definitions": map[string]string{
		"original_assignments":      "assignment events with attempt == 1",
		"retry_attempts":            "assignment events with attempt > 1",
		"unique_chunks_retried":     "distinct session/chunk pairs with an assignment attempt > 1",
		"unnecessary_retries":       "retry assignments sent to non-malicious ground-truth agents (legacy-compatible)",
		"retry_amplification_ratio": "retry_attempts / original_assignments",
		"retry_duplication_ratio":   "retry_attempts / max(unique_chunks_retried, 1)",
	}, "rows": rows, "summaries": groups}
	data, _ := json.MarshalIndent(report, "", "  ")
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(*out, data, 0o600); err != nil {
		panic(err)
	}
	fmt.Printf("canonical rows=%d output=%s\n", len(rows), *out)
}

func collect(root, prefix string) ([]row, error) {
	var rows []row
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if entry.IsDir() || entry.Name() != "result.json" {
			return nil
		}
		dir := filepath.Dir(path)
		var profile profileRecord
		if readJSON(filepath.Join(dir, "experiment-profile.json"), &profile) != nil || !strings.HasPrefix(profile.ExperimentID, prefix) {
			return nil
		}
		var result resultRecord
		if err := readJSON(path, &result); err != nil {
			return nil
		}
		truth := transfermetrics.GroundTruth{}
		_ = readJSON(filepath.Join(dir, "ground-truth.json"), &truth)
		events, err := os.Open(filepath.Join(dir, "events.jsonl"))
		if err != nil {
			return nil
		}
		analysis, analyzeErr := transfermetrics.AnalyzeJSONLWithGroundTruth(events, truth)
		_ = events.Close()
		if analyzeErr != nil {
			return nil
		}
		var stored transfermetrics.EventAnalysis
		_ = readJSON(filepath.Join(dir, "analysis.json"), &stored)
		checkpointPath := filepath.Join(dir, "coordinator-checkpoint.json")
		var checkpoint checkpointEnvelope
		_ = readJSON(checkpointPath, &checkpoint)
		honestQuarantine, secDecrease, opDecrease, pending := checkpointFacts(checkpoint)
		harness := result.HarnessStatus
		if harness == "" {
			if result.Result == "PASS" {
				harness = "PASS"
			} else {
				harness = "FAIL"
			}
		}
		system := result.SystemOutcome
		systemCompleted := result.CompletedAll && result.FailedZero && result.HashMatch
		if system == "" {
			if systemCompleted {
				system = "COMPLETED"
			} else {
				system = "FAILED_UNEXPECTEDLY"
			}
		}
		expected := result.ExpectedOutcome
		if expected == "" {
			expected = "COMPLETED"
		}
		expectation := result.ExpectationMatched
		if result.ExpectedOutcome == "" {
			expectation = result.Result == "PASS"
		}
		rows = append(rows, row{ExperimentID: profile.ExperimentID, Scenario: result.Scenario, RunIndex: result.RunIndex, Seed: profile.RandomSeed, Passed: result.Result == "PASS", SystemCompleted: systemCompleted, HarnessStatus: harness, SystemOutcome: system, ExpectedOutcome: expected, ExpectationMatched: expectation, DurationMS: result.DurationMS, TimeoutEvents: analysis.Timeouts, LeaseExpirations: analysis.Timeouts, Requeues: result.Requeues, OriginalAssignments: analysis.OriginalAssignments, RetryAttempts: analysis.RetryAttempts, UniqueChunksRetried: analysis.UniqueChunksRetried, UnnecessaryRetries: analysis.UnnecessaryRetries, DuplicateRetriesPrevented: analysis.DuplicateRetriesPrevented, CooldownActivations: analysis.CooldownActivations, CorrelatedDetections: analysis.CorrelatedDegradationDetections, RetryAmplification: analysis.RetryAmplificationRatio, RetryDuplication: analysis.RetryDuplicationRatio, LateResultsReceived: analysis.LateResultsReceived, LateResultsAccepted: analysis.LateResultsAccepted, LateResultsRejected: analysis.LateResultsRejected, EligibilityRecoveries: analysis.AgentEligibilityRecoveries, FinalHashMatch: result.HashMatch, AuditChainValid: stored.EventChainValid, AuditMACValid: stored.AuditMACValid, HonestQuarantineCount: honestQuarantine, HonestFPR: analysis.Classification.FalsePositiveRate, HonestSecurityTrustDecreases: secDecrease, HonestOperationalReliabilityDecreases: opDecrease, PermanentlyPendingChunks: pending, CanonicalMetricsSource: analysis.CanonicalMetricsSource, ResultPath: path})
		return nil
	})
	return rows, err
}

func checkpointFacts(cp checkpointEnvelope) (quarantine, secDecrease, opDecrease, pending int) {
	for _, chunk := range cp.State.Chunks {
		if chunk.State == "pending" || chunk.State == "in_progress" {
			pending++
		}
	}
	for _, agent := range cp.State.Agents {
		label := strings.ToLower(strings.ReplaceAll(agent.GroundTruth, "-", "_"))
		malicious := strings.Contains(label, "malicious")
		if !malicious {
			if agent.Quarantined {
				quarantine++
			}
			if agent.SecurityTrust < 0.999999 {
				secDecrease++
			}
			if agent.OperationalReliability < 0.999999 {
				opDecrease++
			}
		}
	}
	return
}

func summarize(rows []row) []summary {
	by := map[string][]row{}
	for _, r := range rows {
		by[r.Scenario] = append(by[r.Scenario], r)
	}
	keys := make([]string, 0, len(by))
	for k := range by {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	result := make([]summary, 0, len(keys))
	for _, key := range keys {
		group := by[key]
		s := summary{Scenario: key, Runs: len(group), AllHashesMatch: true, AllAuditsValid: true, SecurityTrustInvariant: true}
		var durations, timeouts, requeues []float64
		for _, r := range group {
			if r.Passed {
				s.LegacyHarnessPasses++
			}
			if r.SystemCompleted {
				s.Completions++
			}
			durations = append(durations, r.DurationMS)
			timeouts = append(timeouts, float64(r.TimeoutEvents))
			requeues = append(requeues, float64(r.Requeues))
			s.OriginalAssignments += r.OriginalAssignments
			s.RetryAttempts += r.RetryAttempts
			s.UniqueChunksRetried += r.UniqueChunksRetried
			s.UnnecessaryRetries += r.UnnecessaryRetries
			s.DuplicateRetriesPrevented += r.DuplicateRetriesPrevented
			s.CooldownActivations += r.CooldownActivations
			s.CorrelatedDetections += r.CorrelatedDetections
			s.HonestQuarantines += r.HonestQuarantineCount
			s.PendingChunks += r.PermanentlyPendingChunks
			if r.SystemCompleted && !r.FinalHashMatch {
				s.AllHashesMatch = false
			}
			if !r.AuditChainValid || !r.AuditMACValid {
				s.AllAuditsValid = false
			}
			if r.HonestSecurityTrustDecreases > 0 {
				s.SecurityTrustInvariant = false
			}
		}
		s.CompletionRate = float64(s.Completions) / float64(s.Runs)
		s.ExactBinomialCI95Low, s.ExactBinomialCI95High = clopperPearson(s.Completions, s.Runs, 0.05)
		s.DurationMS = dist(durations)
		s.TimeoutEvents = dist(timeouts)
		s.Requeues = dist(requeues)
		s.RetryAmplification = ratio(s.RetryAttempts, s.OriginalAssignments)
		s.RetryDuplication = float64(s.RetryAttempts) / float64(max(s.UniqueChunksRetried, 1))
		s.HonestFPR = float64(s.HonestQuarantines) / float64(max(s.Runs, 1))
		result = append(result, s)
	}
	return result
}

func dist(values []float64) distribution {
	sort.Float64s(values)
	n := len(values)
	if n == 0 {
		return distribution{}
	}
	sum := 0.0
	for _, v := range values {
		sum += v
	}
	mean := sum / float64(n)
	ss := 0.0
	for _, v := range values {
		d := v - mean
		ss += d * d
	}
	sd := 0.0
	if n > 1 {
		sd = math.Sqrt(ss / float64(n-1))
	}
	return distribution{Count: n, Median: quantile(values, .5), IQR: quantile(values, .75) - quantile(values, .25), Mean: mean, SD: sd}
}
func quantile(v []float64, p float64) float64 {
	if len(v) == 1 {
		return v[0]
	}
	x := p * float64(len(v)-1)
	lo := int(math.Floor(x))
	hi := int(math.Ceil(x))
	return v[lo] + (x-float64(lo))*(v[hi]-v[lo])
}
func clopperPearson(x, n int, alpha float64) (float64, float64) {
	lo, hi := 0.0, 1.0
	if x > 0 {
		lo = solveCDF(x-1, n, 1-alpha/2)
	}
	if x < n {
		hi = solveCDF(x, n, alpha/2)
	}
	return lo, hi
}
func solveCDF(k, n int, target float64) float64 {
	lo, hi := 0.0, 1.0
	for i := 0; i < 100; i++ {
		mid := (lo + hi) / 2
		if binomialCDF(k, n, mid) > target {
			lo = mid
		} else {
			hi = mid
		}
	}
	return (lo + hi) / 2
}
func binomialCDF(k, n int, p float64) float64 {
	if p <= 0 {
		return 1
	}
	if p >= 1 {
		if k >= n {
			return 1
		}
		return 0
	}
	term := math.Pow(1-p, float64(n))
	sum := term
	for i := 0; i < k; i++ {
		term *= float64(n-i) / float64(i+1) * p / (1 - p)
		sum += term
	}
	return sum
}
func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}
func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
func readJSON(path string, out any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}
