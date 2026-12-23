package evaluation

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/capstone/secure-transfer/internal/metrics"
)

type FinalizeOptions struct {
	ScenarioPath      string
	RawRunDirectory   string
	OutputRoot        string
	Mode              string
	Seed              int64
	Repetition        int
	PredictionEnabled bool
	Warmup            bool
}

type legacyResult struct {
	StartedAt     time.Time `json:"started_at"`
	EndedAt       time.Time `json:"ended_at"`
	HashMatch     bool      `json:"hash_match"`
	CompletedAll  bool      `json:"completed_all"`
	FailedZero    bool      `json:"failed_zero"`
	Result        string    `json:"result"`
	FileSizeBytes int64     `json:"file_size_bytes"`
}

type legacyProfile struct {
	GitCommit      string `json:"git_commit"`
	TestFileSHA256 string `json:"test_file_sha256"`
	RandomSeed     int64  `json:"random_seed"`
}

type rawEvent struct {
	Event metrics.Event
	Line  int
}

var rawArtifactNames = []string{
	"events.jsonl", "analysis.json", "result.json", "experiment-profile.json",
	"ground-truth.json", "coordinator-checkpoint.json",
}

func Finalize(opts FinalizeOptions) (string, ResultBundle, error) {
	scenario, err := LoadScenario(opts.ScenarioPath)
	if err != nil {
		return "", ResultBundle{}, err
	}
	if !supportedModes[opts.Mode] {
		return "", ResultBundle{}, fmt.Errorf("unsupported mode %q", opts.Mode)
	}
	if opts.Seed == 0 || opts.OutputRoot == "" || opts.RawRunDirectory == "" {
		return "", ResultBundle{}, errors.New("seed, output root and raw run directory are required")
	}

	var result legacyResult
	var profile legacyProfile
	var analysis metrics.EventAnalysis
	var incomplete []string
	if err := readJSON(filepath.Join(opts.RawRunDirectory, "result.json"), &result); err != nil {
		incomplete = append(incomplete, "raw result unavailable: "+err.Error())
	}
	if err := readJSON(filepath.Join(opts.RawRunDirectory, "experiment-profile.json"), &profile); err != nil {
		incomplete = append(incomplete, "raw profile unavailable: "+err.Error())
	}
	if err := readJSON(filepath.Join(opts.RawRunDirectory, "analysis.json"), &analysis); err != nil {
		incomplete = append(incomplete, "raw analysis unavailable: "+err.Error())
	}
	events, eventErr := readEvents(filepath.Join(opts.RawRunDirectory, "events.jsonl"))
	if eventErr != nil {
		incomplete = append(incomplete, "raw events unavailable: "+eventErr.Error())
	}
	metricsOut := unavailableMetrics("run did not produce sufficient validated raw events")
	if eventErr == nil {
		metricsOut = deriveMetrics(scenario, events, analysis)
	}

	runID, err := newRunID(scenario.ScenarioID, opts.Mode, opts.Seed, opts.Repetition)
	if err != nil {
		return "", ResultBundle{}, err
	}
	parent := filepath.Join(opts.OutputRoot, scenario.ScenarioID)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", ResultBundle{}, err
	}
	bundleDir := filepath.Join(parent, runID)
	if err := os.Mkdir(bundleDir, 0o700); err != nil {
		return "", ResultBundle{}, fmt.Errorf("create append-only run directory: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(bundleDir)
		}
	}()
	rawDir := filepath.Join(bundleDir, "raw")
	if err := os.Mkdir(rawDir, 0o700); err != nil {
		return "", ResultBundle{}, err
	}
	artifacts, err := copyRawArtifacts(opts.RawRunDirectory, rawDir)
	if err != nil {
		return "", ResultBundle{}, err
	}

	limitations := []string{
		"This is a local controlled experiment, not VM-to-VM validation.",
		"The v2 cryptographic timer covers measured chunk BLAKE3 writes, chunk HMAC checks and final BLAKE3 writes; it excludes disk/network IO, status/receipt signing and other crypto. Restarted or v3/v4 runs remain N/A.",
		"OS read-only permissions are advisory; artifact SHA-256 validation is the tamper-evidence boundary.",
	}
	if opts.Warmup {
		limitations = append(limitations, "Warm-up run: excluded from aggregation by policy.")
	}
	validityErrors := []string{}
	validityErrors = append(validityErrors, incomplete...)
	if !analysis.EventChainValidated || !analysis.EventChainValid {
		validityErrors = append(validityErrors, "event hash chain missing or invalid")
	}
	if !analysis.AuditMACValidated || !analysis.AuditMACValid {
		validityErrors = append(validityErrors, "event audit MAC missing or invalid")
	}
	if !(result.HashMatch && result.CompletedAll && result.FailedZero) {
		validityErrors = append(validityErrors, "final reconstruction was not fully verified")
	}
	status := "valid"
	if len(incomplete) > 0 {
		status = "incomplete"
	}
	if len(validityErrors) > 0 {
		if status != "incomplete" {
			status = "invalid"
		}
	}
	bundle := ResultBundle{
		MetricDefinitionVersion: "security-evidence-v2",
		SchemaVersion:           ResultSchemaV1, EvidenceClass: EvidenceClass, RunID: runID,
		ScenarioID: scenario.ScenarioID, ScenarioFamily: scenario.Family, ScenarioDescription: scenario.Description, Seed: opts.Seed,
		SoftwareRevision: profile.GitCommit, ConfigurationDigest: scenario.NormalizedConfigurationDigest(),
		InputSHA256: strings.ToLower(profile.TestFileSHA256), InputSizeBytes: result.FileSizeBytes,
		StartedAt: result.StartedAt.UTC(), EndedAt: result.EndedAt.UTC(), Mode: opts.Mode,
		PredictionEnabled: opts.PredictionEnabled, Warmup: opts.Warmup, FixedConfiguration: scenario.FixedConfiguration(),
		Metrics: metricsOut, FaultOracle: scenario.Oracle, Artifacts: artifacts,
		Validity:         Validity{Status: status, EventChainValid: analysis.EventChainValidated && analysis.EventChainValid, AuditMACValid: analysis.AuditMACValidated && analysis.AuditMACValid, FinalHashVerified: result.HashMatch && result.CompletedAll && result.FailedZero, Errors: validityErrors},
		KnownLimitations: limitations,
	}
	if profile.RandomSeed != 0 && profile.RandomSeed != opts.Seed {
		bundle.Validity.Status = "invalid"
		bundle.Validity.Errors = append(bundle.Validity.Errors, fmt.Sprintf("seed mismatch: profile=%d requested=%d", profile.RandomSeed, opts.Seed))
	}
	if err := scanBundleForSecrets(bundle, rawDir); err != nil {
		return "", ResultBundle{}, err
	}
	resultPath := filepath.Join(bundleDir, "result-bundle.json")
	if err := writeJSONExclusive(resultPath, bundle); err != nil {
		return "", ResultBundle{}, err
	}
	if err := writeSummaryExclusive(filepath.Join(bundleDir, "summary.md"), bundle); err != nil {
		return "", ResultBundle{}, err
	}
	for _, artifact := range artifacts {
		_ = os.Chmod(filepath.Join(bundleDir, filepath.FromSlash(artifact.Path)), 0o400)
	}
	cleanup = false
	return bundleDir, bundle, nil
}

func unavailableMetrics(reason string) map[string]Metric {
	out := make(map[string]Metric, len(requiredMetrics))
	for _, name := range requiredMetrics {
		out[name] = notApplicable(reason, "requires validated raw events from the real run")
	}
	return out
}

func deriveMetrics(s Scenario, events []rawEvent, a metrics.EventAnalysis) map[string]Metric {
	result := map[string]Metric{}
	refAll := refsFor(events, func(metrics.Event) bool { return true })
	var first, last time.Time
	var schedulerUS float64
	completedByChunk := map[string]int{}
	rejectedChunks := map[string]bool{}
	quarantinedAt, revokedAt := map[string]time.Time{}, map[string]time.Time{}
	firstFault, deprioritizedAt := map[string]time.Time{}, map[string]time.Time{}
	newAssignmentsExcluded := 0
	degradedDiversity := 0
	verifiedErasureShards := 0.0
	cryptoTimingComplete := false
	cryptoTimingNS := 0.0
	var resumedAt, firstPostResume time.Time
	resumeVerifiedChunks := 0
	predicted := map[string]bool{}
	operationallyDeprioritized := map[string]bool{}
	for _, re := range events {
		e := re.Event
		if first.IsZero() || e.Timestamp.Before(first) {
			first = e.Timestamp
		}
		if e.Timestamp.After(last) {
			last = e.Timestamp
		}
		if e.Type == "assignment" {
			schedulerUS += number(e.Metrics["scheduler_decision_us"])
			if (quarantinedAt[e.AgentID].IsZero() || e.Timestamp.Before(quarantinedAt[e.AgentID])) && (revokedAt[e.AgentID].IsZero() || e.Timestamp.Before(revokedAt[e.AgentID])) {
				// eligible at assignment time
			} else {
				newAssignmentsExcluded++
			}
			if strings.Contains(e.Reason, "diversity") && (strings.Contains(e.Reason, "degraded") || strings.Contains(e.Reason, "relaxed")) {
				degradedDiversity++
			}
			if !resumedAt.IsZero() && firstPostResume.IsZero() {
				firstPostResume = e.Timestamp
			}
		}
		if e.Type == "result" {
			key := e.SessionID + "/" + strconv.Itoa(e.ChunkIndex)
			if e.Status == "completed" {
				completedByChunk[key]++
			}
			if e.Status == "rejected" {
				rejectedChunks[key] = true
				if oracleClass(s.Oracle, e.AgentID) == "security" && firstFault[e.AgentID].IsZero() {
					firstFault[e.AgentID] = e.Timestamp
				}
			}
		}
		if e.Type == "agent_state_transition" {
			if e.Status == "deprioritized" && strings.HasPrefix(e.Reason, "operational_evidence:") {
				operationallyDeprioritized[e.AgentID] = true
			}
			if e.Status == "deprioritized" && strings.HasPrefix(e.Reason, "security_evidence:") && deprioritizedAt[e.AgentID].IsZero() {
				deprioritizedAt[e.AgentID] = e.Timestamp
				predicted[e.AgentID] = true
			}
			if e.Status == "quarantined" && quarantinedAt[e.AgentID].IsZero() {
				quarantinedAt[e.AgentID] = e.Timestamp
				predicted[e.AgentID] = true
			}
		}
		if e.Type == "quarantine" && quarantinedAt[e.AgentID].IsZero() {
			quarantinedAt[e.AgentID] = e.Timestamp
			predicted[e.AgentID] = true
		}
		if e.Type == "agent_revocation_enforced" && revokedAt[e.AgentID].IsZero() {
			revokedAt[e.AgentID] = e.Timestamp
		}
		if e.Type == "session_resumed" {
			resumedAt = e.Timestamp
			resumeVerifiedChunks = int(number(e.Metrics["verified_chunks"]))
		}
		if e.Type == "final" {
			verifiedErasureShards = number(e.Metrics["verified_erasure_shards_used"])
			if complete, ok := e.Metrics["receiver_crypto_timing_complete"].(bool); ok && complete && e.Metrics["receiver_crypto_timing_scope"] == "v2_chunk_payload_blake3_chunk_hmac_final_blake3_excludes_io" {
				chunkHash, hashOK := e.Metrics["receiver_chunk_hash_nanoseconds"]
				chunkAuth, authOK := e.Metrics["receiver_chunk_auth_nanoseconds"]
				finalHash, finalOK := e.Metrics["receiver_final_hash_nanoseconds"]
				if hashOK && authOK && finalOK && number(chunkHash) >= 0 && number(chunkAuth) >= 0 && number(finalHash) >= 0 {
					cryptoTimingComplete = true
					cryptoTimingNS = number(chunkHash) + number(chunkAuth) + number(finalHash)
				}
			}
		}
	}
	completionMS := float64(last.Sub(first).Milliseconds())
	result["transfer_completion_time"] = measured(completionMS, "ms", "last audit-event timestamp minus first audit-event timestamp", refAll)
	result["verified_throughput"] = measured(a.VerifiedThroughput, "Mbit/s", "accepted verified bytes divided by audit-event run duration", refsFor(events, func(e metrics.Event) bool { return e.Type == "result" || e.Type == "final" }))
	finalRate := 0.0
	if a.FinalVerified {
		finalRate = 1
	}
	result["successful_final_reconstruction_rate"] = measured(finalRate, "ratio", "1 when the authenticated final event is verified, otherwise 0", refsFor(events, func(e metrics.Event) bool { return e.Type == "final" }))
	if cryptoTimingComplete {
		result["cryptographic_verification_time"] = measured(cryptoTimingNS/1e6, "ms", "Receiver timed v2 payload BLAKE3 writes, chunk HMAC checks, and final BLAKE3 writes; excludes disk/network IO, status/receipt signing and other crypto", refsFor(events, func(e metrics.Event) bool { return e.Type == "final" }))
	} else {
		result["cryptographic_verification_time"] = notApplicable("authenticated, complete v2 Receiver crypto timers unavailable (including restart or v3/v4 runs)", "requires signed Receiver status v5 and a final audit event carrying complete timers")
	}
	result["operationally_deprioritized_agents"] = measured(float64(len(operationallyDeprioritized)), "count", "distinct Agents with operational_evidence deprioritization; not a security detection", refsFor(events, func(e metrics.Event) bool {
		return e.Type == "agent_state_transition" && strings.HasPrefix(e.Reason, "operational_evidence:")
	}))
	result["coordination_scheduling_time"] = measured(schedulerUS/1000, "ms", "sum of scheduler_decision_us on assignment events", refsFor(events, func(e metrics.Event) bool { return e.Type == "assignment" }))
	result["retransmitted_or_reassigned_bytes"] = measured(float64(a.RetransmittedBytes), "bytes", "sum of assignment bytes where attempt > 1", refsFor(events, func(e metrics.Event) bool { return e.Type == "assignment" && e.Attempt > 1 }))
	duplicates := 0
	for _, count := range completedByChunk {
		if count > 1 {
			duplicates += count - 1
		}
	}
	result["duplicate_verified_downloads"] = measured(float64(duplicates), "count", "completed results after the first verified completion for the same session/chunk", refsFor(events, func(e metrics.Event) bool { return e.Type == "result" && e.Status == "completed" }))
	result["fault_to_deprioritisation_time"] = latencyMetric(firstFault, deprioritizedAt, "first attributable security rejection to deprioritized transition", events)
	result["fault_to_quarantine_time"] = latencyMetric(firstFault, quarantinedAt, "first attributable security rejection to quarantine", events)
	missing := 0
	for id := range firstFault {
		if quarantinedAt[id].IsZero() {
			missing++
		}
	}
	result["security_fault_agents_observed"] = measured(float64(len(firstFault)), "count", "Agents with attributable security rejection; latency denominator", refAll)
	result["security_fault_agents_not_quarantined"] = measured(float64(missing), "count", "Observed fault Agents without quarantine by run end; right-censored, never zero-latency", refAll)
	if len(rejectedChunks) == 0 {
		result["selective_reassignment_success_rate"] = notApplicable("no rejected chunk required reassignment", "successful reassigned chunks / rejected chunks")
	} else {
		result["selective_reassignment_success_rate"] = measured(float64(a.ReassignmentSuccesses)/float64(len(rejectedChunks)), "ratio", "rejected chunks later completed by a different Agent divided by distinct rejected chunks", refsFor(events, func(e metrics.Event) bool { return e.Type == "result" }))
	}
	result["assignments_to_quarantined_or_revoked_agents"] = measured(float64(newAssignmentsExcluded), "count", "assignments timestamped after that Agent's quarantine or revocation event", refsFor(events, func(e metrics.Event) bool {
		return e.Type == "assignment" || e.Type == "quarantine" || e.Type == "agent_revocation_enforced"
	}))
	classificationMetrics(result, s.Oracle, predicted, events)
	if resumedAt.IsZero() {
		result["restart_resume_recovery_time"] = notApplicable("no session_resumed event", "first post-resume assignment minus session_resumed timestamp")
		result["resume_bytes_avoided"] = notApplicable("no session_resumed event", "verified chunks restored from checkpoint multiplied by chunk size")
	} else {
		if firstPostResume.IsZero() {
			result["restart_resume_recovery_time"] = notApplicable("session resumed but no later assignment was observed", "first post-resume assignment minus session_resumed timestamp")
		} else {
			result["restart_resume_recovery_time"] = measured(float64(firstPostResume.Sub(resumedAt).Milliseconds()), "ms", "first post-resume assignment minus session_resumed timestamp", refsFor(events, func(e metrics.Event) bool { return e.Type == "session_resumed" || e.Type == "assignment" }))
		}
		result["resume_bytes_avoided"] = measured(float64(resumeVerifiedChunks)*float64(s.ChunkSize), "bytes", "session_resumed verified_chunks multiplied by declared chunk_size_bytes", refsFor(events, func(e metrics.Event) bool { return e.Type == "session_resumed" }))
	}
	if s.Features.StorageProfile != "erasure-coded" {
		result["erasure_reconstruction_success"] = notApplicable("storage profile is not erasure-coded", "verified final event under erasure-coded profile")
		result["erasure_reconstruction_failure"] = notApplicable("storage profile is not erasure-coded", "1 minus erasure reconstruction success")
		result["verified_erasure_shards_used"] = notApplicable("storage profile is not erasure-coded", "verified erasure shard count")
	} else {
		result["erasure_reconstruction_success"] = measured(finalRate, "ratio", "authenticated final verification under declared erasure-coded profile", refsFor(events, func(e metrics.Event) bool { return e.Type == "final" }))
		result["erasure_reconstruction_failure"] = measured(1-finalRate, "ratio", "1 minus authenticated erasure reconstruction success", refsFor(events, func(e metrics.Event) bool { return e.Type == "final" }))
		result["verified_erasure_shards_used"] = measured(verifiedErasureShards, "count", "sum of Receiver erasure-group verified_shards recorded by the Coordinator final event", refsFor(events, func(e metrics.Event) bool { return e.Type == "final" }))
	}
	if !s.Features.DiversityEnabled {
		result["degraded_diversity_events"] = notApplicable("diversity scheduling is disabled", "assignment reasons containing degraded/relaxed diversity")
	} else {
		result["degraded_diversity_events"] = measured(float64(degradedDiversity), "count", "assignment reasons containing degraded or relaxed diversity", refsFor(events, func(e metrics.Event) bool { return e.Type == "assignment" }))
	}
	return result
}

func classificationMetrics(out map[string]Metric, oracle Oracle, predicted map[string]bool, events []rawEvent) {
	if !oracle.Available || len(oracle.Agents) == 0 {
		for _, name := range []string{"suspicious_agent_precision", "suspicious_agent_recall", "suspicious_agent_false_positive_rate"} {
			out[name] = notApplicable("fault oracle unavailable or insufficient", "offline comparison of suspicious transitions with oracle classes")
		}
		return
	}
	tp, fp, tn, fn := 0, 0, 0, 0
	for _, agent := range oracle.Agents {
		positive := agent.Class == "security"
		detected := predicted[agent.AgentID]
		switch {
		case positive && detected:
			tp++
		case positive:
			fn++
		case detected:
			fp++
		default:
			tn++
		}
	}
	refs := refsFor(events, func(e metrics.Event) bool { return e.Type == "agent_state_transition" || e.Type == "quarantine" })
	if tp+fp == 0 {
		out["suspicious_agent_precision"] = notApplicable("no Agent was identified as suspicious", "TP / (TP + FP)")
	} else {
		out["suspicious_agent_precision"] = measured(float64(tp)/float64(tp+fp), "ratio", "TP / (TP + FP), security-class oracle only", refs)
	}
	if tp+fn == 0 {
		out["suspicious_agent_recall"] = notApplicable("oracle contains no security-class Agent", "TP / (TP + FN)")
	} else {
		out["suspicious_agent_recall"] = measured(float64(tp)/float64(tp+fn), "ratio", "TP / (TP + FN), security-class oracle only", refs)
	}
	if fp+tn == 0 {
		out["suspicious_agent_false_positive_rate"] = notApplicable("oracle contains no non-security Agent", "FP / (FP + TN)")
	} else {
		out["suspicious_agent_false_positive_rate"] = measured(float64(fp)/float64(fp+tn), "ratio", "FP / (FP + TN); operational and slow-honest Agents are negatives", refs)
	}
}

func latencyMetric(start, end map[string]time.Time, derivation string, events []rawEvent) Metric {
	var values []float64
	for agent, began := range start {
		if finished := end[agent]; !finished.IsZero() && !finished.Before(began) {
			values = append(values, float64(finished.Sub(began).Milliseconds()))
		}
	}
	if len(values) == 0 {
		return notApplicable("no attributable security fault followed by the required transition", derivation)
	}
	sort.Float64s(values)
	return measured(values[len(values)/2], "ms", derivation+" (median across attributable Agents)", refsFor(events, func(e metrics.Event) bool {
		return e.Type == "result" || e.Type == "agent_state_transition" || e.Type == "quarantine"
	}))
}

func measured(v float64, unit, derivation string, refs []string) Metric {
	return Metric{Applicability: "measured", Value: &v, Unit: unit, Derivation: derivation, TraceRefs: refs}
}
func notApplicable(reason, derivation string) Metric {
	return Metric{Applicability: "not_applicable", Reason: reason, Derivation: derivation}
}

func refsFor(events []rawEvent, include func(metrics.Event) bool) []string {
	refs := make([]string, 0, 8)
	for _, e := range events {
		if !include(e.Event) {
			continue
		}
		ref := fmt.Sprintf("raw/events.jsonl#line=%d", e.Line)
		if e.Event.TraceID != "" {
			ref += ";trace_id=" + e.Event.TraceID
		}
		refs = append(refs, ref)
		if len(refs) == 32 {
			break
		}
	}
	return refs
}

func oracleClass(oracle Oracle, agentID string) string {
	for _, a := range oracle.Agents {
		if a.AgentID == agentID {
			return a.Class
		}
	}
	return ""
}
func number(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case json.Number:
		f, _ := n.Float64()
		return f
	}
	return 0
}

func readEvents(path string) ([]rawEvent, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []rawEvent
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	line := 0
	for scanner.Scan() {
		line++
		var e metrics.Event
		if err := json.Unmarshal(scanner.Bytes(), &e); err != nil {
			return nil, fmt.Errorf("decode event line %d: %w", line, err)
		}
		out = append(out, rawEvent{e, line})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("event log is empty")
	}
	return out, nil
}

func copyRawArtifacts(source, destination string) ([]Artifact, error) {
	var artifacts []Artifact
	for _, name := range rawArtifactNames {
		src := filepath.Join(source, name)
		info, err := os.Stat(src)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("artifact %s is not a regular file", name)
		}
		dst := filepath.Join(destination, name)
		if err := copyExclusive(src, dst); err != nil {
			return nil, err
		}
		digest, size, err := digestFile(dst)
		if err != nil {
			return nil, err
		}
		artifacts = append(artifacts, Artifact{Path: filepath.ToSlash(filepath.Join("raw", name)), SHA256: digest, SizeBytes: size, ImmutableAfterRun: true})
	}
	sort.Slice(artifacts, func(i, j int) bool { return artifacts[i].Path < artifacts[j].Path })
	return artifacts, nil
}

func copyExclusive(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func digestFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func newRunID(scenario, mode string, seed int64, repetition int) (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	clean := func(v string) string {
		return strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
				return r
			}
			return '-'
		}, v)
	}
	return fmt.Sprintf("%s-%s-seed%d-r%02d-%s-%s", clean(scenario), clean(mode), seed, repetition, time.Now().UTC().Format("20060102T150405.000000000Z"), hex.EncodeToString(b)), nil
}

func scanBundleForSecrets(bundle ResultBundle, rawDir string) error {
	patterns := []string{"BEGIN PRIVATE KEY", "TRANSFER_SECRET=", "local-emulation-secret-", "bearer ", "data_key\"", "session_key\""}
	data, _ := json.Marshal(bundle)
	lower := strings.ToLower(string(data))
	for _, p := range patterns {
		if strings.Contains(lower, strings.ToLower(p)) {
			return fmt.Errorf("secret-like material rejected from result bundle: %s", p)
		}
	}
	entries, _ := os.ReadDir(rawDir)
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(rawDir, entry.Name()))
		if err != nil {
			return err
		}
		lower = strings.ToLower(string(data))
		for _, p := range patterns {
			if strings.Contains(lower, strings.ToLower(p)) {
				return fmt.Errorf("secret-like material rejected from raw artifact %s", entry.Name())
			}
		}
	}
	return nil
}

func readJSON(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	return json.Unmarshal(data, value)
}

func writeJSONExclusive(path string, value any) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

func writeSummaryExclusive(path string, bundle ResultBundle) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	fmt.Fprintf(f, "# Controlled experiment run %s\n\n", bundle.RunID)
	fmt.Fprintf(f, "Evidence class: **%s** (not VM-to-VM validation)\n\n", bundle.EvidenceClass)
	fmt.Fprintf(f, "Scenario: `%s`; mode: `%s`; seed: `%d`; validity: **%s**.\n\n", bundle.ScenarioID, bundle.Mode, bundle.Seed, bundle.Validity.Status)
	fmt.Fprintln(f, "| Metric | Value | Applicability |")
	fmt.Fprintln(f, "|---|---:|---|")
	keys := make([]string, 0, len(bundle.Metrics))
	for key := range bundle.Metrics {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		m := bundle.Metrics[key]
		value := "N/A"
		if m.Value != nil {
			value = fmt.Sprintf("%.6g %s", *m.Value, m.Unit)
		}
		fmt.Fprintf(f, "| %s | %s | %s |\n", key, value, m.Applicability)
	}
	fmt.Fprintln(f, "\nKnown limitations:")
	for _, limitation := range bundle.KnownLimitations {
		fmt.Fprintf(f, "\n- %s\n", limitation)
	}
	return nil
}
