package evaluation

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/metrics"
)

func testScenario() Scenario {
	return Scenario{
		SchemaVersion: ScenarioSchemaV1, ScenarioID: "corruption", Family: "integrity-fault", Description: "test", Environment: EvidenceClass,
		Input: InputProfile{Generator: "deterministic-pattern-v1", SizeBytes: 1 << 20, ContentSeed: 11}, ChunkSize: 256 << 10,
		Agents:    []Agent{{AgentID: "evil-agent", ReplicaSet: "r1", FailureDomain: "d1", Concurrency: 2}, {AgentID: "normal-agent", ReplicaSet: "r1", FailureDomain: "d2", Concurrency: 2}},
		Modes:     []string{"performance-only", "verification-only", "dual-trust-adaptive", "dual-trust-adaptive-prediction"},
		FaultPlan: []Fault{{FaultID: "corrupt-1", Kind: "corrupted_payload", AgentID: "evil-agent", Class: "security", Rate: 1}}, Repetitions: 2,
		Runtime:  RuntimeSettings{LeaseMS: 2000, TimeoutMS: 30000, RetryLimit: 8, TickMS: 250, Concurrency: 2},
		Features: FeatureProfile{MerkleMode: "full-list", CapabilityMode: "disabled", IdentityMode: "legacy-authenticated", StorageProfile: "replicated", NetworkProfile: "loopback-controlled"},
		Seed:     24018566, Oracle: Oracle{Available: true, Agents: []OracleAgent{{AgentID: "evil-agent", Class: "security", Label: "malicious"}, {AgentID: "normal-agent", Class: "healthy", Label: "honest"}}},
	}
}

func TestDeterministicPlanAndBaselineIsolation(t *testing.T) {
	s := testScenario()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	a, b := s.RuntimePlan("scenario.json"), s.RuntimePlan("scenario.json")
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Fatal("same scenario did not produce deterministic plan")
	}
	if strings.Contains(string(ja), "fault_oracle") || strings.Contains(string(ja), "\"label\"") {
		t.Fatal("runtime plan leaked evaluation oracle")
	}
	if len(a.Runs) != len(s.Modes)*s.Repetitions {
		t.Fatalf("unexpected run count %d", len(a.Runs))
	}
	digest := a.Runs[0].ConfigurationDigest
	for _, run := range a.Runs {
		if run.ConfigurationDigest != digest || run.Input != s.Input || run.ChunkSize != s.ChunkSize {
			t.Fatal("baseline fixed configuration changed")
		}
		if run.Mode == "dual-trust-adaptive-prediction" && (!run.PredictionEnabled || run.SchedulerMode != "dual-trust-adaptive") {
			t.Fatal("prediction comparison not isolated")
		}
		if run.Mode != "dual-trust-adaptive-prediction" && run.PredictionEnabled {
			t.Fatal("prediction accidentally enabled in base mode")
		}
	}
}

func TestMetricDerivationDistinguishesOperationalAgent(t *testing.T) {
	s := testScenario()
	s.Oracle.Agents = append(s.Oracle.Agents, OracleAgent{AgentID: "slow-agent", Class: "operational", Label: "slow_honest"})
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	events := []rawEvent{
		{metrics.Event{Timestamp: base, Type: "assignment", SessionID: "s", ChunkIndex: 0, Attempt: 1, AgentID: "evil-agent", Bytes: 100, Metrics: map[string]any{"scheduler_decision_us": float64(40)}}, 1},
		{metrics.Event{Timestamp: base.Add(time.Millisecond), Type: "result", SessionID: "s", ChunkIndex: 0, Attempt: 1, AgentID: "evil-agent", Status: "rejected", Reason: "hash_mismatch", Bytes: 100}, 2},
		{metrics.Event{Timestamp: base.Add(2 * time.Millisecond), Type: "agent_state_transition", AgentID: "evil-agent", Status: "deprioritized", Reason: "security_evidence:hash_mismatch"}, 3},
		{metrics.Event{Timestamp: base.Add(3 * time.Millisecond), Type: "quarantine", AgentID: "evil-agent", Status: "quarantined"}, 4},
		{metrics.Event{Timestamp: base.Add(4 * time.Millisecond), Type: "assignment", SessionID: "s", ChunkIndex: 0, Attempt: 2, AgentID: "normal-agent", Bytes: 100}, 5},
		{metrics.Event{Timestamp: base.Add(5 * time.Millisecond), Type: "result", SessionID: "s", ChunkIndex: 0, Attempt: 2, AgentID: "normal-agent", Status: "completed", Bytes: 100}, 6},
		{metrics.Event{Timestamp: base.Add(6 * time.Millisecond), Type: "final", Status: "verified", Bytes: 100}, 7},
	}
	out := deriveMetrics(s, events, metrics.EventAnalysis{VerifiedThroughput: 1.2, RetransmittedBytes: 100, ReassignmentSuccesses: 1, FinalVerified: true})
	assertValue(t, out["fault_to_deprioritisation_time"], 1)
	assertValue(t, out["fault_to_quarantine_time"], 2)
	assertValue(t, out["selective_reassignment_success_rate"], 1)
	assertValue(t, out["suspicious_agent_precision"], 1)
	assertValue(t, out["suspicious_agent_recall"], 1)
	assertValue(t, out["suspicious_agent_false_positive_rate"], 0)
	assertValue(t, out["assignments_to_quarantined_or_revoked_agents"], 0)
}

func TestValidateRejectsMalformedAndTamperedBundle(t *testing.T) {
	dir := t.TempDir()
	raw := filepath.Join(dir, "raw")
	if err := os.Mkdir(raw, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(raw, "events.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	digest, size, _ := digestFile(path)
	s := testScenario()
	now := time.Now().UTC()
	b := ResultBundle{SchemaVersion: ResultSchemaV1, EvidenceClass: EvidenceClass, RunID: "run", ScenarioID: s.ScenarioID, ScenarioFamily: s.Family, Seed: 1, ConfigurationDigest: s.NormalizedConfigurationDigest(), InputSHA256: strings.Repeat("a", 64), InputSizeBytes: 1, StartedAt: now, EndedAt: now.Add(time.Second), Mode: "performance-only", FixedConfiguration: s.FixedConfiguration(), Metrics: map[string]Metric{}, Artifacts: []Artifact{{Path: "raw/events.jsonl", SHA256: digest, SizeBytes: size, ImmutableAfterRun: true}}, Validity: Validity{Status: "valid", EventChainValid: true, AuditMACValid: true, FinalHashVerified: true}}
	bundlePath := filepath.Join(dir, "result-bundle.json")
	if err := WriteJSON(bundlePath, b); err != nil {
		t.Fatal(err)
	}
	_, problems := ValidateBundle(bundlePath)
	if len(problems) == 0 {
		t.Fatal("malformed bundle accepted")
	}
	for _, name := range requiredMetrics {
		b.Metrics[name] = notApplicable("test", "test derivation")
	}
	for len(b.Artifacts) < 4 {
		b.Artifacts = append(b.Artifacts, b.Artifacts[0])
		b.Artifacts[len(b.Artifacts)-1].Path = "raw/missing" + string(rune('0'+len(b.Artifacts)))
	}
	if err := WriteJSON(bundlePath, b); err != nil {
		t.Fatal(err)
	}
	_, problems = ValidateBundle(bundlePath)
	if len(problems) == 0 {
		t.Fatal("missing/tampered artifacts accepted")
	}
}

func TestLegacyEvidenceClassificationPreservesEveryRecord(t *testing.T) {
	root := t.TempDir()
	legacy := filepath.Join(root, "legacy")
	bad := filepath.Join(root, "bad")
	_ = os.Mkdir(legacy, 0o700)
	_ = os.Mkdir(bad, 0o700)
	_ = os.WriteFile(filepath.Join(legacy, "result.json"), []byte(`{"result":"PASS"}`), 0o600)
	_ = os.WriteFile(filepath.Join(bad, "result.json"), []byte(`{broken`), 0o600)
	report, err := ScanEvidence(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Records) != 2 || report.Counts.LegacyIncompleteValidityMetadata != 1 || report.Counts.UnreadableUnparseable != 1 {
		t.Fatalf("unexpected classification: %+v", report)
	}
}

func TestSecretLeakageRejected(t *testing.T) {
	raw := t.TempDir()
	_ = os.WriteFile(filepath.Join(raw, "log.json"), []byte("BEGIN PRIVATE KEY"), 0o600)
	if err := scanBundleForSecrets(ResultBundle{}, raw); err == nil {
		t.Fatal("private key marker accepted")
	}
	clean := t.TempDir()
	_ = os.WriteFile(filepath.Join(clean, "log.json"), []byte(`{"secret":"redacted"}`), 0o600)
	if err := scanBundleForSecrets(ResultBundle{}, clean); err != nil {
		t.Fatalf("redacted record rejected: %v", err)
	}
}

func TestAggregationKeepsIncompatibleDigestsSeparate(t *testing.T) {
	a := summarize([]float64{1, 2, 3, 4})
	if a.Count != 4 || a.Minimum != 1 || a.Maximum != 4 || a.Median != 2.5 || a.P25 != 1.75 || a.P75 != 3.25 {
		t.Fatalf("bad distribution: %+v", a)
	}
	s1, s2 := testScenario(), testScenario()
	s2.ChunkSize /= 2
	if s1.NormalizedConfigurationDigest() == s2.NormalizedConfigurationDigest() {
		t.Fatal("incompatible configurations share a digest")
	}
	aBundle := ResultBundle{ScenarioFamily: s1.Family, ConfigurationDigest: s1.NormalizedConfigurationDigest()}
	bBundle := ResultBundle{ScenarioFamily: s2.Family, ConfigurationDigest: s2.NormalizedConfigurationDigest()}
	if Compatible(aBundle, bBundle) {
		t.Fatal("incompatible bundles accepted for aggregation")
	}
}

func TestFinalizeProducesVerifiableAppendOnlyBundle(t *testing.T) {
	s := testScenario()
	s.Modes = []string{"dual-trust-adaptive"}
	s.FaultPlan = nil
	s.Oracle = Oracle{Available: true, Agents: []OracleAgent{{AgentID: "evil-agent", Class: "healthy", Label: "honest"}, {AgentID: "normal-agent", Class: "healthy", Label: "honest"}}}
	raw, output := t.TempDir(), t.TempDir()
	scenarioPath := filepath.Join(t.TempDir(), "scenario.json")
	data, _ := json.Marshal(s)
	if err := os.WriteFile(scenarioPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	key := []byte("test-only-audit-key")
	recorder, err := metrics.NewRecorderWithKey(filepath.Join(raw, "events.jsonl"), key)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC()
	_ = recorder.Emit(metrics.Event{Timestamp: start, Type: "assignment", SessionID: "s", ChunkIndex: 0, Attempt: 1, AgentID: "normal-agent", Bytes: 1 << 20, Metrics: map[string]any{"scheduler_decision_us": int64(10)}})
	_ = recorder.Emit(metrics.Event{Timestamp: start.Add(time.Millisecond), Type: "result", SessionID: "s", ChunkIndex: 0, Attempt: 1, AgentID: "normal-agent", Status: "completed", Bytes: 1 << 20})
	_ = recorder.Emit(metrics.Event{Timestamp: start.Add(2 * time.Millisecond), Type: "final", SessionID: "s", Status: "verified", Bytes: 1 << 20})
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	eventFile, _ := os.Open(filepath.Join(raw, "events.jsonl"))
	analysis, err := metrics.AnalyzeJSONLWithAuditKey(eventFile, nil, key)
	_ = eventFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, value any) {
		t.Helper()
		if err := WriteJSON(filepath.Join(raw, name), value); err != nil {
			t.Fatal(err)
		}
	}
	write("analysis.json", analysis)
	write("result.json", legacyResult{StartedAt: start, EndedAt: start.Add(2 * time.Millisecond), HashMatch: true, CompletedAll: true, FailedZero: true, Result: "PASS", FileSizeBytes: 1 << 20})
	write("experiment-profile.json", legacyProfile{GitCommit: "revision", TestFileSHA256: strings.Repeat("a", 64), RandomSeed: s.Seed})
	directory, _, err := Finalize(FinalizeOptions{ScenarioPath: scenarioPath, RawRunDirectory: raw, OutputRoot: output, Mode: "dual-trust-adaptive", Seed: s.Seed, Repetition: 1})
	if err != nil {
		t.Fatal(err)
	}
	_, problems := ValidateBundle(filepath.Join(directory, "result-bundle.json"))
	if len(problems) > 0 {
		t.Fatalf("final bundle did not validate: %v", problems)
	}
	_, problems = AuthenticateBundle(filepath.Join(directory, "result-bundle.json"), key)
	if len(problems) > 0 {
		t.Fatalf("correct external audit key failed: %v", problems)
	}
	scan, scanErr := ScanEvidence(directory)
	if scanErr != nil || scan.Counts.IntegrityOnly != 1 || scan.Counts.ValidFullyVerifiable != 0 {
		t.Fatalf("unkeyed scan overstated authentication: %+v %v", scan, scanErr)
	}
	second, _, err := Finalize(FinalizeOptions{ScenarioPath: scenarioPath, RawRunDirectory: raw, OutputRoot: output, Mode: "dual-trust-adaptive", Seed: s.Seed, Repetition: 1})
	if err != nil {
		t.Fatal(err)
	}
	if second == directory {
		t.Fatal("run bundle was overwritten")
	}
}

func assertValue(t *testing.T, metric Metric, want float64) {
	t.Helper()
	if metric.Value == nil || *metric.Value != want {
		t.Fatalf("metric=%+v want=%v", metric, want)
	}
}
