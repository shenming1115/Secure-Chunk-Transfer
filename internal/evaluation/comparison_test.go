package evaluation

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func comparisonManagerFixture(t *testing.T) *ComparisonManager {
	t.Helper()
	root := t.TempDir()
	project, bin := filepath.Join(root, "project"), filepath.Join(root, "bin")
	for _, dir := range []string{"cmd/demo", "internal/demo"} {
		if err := os.MkdirAll(filepath.Join(project, dir), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(project, dir, "code.go"), []byte("package demo\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"go.mod", "go.sum"} {
		if err := os.WriteFile(filepath.Join(project, name), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	for _, name := range []string{"transfer-batch", "agent", "nats-server"} {
		if err := os.WriteFile(filepath.Join(bin, name+suffix), []byte("fixture-binary"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := NewComparisonManager(ComparisonOptions{WorkRoot: filepath.Join(root, "jobs"), ProjectRoot: project, BinaryDirectory: bin, NATSServer: filepath.Join(bin, "nats-server"+suffix), RunTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m
}

func TestComparisonRetainsEveryOutcomeAndMetricDenominator(t *testing.T) {
	m := comparisonManagerFixture(t)
	m.executor = func(ctx context.Context, x comparisonExecution) ComparisonAttempt {
		a := x.Attempt
		a.State = "completed"
		a.FinalHashVerified = true
		a.IndependentReceiverAttestation = true
		a.AuditAuthenticated = true
		a.Metrics = comparisonUnavailableMetrics("no sample")
		a.Exposure.Assessment = "insufficient_exposure"
		if a.Index == 1 {
			a.State = "timed_out"
			a.Reason = "run_deadline"
			a.FinalHashVerified = false
		}
		if a.Index == 2 {
			a.State = "failed"
			a.Reason = "runner_failed"
			a.FinalHashVerified = false
		}
		return a
	}
	j, err := m.Start(context.Background(), ComparisonRequest{Scenario: "malicious", Seed: 77, Repetitions: 1})
	if err != nil {
		t.Fatal(err)
	}
	j, err = m.Wait(context.Background(), j.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(j.Attempts) != 3 || j.State != "completed_with_failures" {
		t.Fatalf("discarded attempt %+v", j)
	}
	for _, g := range j.Summaries {
		if g.Planned != 1 || g.CompletionDenominator != 1 || g.InsufficientExposure != 1 {
			t.Fatalf("lost denominator %+v", g)
		}
		for _, metric := range g.Metrics {
			if metric.Distribution != nil || metric.UnavailableAttempts != 1 || metric.TotalPlannedAttempts != 1 {
				t.Fatalf("missing measurement became zero %+v", metric)
			}
		}
	}
	for _, format := range []string{"json", "csv", "md"} {
		data, err := m.Export(j.ID, format)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), "timed_out") || !strings.Contains(string(data), "runner_failed") || !strings.Contains(string(data), "insufficient_exposure") {
			t.Fatalf("%s filtered failed/exposure rows", format)
		}
		if strings.Contains(string(data), m.options.WorkRoot) || strings.Contains(string(data), m.options.BinaryDirectory) || strings.Contains(string(data), "report-auth.key") {
			t.Fatalf("%s leaked private root", format)
		}
	}
}

func TestComparisonCancelAwaitsExecutorAndRetainsUnstartedAttempts(t *testing.T) {
	m := comparisonManagerFixture(t)
	entered, cleanup := make(chan struct{}), make(chan struct{})
	m.executor = func(ctx context.Context, x comparisonExecution) ComparisonAttempt {
		close(entered)
		<-ctx.Done()
		time.Sleep(20 * time.Millisecond)
		close(cleanup)
		a := x.Attempt
		a.State = "aborted"
		a.Reason = "cancelled"
		return a
	}
	j, err := m.Start(context.Background(), ComparisonRequest{})
	if err != nil {
		t.Fatal(err)
	}
	<-entered
	if _, err = m.Start(context.Background(), ComparisonRequest{}); !errors.Is(err, ErrComparisonBusy) {
		t.Fatalf("parallel job admitted: %v", err)
	}
	m.Close()
	select {
	case <-cleanup:
	default:
		t.Fatal("Close returned before child cleanup")
	}
	j, err = m.Snapshot(j.ID)
	if err != nil || j.State != "aborted" {
		t.Fatalf("cancel not persisted %+v %v", j, err)
	}
	if j.Attempts[0].State != "aborted" || j.Attempts[1].State != "not_started" || j.Attempts[2].State != "not_started" {
		t.Fatalf("cancel erased planned rows %+v", j.Attempts)
	}
	reopened, err := NewComparisonManager(m.options)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	restored, err := reopened.Snapshot(j.ID)
	if err != nil || restored.State != "aborted" || len(restored.Attempts) != 3 {
		t.Fatalf("restart altered stopped job %+v %v", restored, err)
	}
}

func TestComparisonInputAndFaultSeedsAreExplicitAndFingerprintChangesDetected(t *testing.T) {
	m := comparisonManagerFixture(t)
	m.executor = func(ctx context.Context, x comparisonExecution) ComparisonAttempt {
		a := x.Attempt
		hash, err := comparisonFileHash(filepath.Join(x.SourceRoot, "input.bin"))
		if err != nil {
			t.Error(err)
		}
		a.SourceSHA256 = hash
		a.State = "completed"
		return a
	}
	j, err := m.Start(context.Background(), ComparisonRequest{Seed: 99, Repetitions: 2})
	if err != nil {
		t.Fatal(err)
	}
	j, err = m.Wait(context.Background(), j.ID)
	if err != nil {
		t.Fatal(err)
	}
	if j.Configuration.InputSeed != 99 {
		t.Fatal("input seed mislabeled")
	}
	for _, a := range j.Attempts {
		if a.SourceSHA256 != j.Fingerprints.SourceSHA256 || a.Seed != 99+int64(a.Repetition)-1 {
			t.Fatalf("unreplayable seed/source %+v", a)
		}
		if a.EffectiveConfigurationSHA256 == "" || a.AdaptiveNetwork != (a.Mode == "safe-network-adaptive") || (a.SelectionStrategy == "round-robin") != (a.Mode == "round-robin-fixed") {
			t.Fatalf("incorrect baseline mode configuration %+v", a)
		}
	}
	before := j.Fingerprints.CodeSHA256
	if err = os.WriteFile(filepath.Join(m.options.ProjectRoot, "cmd", "demo", "code.go"), []byte("package changed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	after, err := m.comparisonFingerprints(j.Configuration)
	if err != nil || after.CodeSHA256 == before {
		t.Fatalf("code fingerprint missed changed source %v", err)
	}
	if _, err = m.Start(context.Background(), ComparisonRequest{Repetitions: 4}); err == nil {
		t.Fatal("unbounded repetitions accepted")
	}
}

func TestComparisonSingleOwnerReadOnlyExportDoesNotInterruptLiveJob(t *testing.T) {
	m := comparisonManagerFixture(t)
	entered := make(chan struct{})
	m.executor = func(ctx context.Context, x comparisonExecution) ComparisonAttempt {
		close(entered)
		<-ctx.Done()
		a := x.Attempt
		a.State = "aborted"
		return a
	}
	j, err := m.Start(context.Background(), ComparisonRequest{Scenario: "malicious"})
	if err != nil {
		t.Fatal(err)
	}
	<-entered
	if _, err = NewComparisonManager(m.options); !errors.Is(err, ErrComparisonBusy) {
		t.Fatalf("second writer admitted: %v", err)
	}
	readOptions := m.options
	readOptions.ReadOnly = true
	reader, err := NewComparisonManager(readOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	read, err := reader.Snapshot(j.ID)
	if err != nil || read.State != "running" {
		t.Fatalf("read-only export interrupted live job: %+v %v", read, err)
	}
	if _, err = reader.Start(context.Background(), ComparisonRequest{}); err == nil {
		t.Fatal("read-only manager launched job")
	}
	m.Close()
	if _, err = m.Start(context.Background(), ComparisonRequest{}); err == nil {
		t.Fatal("closed manager launched job")
	}
	read, err = m.Snapshot(j.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range read.Summaries {
		if group.ExpectedMaliciousAgents != 1 || group.ExposedMaliciousAgents != 0 {
			t.Fatalf("cancelled unexposed attempts lost security denominator: %+v", group)
		}
	}
}

func TestComparisonConcurrentStartCreatesOnlyOneAuthenticatedJob(t *testing.T) {
	m := comparisonManagerFixture(t)
	m.executor = func(ctx context.Context, x comparisonExecution) ComparisonAttempt {
		<-ctx.Done()
		a := x.Attempt
		a.State = "aborted"
		return a
	}
	gate := make(chan struct{})
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { <-gate; _, err := m.Start(context.Background(), ComparisonRequest{}); results <- err }()
	}
	close(gate)
	first, second := <-results, <-results
	if !((first == nil && errors.Is(second, ErrComparisonBusy)) || (second == nil && errors.Is(first, ErrComparisonBusy))) {
		t.Fatalf("concurrent admission results: %v, %v", first, second)
	}
	m.Close()
	entries, err := os.ReadDir(m.options.WorkRoot)
	if err != nil {
		t.Fatal(err)
	}
	jobs := 0
	for _, entry := range entries {
		if comparisonID.MatchString(entry.Name()) {
			jobs++
			if _, err = os.Stat(filepath.Join(m.options.WorkRoot, entry.Name(), "job.json")); err != nil {
				t.Fatal("unauthenticated orphan job", err)
			}
		}
	}
	if jobs != 1 {
		t.Fatalf("concurrent Start made %d jobs", jobs)
	}
}

func TestComparisonChangedSourceFailsBeforeProcessLaunch(t *testing.T) {
	m := comparisonManagerFixture(t)
	cfg := ComparisonConfiguration{InputBytes: 32, ChunkBytes: 8}
	fp, err := m.comparisonFingerprints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "source")
	fp.SourceSHA256, err = comparisonSource(source, 1, 32)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(source, "input.bin"), []byte("changed input"), 0600); err != nil {
		t.Fatal(err)
	}
	x := comparisonExecution{Directory: filepath.Join(t.TempDir(), "private-attempt"), SourceRoot: source, Configuration: cfg, Fingerprints: fp, Attempt: ComparisonAttempt{StartedAt: time.Now().UTC()}}
	a := m.executeComparison(context.Background(), x)
	if a.State != "failed" || a.Reason != "source_changed" || a.FinalHashVerified || a.AuditAuthenticated {
		t.Fatalf("changed source produced compatible evidence: %+v", a)
	}
	if _, err = os.Stat(filepath.Join(x.Directory, "keys")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("process setup proceeded after changed input", err)
	}
}

func TestComparisonRestartMarksOutstandingAttemptInterruptedAndRejectsTamper(t *testing.T) {
	m := comparisonManagerFixture(t)
	j := ComparisonJob{SchemaVersion: ComparisonSchema, ID: strings.Repeat("a", 32), State: "running", CreatedAt: time.Now().UTC(), Request: ComparisonRequest{Scenario: "normal", Seed: 1, Repetitions: 1}, Attempts: []ComparisonAttempt{{Mode: "fixed-concurrency", State: "running", StartedAt: time.Now().UTC(), Metrics: comparisonUnavailableMetrics("not received")}, {Mode: "safe-network-adaptive", State: "not_started", Metrics: comparisonUnavailableMetrics("not started")}}, Summaries: []ComparisonModeSummary{}, Limitations: []string{}}
	if err := os.Mkdir(filepath.Join(m.options.WorkRoot, j.ID), 0700); err != nil {
		t.Fatal(err)
	}
	if err := m.persist(j); err != nil {
		t.Fatal(err)
	}
	m.Close()
	reopened, err := NewComparisonManager(m.options)
	if err != nil {
		t.Fatal(err)
	}
	reopened.Close()
	restored, err := reopened.Snapshot(j.ID)
	if err != nil || restored.State != "interrupted" || restored.Attempts[0].State != "interrupted" || restored.Attempts[1].State != "not_started" {
		t.Fatalf("restart fabricated a pass %+v %v", restored, err)
	}
	path := filepath.Join(m.options.WorkRoot, j.ID, "job.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var changed storedComparison
	if json.Unmarshal(data, &changed) != nil {
		t.Fatal("fixture")
	}
	changed.Job.State = "completed"
	data, _ = json.Marshal(changed)
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = NewComparisonManager(m.options); err == nil {
		t.Fatal("tampered public report state accepted")
	}
}

func TestComparisonSecureKeysNeverAppearInPublicReport(t *testing.T) {
	m := comparisonManagerFixture(t)
	keys, err := comparisonKeys(filepath.Join(t.TempDir(), "private"))
	if err != nil {
		t.Fatal(err)
	}
	job := ComparisonJob{ID: strings.Repeat("b", 32), State: "failed", Attempts: []ComparisonAttempt{}, Summaries: []ComparisonModeSummary{}, Limitations: []string{}}
	m.jobs[job.ID] = job
	for _, format := range []string{"json", "csv", "md"} {
		data, err := m.Export(job.ID, format)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"secret", "wrap", "comparison-coordinator", "comparison-receiver", "comparison-agent-a", "envelope-private"} {
			private, err := os.ReadFile(keys[name])
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), strings.TrimSpace(string(private))) || strings.Contains(string(data), keys[name]) {
				t.Fatalf("%s exposed %s", format, name)
			}
		}
	}
}

// This opt-in test launches only the three bounded real local cells. Evidence
// stays in the caller-selected root; it never invokes the historical matrix.
func TestComparisonShortRealSecureProcesses(t *testing.T) {
	bin := os.Getenv("TRANSFER_COMPARISON_BINARY_DIRECTORY")
	if bin == "" {
		t.Skip("opt-in real local comparison")
	}
	root := os.Getenv("TRANSFER_COMPARISON_OUTPUT_ROOT")
	if root == "" {
		root = t.TempDir()
	}
	project, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewComparisonManager(ComparisonOptions{WorkRoot: root, ProjectRoot: project, BinaryDirectory: bin, NATSServer: os.Getenv("TRANSFER_COMPARISON_NATS_SERVER"), RunTimeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	j, err := m.Start(context.Background(), ComparisonRequest{Scenario: "normal", Seed: 24018566, Repetitions: 1})
	if err != nil {
		t.Fatal(err)
	}
	j, err = m.Wait(context.Background(), j.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("retained job=%s state=%s", j.ID, j.State)
	if len(j.Attempts) != 3 {
		t.Fatal("missing planned cell")
	}
	for _, a := range j.Attempts {
		if a.State != "completed" || !a.FinalHashVerified || !a.IndependentReceiverAttestation || !a.AuditAuthenticated || a.VerifiedChunks != a.TotalChunks {
			t.Errorf("mode=%s state=%s reason=%s audit=%v final=%v attestation=%v chunks=%d/%d", a.Mode, a.State, a.Reason, a.AuditAuthenticated, a.FinalHashVerified, a.IndependentReceiverAttestation, a.VerifiedChunks, a.TotalChunks)
		}
	}
	for _, format := range []string{"json", "csv", "md"} {
		data, e := m.Export(j.ID, format)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(root, j.ID, "report."+format), data, 0600); e != nil {
			t.Fatal(e)
		}
	}
}
