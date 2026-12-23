package evaluation

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

func comparisonSource(root string, seed, size int64) (string, error) {
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(filepath.Join(root, "input.bin"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	w := io.MultiWriter(f, h)
	var input [16]byte
	binary.LittleEndian.PutUint64(input[:8], uint64(seed))
	for remaining, counter := size, uint64(0); remaining > 0; counter++ {
		binary.LittleEndian.PutUint64(input[8:], counter)
		data := sha256.Sum256(input[:])
		n := min(remaining, int64(len(data)))
		if _, err = w.Write(data[:n]); err != nil {
			return "", err
		}
		remaining -= n
	}
	if err = f.Sync(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func comparisonFileHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func comparisonJSONHash(value any) string {
	data, _ := json.Marshal(value)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
func comparisonUnavailableMetrics(reason string) map[string]Metric {
	out := map[string]Metric{}
	for _, name := range []string{"wall_duration_ms", "audit_duration_ms", "reassigned_payload_bytes", "verified_plaintext_bytes", "verified_throughput_mbps"} {
		out[name] = notApplicable(reason, "requires an executed attempt and authenticated measurement evidence")
	}
	return out
}
func (m *ComparisonManager) comparisonBinary(name string) (string, error) {
	if name == "nats-server" {
		if m.options.NATSServer != "" {
			return m.options.NATSServer, nil
		}
		return exec.LookPath(name)
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	if m.options.BinaryDirectory == "" {
		return "", errors.New("comparison binary directory required")
	}
	return filepath.Join(m.options.BinaryDirectory, name+suffix), nil
}
func (m *ComparisonManager) comparisonFingerprints(cfg ComparisonConfiguration) (ComparisonFingerprints, error) {
	out := ComparisonFingerprints{Binaries: map[string]string{}, Environment: map[string]string{"goos": runtime.GOOS, "goarch": runtime.GOARCH, "manager_go_version": runtime.Version(), "logical_cpus": strconv.Itoa(runtime.NumCPU()), "gomaxprocs": strconv.Itoa(runtime.GOMAXPROCS(0))}}
	for _, name := range []string{"transfer-batch", "agent", "nats-server"} {
		p, err := m.comparisonBinary(name)
		if err != nil {
			return out, err
		}
		h, err := comparisonFileHash(p)
		if err != nil {
			return out, err
		}
		out.Binaries[name] = h
	}
	root := m.options.ProjectRoot
	if root == "" {
		return out, errors.New("comparison source root required")
	}
	var files []string
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.HasSuffix(d.Name(), ".go") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return out, err
		}
	}
	files = append(files, filepath.Join(root, "go.mod"), filepath.Join(root, "go.sum"))
	sort.Strings(files)
	h := sha256.New()
	for _, p := range files {
		digest, err := comparisonFileHash(p)
		if err != nil {
			return out, err
		}
		relative, err := filepath.Rel(root, p)
		if err != nil {
			return out, err
		}
		_, _ = fmt.Fprintf(h, "%s\x00%s\n", filepath.ToSlash(relative), digest)
	}
	out.CodeSHA256 = hex.EncodeToString(h.Sum(nil))
	out.ConfigurationSHA256 = comparisonJSONHash(cfg)
	out.EnvironmentSHA256 = comparisonJSONHash(out.Environment)
	return out, nil
}

func summarizeComparison(attempts []ComparisonAttempt) []ComparisonModeSummary {
	out := make([]ComparisonModeSummary, 0, len(comparisonModes))
	for _, mode := range comparisonModes {
		g := ComparisonModeSummary{Mode: mode, Metrics: map[string]ComparisonMetricSummary{}}
		values := map[string][]float64{}
		names := map[string]bool{}
		for _, a := range attempts {
			if a.Mode != mode {
				continue
			}
			g.Planned++
			if !a.StartedAt.IsZero() {
				g.Started++
			}
			switch a.State {
			case "completed":
				g.Completed++
			case "failed":
				g.Failed++
			case "timed_out":
				g.TimedOut++
			case "aborted":
				g.Aborted++
			case "interrupted":
				g.Interrupted++
			case "not_started":
				g.NotStarted++
			}
			if a.State == "completed" && a.FinalHashVerified && a.IndependentReceiverAttestation && a.AuditAuthenticated {
				g.CompletionNumerator++
			}
			g.ExpectedMaliciousAgents += a.Exposure.ExpectedMaliciousAgents
			g.ExposedMaliciousAgents += a.Exposure.ExposedMaliciousAgents
			g.AuthenticatedSecurityRejections += a.Exposure.AuthenticatedSecurityRejections
			if a.Exposure.Assessment == "insufficient_exposure" {
				g.InsufficientExposure++
			}
			for name, v := range a.Metrics {
				names[name] = true
				if v.Applicability == "measured" && v.Value != nil {
					values[name] = append(values[name], *v.Value)
				}
			}
		}
		g.CompletionDenominator = g.Planned
		for name := range names {
			v := values[name]
			var distribution *Distribution
			if len(v) > 0 {
				d := summarize(v)
				distribution = &d
			}
			g.Metrics[name] = ComparisonMetricSummary{Distribution: distribution, MeasuredAttempts: len(v), UnavailableAttempts: g.Planned - len(v), TotalPlannedAttempts: g.Planned}
		}
		out = append(out, g)
	}
	return out
}

// Export contains only the public whitelist represented by ComparisonJob. Raw
// manifests, receipts, events, filesystem roots and process logs are private.
func (m *ComparisonManager) Export(id, format string) ([]byte, error) {
	j, err := m.Snapshot(id)
	if err != nil {
		return nil, err
	}
	switch format {
	case "json":
		return json.MarshalIndent(j, "", "  ")
	case "csv":
		return comparisonCSV(j)
	case "md", "markdown":
		return comparisonMarkdown(j), nil
	default:
		return nil, errors.New("comparison export format must be json, csv or md")
	}
}
func comparisonCSV(j ComparisonJob) ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"job_id", "scenario", "mode", "input_seed", "fault_seed", "repetition", "state", "reason", "completed", "audit_authenticated", "receiver_attestation", "assignments", "results", "failed_results", "timeouts", "verified_chunks", "total_chunks", "security_assessment", "malicious_assignments", "security_rejections", "metric", "applicability", "value", "unavailable_reason", "all_planned_mode_attempts", "source_sha256", "code_sha256", "configuration_sha256", "environment_sha256", "selection_strategy", "adaptive_network", "effective_configuration_sha256", "expected_malicious_agents", "exposed_malicious_agents", "binaries_sha256"})
	for _, a := range j.Attempts {
		names := make([]string, 0, len(a.Metrics))
		for name := range a.Metrics {
			names = append(names, name)
		}
		sort.Strings(names)
		if len(names) == 0 {
			names = []string{""}
		}
		for _, name := range names {
			metric := a.Metrics[name]
			value := ""
			if metric.Value != nil {
				value = f64(*metric.Value)
			}
			binaryHashes, _ := json.Marshal(j.Fingerprints.Binaries)
			if err := w.Write([]string{j.ID, j.Request.Scenario, a.Mode, strconv.FormatInt(j.Configuration.InputSeed, 10), strconv.FormatInt(a.Seed, 10), strconv.Itoa(a.Repetition), a.State, a.Reason, strconv.FormatBool(a.FinalHashVerified), strconv.FormatBool(a.AuditAuthenticated), strconv.FormatBool(a.IndependentReceiverAttestation), strconv.Itoa(a.Assignments), strconv.Itoa(a.TerminalResults), strconv.Itoa(a.FailedResults), strconv.Itoa(a.Timeouts), strconv.Itoa(a.VerifiedChunks), strconv.Itoa(a.TotalChunks), a.Exposure.Assessment, strconv.Itoa(a.Exposure.MaliciousAssignments), strconv.Itoa(a.Exposure.AuthenticatedSecurityRejections), name, metric.Applicability, value, metric.Reason, strconv.Itoa(j.Request.Repetitions), a.SourceSHA256, j.Fingerprints.CodeSHA256, j.Fingerprints.ConfigurationSHA256, j.Fingerprints.EnvironmentSHA256, a.SelectionStrategy, strconv.FormatBool(a.AdaptiveNetwork), a.EffectiveConfigurationSHA256, strconv.Itoa(a.Exposure.ExpectedMaliciousAgents), strconv.Itoa(a.Exposure.ExposedMaliciousAgents), string(binaryHashes)}); err != nil {
				return nil, err
			}
		}
	}
	w.Flush()
	return b.Bytes(), w.Error()
}
func comparisonMarkdown(j ComparisonJob) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# Local short comparison %s\n\nState: %s. Scenario: %s. All %d planned attempts are retained.\n\n", j.ID, j.State, j.Request.Scenario, len(j.Attempts))
	fmt.Fprintln(&b, "| Mode | Planned | Started | Completed | Failed | Timeout | Aborted | Interrupted | Not started | Verified completion / all planned | Insufficient security exposure |")
	fmt.Fprintln(&b, "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
	for _, g := range j.Summaries {
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d/%d | %d |\n", g.Mode, g.Planned, g.Started, g.Completed, g.Failed, g.TimedOut, g.Aborted, g.Interrupted, g.NotStarted, g.CompletionNumerator, g.CompletionDenominator, g.InsufficientExposure)
	}
	fmt.Fprintln(&b, "\nAll-attempt outcomes:")
	for _, a := range j.Attempts {
		fmt.Fprintf(&b, "\n- #%d %s, fault seed %d: %s (%s); chunks %d/%d; security: %s.\n", a.Index, a.Mode, a.Seed, a.State, a.Reason, a.VerifiedChunks, a.TotalChunks, a.Exposure.Assessment)
		fmt.Fprintf(&b, "  Selection: %s; network adaptive: %t; effective config: `%s`; malicious Agents exposed %d/%d; authenticated security rejections %d.\n", a.SelectionStrategy, a.AdaptiveNetwork, a.EffectiveConfigurationSHA256, a.Exposure.ExposedMaliciousAgents, a.Exposure.ExpectedMaliciousAgents, a.Exposure.AuthenticatedSecurityRejections)
	}
	fmt.Fprintln(&b, "\nDescriptive metrics (N/A entries are excluded from the distribution, retained in its denominator):")
	for _, g := range j.Summaries {
		names := make([]string, 0, len(g.Metrics))
		for name := range g.Metrics {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			d := g.Metrics[name]
			if d.Distribution == nil {
				fmt.Fprintf(&b, "\n- %s / %s: N/A (%d/%d unavailable).\n", g.Mode, name, d.UnavailableAttempts, d.TotalPlannedAttempts)
				continue
			}
			fmt.Fprintf(&b, "\n- %s / %s: measured %d/%d, N/A %d, mean %.6g, median %.6g, SD %.6g, P95 %.6g.\n", g.Mode, name, d.MeasuredAttempts, d.TotalPlannedAttempts, d.UnavailableAttempts, d.Distribution.Mean, d.Distribution.Median, d.Distribution.StandardDeviation, d.Distribution.P95)
		}
	}
	fmt.Fprintf(&b, "\nFingerprints:\n\n- Source: `%s`\n- Code: `%s`\n- Configuration: `%s`\n- Environment: `%s`\n", j.Fingerprints.SourceSHA256, j.Fingerprints.CodeSHA256, j.Fingerprints.ConfigurationSHA256, j.Fingerprints.EnvironmentSHA256)
	names := make([]string, 0, len(j.Fingerprints.Binaries))
	for name := range j.Fingerprints.Binaries {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(&b, "- %s executable: `%s`\n", name, j.Fingerprints.Binaries[name])
	}
	fmt.Fprintln(&b, "\nLimitations:")
	for _, limitation := range j.Limitations {
		fmt.Fprintf(&b, "\n- %s\n", limitation)
	}
	return b.Bytes()
}
