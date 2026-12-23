package evaluation

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type Distribution struct {
	Count             int     `json:"count"`
	Minimum           float64 `json:"minimum"`
	Maximum           float64 `json:"maximum"`
	Mean              float64 `json:"mean"`
	Median            float64 `json:"median"`
	StandardDeviation float64 `json:"standard_deviation"`
	P25               float64 `json:"p25"`
	P75               float64 `json:"p75"`
	P95               float64 `json:"p95"`
}

type AggregateGroup struct {
	ScenarioFamily       string                  `json:"scenario_family"`
	ConfigurationDigest  string                  `json:"normalized_configuration_digest"`
	Mode                 string                  `json:"mode"`
	Runs                 int                     `json:"runs"`
	ScenarioDescriptions []string                `json:"scenario_descriptions"`
	Metrics              map[string]Distribution `json:"metrics"`
}

type Comparison struct {
	ScenarioFamily       string   `json:"scenario_family"`
	ConfigurationDigest  string   `json:"normalized_configuration_digest"`
	Metric               string   `json:"metric"`
	BaselineMode         string   `json:"baseline_mode"`
	ComparedMode         string   `json:"compared_mode"`
	BaselineMean         float64  `json:"baseline_mean"`
	ComparedMean         float64  `json:"compared_mean"`
	AbsoluteDifference   float64  `json:"absolute_difference"`
	PercentageDifference *float64 `json:"percentage_difference,omitempty"`
	Interpretation       string   `json:"interpretation"`
}

type AggregateReport struct {
	SchemaVersion       string           `json:"schema_version"`
	EvidenceClass       string           `json:"evidence_class"`
	RepetitionThreshold int              `json:"repetition_threshold"`
	FilesSeen           int              `json:"files_seen"`
	ValidRuns           int              `json:"valid_runs"`
	InvalidRuns         int              `json:"invalid_runs"`
	WarmupRunsRetained  int              `json:"warmup_runs_retained"`
	InvalidRecords      []EvidenceRecord `json:"invalid_records,omitempty"`
	Groups              []AggregateGroup `json:"groups"`
	Comparisons         []Comparison     `json:"comparisons"`
	Limitations         []string         `json:"limitations"`
}

func Compatible(a, b ResultBundle) bool {
	return a.MetricDefinitionVersion == b.MetricDefinitionVersion && a.ScenarioFamily != "" && a.ScenarioFamily == b.ScenarioFamily && a.ConfigurationDigest != "" && a.ConfigurationDigest == b.ConfigurationDigest
}

func Aggregate(root string, threshold int) (AggregateReport, error) {
	if threshold < 2 {
		return AggregateReport{}, errors.New("repetition threshold must be at least 2")
	}
	report := AggregateReport{SchemaVersion: AggregateSchemaV1, EvidenceClass: EvidenceClass, RepetitionThreshold: threshold, Limitations: []string{"Only fully validated cp2-controlled-result/v1 bundles are aggregated.", "All comparisons are local controlled tests, not VM-to-VM validation.", "No p-values or automatic significance claims are produced."}}
	type key struct{ Family, Digest, Mode string }
	bundles := map[key][]ResultBundle{}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			report.InvalidRuns++
			report.InvalidRecords = append(report.InvalidRecords, EvidenceRecord{Path: path, Classification: "unreadable_unparseable", Reasons: []string{walkErr.Error()}})
			return nil
		}
		if entry.IsDir() || entry.Name() != "result-bundle.json" {
			return nil
		}
		report.FilesSeen++
		bundle, problems := ValidateBundle(path)
		if bundle.MetricDefinitionVersion != "security-evidence-v2" {
			problems = append(problems, "historical metric definition: regenerate a separate bundle from raw evidence before aggregation")
		}
		if len(problems) > 0 || bundle.Validity.Status != "valid" {
			if len(problems) == 0 {
				problems = []string{"validity status is " + bundle.Validity.Status}
			}
			report.InvalidRuns++
			report.InvalidRecords = append(report.InvalidRecords, EvidenceRecord{Path: path, Classification: "invalid_tampered", Reasons: problems})
			return nil
		}
		if bundle.Warmup {
			report.WarmupRunsRetained++
			return nil
		}
		report.ValidRuns++
		k := key{bundle.ScenarioFamily, bundle.ConfigurationDigest, bundle.Mode}
		bundles[k] = append(bundles[k], bundle)
		return nil
	})
	if err != nil {
		return report, err
	}
	keys := make([]key, 0, len(bundles))
	for k := range bundles {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Family != keys[j].Family {
			return keys[i].Family < keys[j].Family
		}
		if keys[i].Digest != keys[j].Digest {
			return keys[i].Digest < keys[j].Digest
		}
		return keys[i].Mode < keys[j].Mode
	})
	for _, k := range keys {
		group := AggregateGroup{ScenarioFamily: k.Family, ConfigurationDigest: k.Digest, Mode: k.Mode, Runs: len(bundles[k]), Metrics: map[string]Distribution{}}
		values := map[string][]float64{}
		descriptions := map[string]bool{}
		for _, bundle := range bundles[k] {
			descriptions[bundle.ScenarioDescription] = true
			for name, metric := range bundle.Metrics {
				if metric.Applicability == "measured" && metric.Value != nil {
					values[name] = append(values[name], *metric.Value)
				}
			}
		}
		for description := range descriptions {
			group.ScenarioDescriptions = append(group.ScenarioDescriptions, description)
		}
		sort.Strings(group.ScenarioDescriptions)
		for name, sample := range values {
			group.Metrics[name] = summarize(sample)
		}
		report.Groups = append(report.Groups, group)
	}
	for _, group := range report.Groups {
		if group.Mode == "performance-only" {
			continue
		}
		var baseline *AggregateGroup
		for i := range report.Groups {
			candidate := &report.Groups[i]
			if candidate.ScenarioFamily == group.ScenarioFamily && candidate.ConfigurationDigest == group.ConfigurationDigest && candidate.Mode == "performance-only" {
				baseline = candidate
				break
			}
		}
		if baseline == nil {
			continue
		}
		for metric, compared := range group.Metrics {
			base, ok := baseline.Metrics[metric]
			if !ok {
				continue
			}
			difference := compared.Mean - base.Mean
			var percentage *float64
			if base.Mean != 0 {
				value := difference / base.Mean * 100
				percentage = &value
			}
			interpretation := "descriptive only: repetition threshold not met"
			if base.Count >= threshold && compared.Count >= threshold {
				interpretation = "descriptive comparison with repetition threshold met; no inferential significance claim"
			}
			report.Comparisons = append(report.Comparisons, Comparison{ScenarioFamily: group.ScenarioFamily, ConfigurationDigest: group.ConfigurationDigest, Metric: metric, BaselineMode: "performance-only", ComparedMode: group.Mode, BaselineMean: base.Mean, ComparedMean: compared.Mean, AbsoluteDifference: difference, PercentageDifference: percentage, Interpretation: interpretation})
		}
	}
	sort.Slice(report.Comparisons, func(i, j int) bool {
		a, b := report.Comparisons[i], report.Comparisons[j]
		return a.ScenarioFamily+a.ComparedMode+a.Metric < b.ScenarioFamily+b.ComparedMode+b.Metric
	})
	return report, nil
}

func summarize(values []float64) Distribution {
	v := append([]float64(nil), values...)
	sort.Float64s(v)
	if len(v) == 0 {
		return Distribution{}
	}
	sum := 0.0
	for _, value := range v {
		sum += value
	}
	mean := sum / float64(len(v))
	squares := 0.0
	for _, value := range v {
		difference := value - mean
		squares += difference * difference
	}
	sd := 0.0
	if len(v) > 1 {
		sd = math.Sqrt(squares / float64(len(v)-1))
	}
	return Distribution{Count: len(v), Minimum: v[0], Maximum: v[len(v)-1], Mean: mean, Median: percentile(v, .5), StandardDeviation: sd, P25: percentile(v, .25), P75: percentile(v, .75), P95: percentile(v, .95)}
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 1 {
		return sorted[0]
	}
	position := p * float64(len(sorted)-1)
	low, high := int(math.Floor(position)), int(math.Ceil(position))
	return sorted[low] + (position-float64(low))*(sorted[high]-sorted[low])
}

func WriteAggregateOutputs(prefix string, report AggregateReport) error {
	if prefix == "" {
		return errors.New("output prefix required")
	}
	if err := WriteJSON(prefix+".json", report); err != nil {
		return err
	}
	if err := writeAggregateCSV(prefix+".csv", report); err != nil {
		return err
	}
	return writeAggregateMarkdown(prefix+".md", report)
}

func writeAggregateCSV(path string, report AggregateReport) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	defer w.Flush()
	_ = w.Write([]string{"scenario_family", "configuration_digest", "mode", "metric", "n", "min", "max", "mean", "median", "sd", "p25", "p75", "p95"})
	for _, group := range report.Groups {
		names := make([]string, 0, len(group.Metrics))
		for name := range group.Metrics {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			d := group.Metrics[name]
			row := []string{group.ScenarioFamily, group.ConfigurationDigest, group.Mode, name, strconv.Itoa(d.Count), f64(d.Minimum), f64(d.Maximum), f64(d.Mean), f64(d.Median), f64(d.StandardDeviation), f64(d.P25), f64(d.P75), f64(d.P95)}
			if err := w.Write(row); err != nil {
				return err
			}
		}
	}
	return w.Error()
}

func writeAggregateMarkdown(path string, report AggregateReport) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	fmt.Fprintln(f, "# CP2 local controlled experiment summary")
	fmt.Fprintln(f)
	fmt.Fprintf(f, "Validated aggregatable runs: %d; retained warm-up runs: %d; invalid/unverifiable runs retained in report: %d. These results are local controlled tests, not VM-to-VM validation.\n\n", report.ValidRuns, report.WarmupRunsRetained, report.InvalidRuns)
	fmt.Fprintln(f, "| Scenario family | Mode | Metric | n | Mean | Median | SD | P25 | P75 | P95 |")
	fmt.Fprintln(f, "|---|---|---|---:|---:|---:|---:|---:|---:|---:|")
	for _, group := range report.Groups {
		names := make([]string, 0, len(group.Metrics))
		for name := range group.Metrics {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			d := group.Metrics[name]
			fmt.Fprintf(f, "| %s | %s | %s | %d | %.6g | %.6g | %.6g | %.6g | %.6g | %.6g |\n", group.ScenarioFamily, group.Mode, name, d.Count, d.Mean, d.Median, d.StandardDeviation, d.P25, d.P75, d.P95)
		}
	}
	fmt.Fprintln(f)
	fmt.Fprintln(f, "## Scenario definitions")
	fmt.Fprintln(f)
	seenDefinitions := map[string]bool{}
	for _, group := range report.Groups {
		key := group.ScenarioFamily + "|" + group.ConfigurationDigest
		if seenDefinitions[key] {
			continue
		}
		seenDefinitions[key] = true
		fmt.Fprintf(f, "- `%s` (configuration `%s`): %s\n", group.ScenarioFamily, group.ConfigurationDigest, strings.Join(group.ScenarioDescriptions, "; "))
	}
	fmt.Fprintln(f)
	fmt.Fprintln(f, "## Baseline comparisons")
	fmt.Fprintln(f)
	for _, comparison := range report.Comparisons {
		percent := "N/A"
		if comparison.PercentageDifference != nil {
			percent = fmt.Sprintf("%.3f%%", *comparison.PercentageDifference)
		}
		fmt.Fprintf(f, "- %s / %s: %s versus performance-only: absolute %.6g, percentage %s -- %s.\n", comparison.ScenarioFamily, comparison.Metric, comparison.ComparedMode, comparison.AbsoluteDifference, percent, comparison.Interpretation)
	}
	fmt.Fprintln(f)
	fmt.Fprintln(f, "## Observed limitations")
	fmt.Fprintln(f)
	for _, limitation := range report.Limitations {
		fmt.Fprintf(f, "- %s\n", limitation)
	}
	return nil
}

func f64(v float64) string { return strconv.FormatFloat(v, 'g', -1, 64) }

func MarshalCompact(report AggregateReport) ([]byte, error) { return json.Marshal(report) }
func ComparisonKey(c Comparison) string {
	return strings.Join([]string{c.ScenarioFamily, c.ConfigurationDigest, c.ComparedMode, c.Metric}, "|")
}
