package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"log"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/capstone/secure-transfer/internal/metrics"
)

type run struct {
	Scenario       string  `json:"scenario"`
	Mode           string  `json:"mode"`
	Result         string  `json:"result"`
	FileSizeMB     int     `json:"file_size_mb"`
	ChunkSizeKB    int     `json:"chunk_size_kb"`
	DurationMS     float64 `json:"duration_ms"`
	ThroughputMbps float64 `json:"throughput_mbps"`
	AgentCount     int     `json:"agent_count,omitempty"`
	ExperimentID   string  `json:"experiment_id,omitempty"`
	Label          string  `json:"-"`
}

type experimentProfile struct {
	AgentCount   int    `json:"agent_count"`
	ExperimentID string `json:"experiment_id"`
}
type group struct {
	Key          string                     `json:"key"`
	Runs         int                        `json:"runs"`
	Passes       int                        `json:"passes"`
	Failures     int                        `json:"failures"`
	Duration     metrics.Distribution       `json:"duration_ms"`
	DurationCI   metrics.ConfidenceInterval `json:"duration_ci95"`
	Throughput   metrics.Distribution       `json:"throughput_mbps"`
	ThroughputCI metrics.ConfidenceInterval `json:"throughput_ci95"`
}
type report struct {
	ResultFilesSeen     int                           `json:"result_files_seen"`
	CompatibleRuns      int                           `json:"compatible_runs"`
	SkippedIncompatible int                           `json:"skipped_incompatible"`
	Groups              []group                       `json:"groups"`
	Comparisons         map[string]metrics.Comparison `json:"comparisons_vs_performance_only"`
}

func main() {
	root := flag.String("results", "./results/stage5-live", "experiment results root")
	out := flag.String("out", "./results/stage5-live/study-analysis.json", "JSON report")
	svg := flag.String("svg", "./results/stage5-live/throughput-chart.svg", "SVG throughput chart")
	experimentPrefix := flag.String("experiment-prefix", "", "only include experiment IDs beginning with this prefix")
	flag.Parse()
	var runs []run
	resultFilesSeen := 0
	skippedIncompatible := 0
	_ = filepath.WalkDir(*root, func(path string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && entry.Name() == "result.json" {
			resultFilesSeen++
			data, readErr := os.ReadFile(path)
			var item run
			if readErr == nil && json.Unmarshal(data, &item) == nil && item.Mode != "" && item.FileSizeMB > 0 && item.ChunkSizeKB > 0 {
				profileData, _ := os.ReadFile(filepath.Join(filepath.Dir(path), "experiment-profile.json"))
				var profile experimentProfile
				if json.Unmarshal(profileData, &profile) == nil && profile.AgentCount > 0 {
					item.AgentCount = profile.AgentCount
				}
				item.ExperimentID = profile.ExperimentID
				if *experimentPrefix != "" && !strings.HasPrefix(item.ExperimentID, *experimentPrefix) {
					return nil
				}
				if item.AgentCount == 0 {
					item.AgentCount = 1
				}
				if label, labelErr := os.ReadFile(filepath.Join(filepath.Dir(path), "ablation-label.txt")); labelErr == nil {
					item.Label = strings.TrimSpace(string(label))
				}
				if item.Label == "" {
					item.Label = "full"
				}
				runs = append(runs, item)
			} else {
				skippedIncompatible++
			}
		}
		return nil
	})
	if len(runs) == 0 {
		log.Fatal("no compatible result.json files found")
	}
	type samples struct {
		durations, throughputs []float64
		passes, failures       int
	}
	groups := map[string]*samples{}
	for _, item := range runs {
		key := groupKey(item)
		s := groups[key]
		if s == nil {
			s = &samples{}
			groups[key] = s
		}
		s.durations = append(s.durations, item.DurationMS)
		s.throughputs = append(s.throughputs, item.ThroughputMbps)
		if item.Result == "PASS" {
			s.passes++
		} else {
			s.failures++
		}
	}
	var result report
	result.ResultFilesSeen = resultFilesSeen
	result.CompatibleRuns = len(runs)
	result.SkippedIncompatible = skippedIncompatible
	result.Comparisons = map[string]metrics.Comparison{}
	var keys []string
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		s := groups[key]
		result.Groups = append(result.Groups, group{Key: key, Runs: len(s.durations), Passes: s.passes, Failures: s.failures, Duration: metrics.Summarize(s.durations), DurationCI: metrics.Confidence95(s.durations), Throughput: metrics.Summarize(s.throughputs), ThroughputCI: metrics.Confidence95(s.throughputs)})
	}
	for _, item := range runs {
		if item.Mode == "performance-only" {
			continue
		}
		a := groups[groupKey(item)]
		var b *samples
		for _, candidate := range runs {
			if candidate.Mode == "performance-only" && candidate.Scenario == item.Scenario && candidate.FileSizeMB == item.FileSizeMB && candidate.ChunkSizeKB == item.ChunkSizeKB && candidate.AgentCount == item.AgentCount && candidate.Label == item.Label && experimentFamily(candidate.ExperimentID) == experimentFamily(item.ExperimentID) {
				b = groups[groupKey(candidate)]
				break
			}
		}
		if a != nil && b != nil {
			comparisonKey := fmt.Sprintf("%s_vs_performance-only|%s|%dMB|%dKB|agents=%d|%s|experiment=%s", item.Mode, item.Scenario, item.FileSizeMB, item.ChunkSizeKB, item.AgentCount, item.Label, item.ExperimentID)
			result.Comparisons[comparisonKey] = metrics.CompareSamples(a.throughputs, b.throughputs)
		}
	}
	writeJSON(*out, result)
	writeSVG(*svg, result.Groups)
}

func experimentFamily(id string) string {
	for _, mode := range []string{"performance-only", "verification-only", "verification-driven-fixed", "dual-trust-adaptive", "verification-driven"} {
		if index := strings.Index(id, "-"+mode+"-"); index >= 0 {
			return id[:index]
		}
	}
	return id
}

func groupKey(item run) string {
	return fmt.Sprintf("%s|%s|%dMB|%dKB|agents=%d|%s|experiment=%s", item.Scenario, item.Mode, item.FileSizeMB, item.ChunkSizeKB, item.AgentCount, item.Label, item.ExperimentID)
}

func writeJSON(path string, value any) {
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	f, err := os.Create(path)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(value); err != nil {
		log.Fatal(err)
	}
}
func writeSVG(path string, groups []group) {
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	width := 1000
	height := 80 + len(groups)*28
	max := 0.0
	for _, g := range groups {
		max = math.Max(max, g.Throughput.Median)
	}
	if max == 0 {
		max = 1
	}
	var b strings.Builder
	fmt.Fprintf(&b, "<svg xmlns='http://www.w3.org/2000/svg' width='%d' height='%d'><style>text{font:12px sans-serif}.bar{fill:#2864dc}</style>", width, height)
	for i, g := range groups {
		y := 30 + i*28
		bar := int(500 * g.Throughput.Median / max)
		fmt.Fprintf(&b, "<text x='5' y='%d'>%s</text><rect class='bar' x='430' y='%d' width='%d' height='16'/><text x='%d' y='%d'>%.3f Mbps</text>", y+12, html.EscapeString(g.Key), y, bar, 440+bar, y+12, g.Throughput.Median)
	}
	b.WriteString("</svg>")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		log.Fatal(err)
	}
}
