package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/capstone/secure-transfer/internal/configutil"
	"github.com/capstone/secure-transfer/internal/evaluation"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "validate-scenario":
		validateScenario(os.Args[2:])
	case "plan":
		plan(os.Args[2:])
	case "finalize":
		finalize(os.Args[2:])
	case "validate-bundle":
		validateBundle(os.Args[2:])
	case "aggregate":
		aggregate(os.Args[2:])
	case "scan-evidence":
		scanEvidence(os.Args[2:])
	case "comparison-run":
		comparisonRun(os.Args[2:])
	case "comparison-export":
		comparisonExport(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: evaluate <validate-scenario|plan|finalize|validate-bundle|aggregate|scan-evidence|comparison-run|comparison-export> [flags]")
	os.Exit(2)
}

func comparisonRun(args []string) {
	fs := flag.NewFlagSet("comparison-run", flag.ExitOnError)
	root := fs.String("jobs", "results/short-comparisons", "private append-only comparison work root")
	project := fs.String("project-root", ".", "local source tree used for code fingerprint")
	assets := fs.String("binary-directory", "dist/windows", "directory containing existing transfer-batch and agent executables")
	nats := fs.String("nats-server", "", "existing NATS executable; PATH lookup when omitted")
	scenario := fs.String("scenario", "normal", "normal, slow-honest or malicious isolated secure-v3 template")
	seed := fs.Int64("seed", 24018566, "fixed source seed and first fault seed")
	reps := fs.Int("repetitions", 1, "one to three repetitions; all outcomes retained")
	deadline := fs.Duration("run-timeout", 20*time.Second, "per-attempt deadline, five to thirty seconds")
	out := fs.String("out-prefix", "", "optional public report prefix for .json/.csv/.md")
	_ = fs.Parse(args)
	m, err := evaluation.NewComparisonManager(evaluation.ComparisonOptions{WorkRoot: *root, ProjectRoot: *project, BinaryDirectory: *assets, NATSServer: *nats, RunTimeout: *deadline})
	fatal(err)
	defer m.Close()
	j, err := m.Start(context.Background(), evaluation.ComparisonRequest{Scenario: *scenario, Seed: *seed, Repetitions: *reps})
	fatal(err)
	j, err = m.Wait(context.Background(), j.ID)
	fatal(err)
	if *out != "" {
		for _, format := range []string{"json", "csv", "md"} {
			data, e := m.Export(j.ID, format)
			fatal(e)
			fatal(os.MkdirAll(filepath.Dir(*out), 0700))
			fatal(os.WriteFile(*out+"."+format, data, 0600))
		}
	}
	printJSON(j)
	if j.State != "completed" {
		os.Exit(1)
	}
}

func comparisonExport(args []string) {
	fs := flag.NewFlagSet("comparison-export", flag.ExitOnError)
	root := fs.String("jobs", "results/short-comparisons", "saved comparison work root")
	id := fs.String("id", "", "saved job identifier")
	format := fs.String("format", "json", "json, csv or md")
	out := fs.String("out", "", "public output file; stdout when omitted")
	_ = fs.Parse(args)
	m, err := evaluation.NewComparisonManager(evaluation.ComparisonOptions{WorkRoot: *root, ReadOnly: true})
	fatal(err)
	defer m.Close()
	data, err := m.Export(*id, *format)
	fatal(err)
	if *out == "" {
		_, err = os.Stdout.Write(data)
		fatal(err)
		return
	}
	fatal(os.MkdirAll(filepath.Dir(*out), 0700))
	fatal(os.WriteFile(*out, data, 0600))
}

func validateScenario(args []string) {
	fs := flag.NewFlagSet("validate-scenario", flag.ExitOnError)
	path := fs.String("scenario", "", "scenario JSON")
	_ = fs.Parse(args)
	s, err := evaluation.LoadScenario(*path)
	fatal(err)
	printJSON(map[string]any{"valid": true, "scenario_id": s.ScenarioID, "normalized_configuration_digest": s.NormalizedConfigurationDigest()})
}

func plan(args []string) {
	fs := flag.NewFlagSet("plan", flag.ExitOnError)
	path := fs.String("scenario", "", "scenario JSON")
	out := fs.String("out", "", "runtime plan JSON")
	_ = fs.Parse(args)
	s, err := evaluation.LoadScenario(*path)
	fatal(err)
	value := s.RuntimePlan(*path)
	if *out == "" {
		printJSON(value)
		return
	}
	fatal(evaluation.WriteJSON(*out, value))
}

func finalize(args []string) {
	fs := flag.NewFlagSet("finalize", flag.ExitOnError)
	scenario := fs.String("scenario", "", "scenario JSON")
	raw := fs.String("raw-run", "", "real Stage 5 run directory")
	root := fs.String("output-root", "results/controlled", "append-only result root")
	mode := fs.String("mode", "", "declared evaluation mode")
	seed := fs.Int64("seed", 0, "recorded seed")
	repetition := fs.Int("repetition", 1, "repetition index")
	prediction := fs.Bool("prediction", false, "prediction enabled")
	warmup := fs.Bool("warmup", false, "warm-up run")
	_ = fs.Parse(args)
	directory, bundle, err := evaluation.Finalize(evaluation.FinalizeOptions{ScenarioPath: *scenario, RawRunDirectory: *raw, OutputRoot: *root, Mode: *mode, Seed: *seed, Repetition: *repetition, PredictionEnabled: *prediction, Warmup: *warmup})
	fatal(err)
	printJSON(map[string]any{"bundle_directory": directory, "run_id": bundle.RunID, "validity": bundle.Validity.Status})
}

func validateBundle(args []string) {
	fs := flag.NewFlagSet("validate-bundle", flag.ExitOnError)
	path := fs.String("bundle", "", "result-bundle.json")
	secretFile := fs.String("audit-secret-file", "", "reverify event MACs with this external secret file")
	_ = fs.Parse(args)
	bundle, problems := evaluation.ValidateBundle(*path)
	level := "integrity_checked_authentication_not_reverified"
	if *secretFile != "" {
		key, err := configutil.LoadSecret("", *secretFile, "")
		fatal(err)
		bundle, problems = evaluation.AuthenticateBundle(*path, key)
		level = "event_macs_reverified_derived_metrics_not_authenticated"
	}
	if len(problems) > 0 {
		level = "validation_failed"
	}
	printJSON(map[string]any{"run_id": bundle.RunID, "valid": len(problems) == 0 && bundle.Validity.Status == "valid", "verification_level": level, "validity_status": bundle.Validity.Status, "errors": problems})
	if len(problems) > 0 || bundle.Validity.Status != "valid" {
		os.Exit(1)
	}
}

func aggregate(args []string) {
	fs := flag.NewFlagSet("aggregate", flag.ExitOnError)
	root := fs.String("results", "results/controlled", "controlled result root")
	out := fs.String("out-prefix", "results/controlled/summary", "write .json/.csv/.md")
	threshold := fs.Int("repetition-threshold", 20, "minimum n for threshold-met descriptive label")
	_ = fs.Parse(args)
	report, err := evaluation.Aggregate(*root, *threshold)
	fatal(err)
	fatal(evaluation.WriteAggregateOutputs(*out, report))
	printJSON(map[string]any{"valid_runs": report.ValidRuns, "warmup_runs_retained": report.WarmupRunsRetained, "invalid_runs": report.InvalidRuns, "json": *out + ".json", "csv": *out + ".csv", "markdown": *out + ".md"})
}

func scanEvidence(args []string) {
	fs := flag.NewFlagSet("scan-evidence", flag.ExitOnError)
	root := fs.String("results", "results", "all evidence root")
	out := fs.String("out", "results/evidence-scan-v1.json", "scan report JSON")
	_ = fs.Parse(args)
	report, err := evaluation.ScanEvidence(*root)
	fatal(err)
	fatal(evaluation.WriteJSON(*out, report))
	printJSON(report.Counts)
}

func printJSON(value any) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	_ = encoder.Encode(value)
}
func fatal(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
