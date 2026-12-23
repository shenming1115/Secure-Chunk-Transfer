// Package evaluation defines the local controlled-experiment evidence format.
// It is deliberately separate from scheduler and protocol packages: fault-oracle
// labels are offline evaluation inputs and must never enter runtime decisions.
package evaluation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	ScenarioSchemaV1  = "cp2-controlled-scenario/v1"
	ResultSchemaV1    = "cp2-controlled-result/v1"
	AggregateSchemaV1 = "cp2-controlled-aggregate/v1"
	EvidenceClass     = "local controlled experiment"
)

var supportedModes = map[string]bool{
	"verification-driven-fixed":      true,
	"performance-only":               true,
	"verification-only":              true,
	"dual-trust-adaptive":            true,
	"dual-trust-adaptive-prediction": true,
}

type Scenario struct {
	SchemaVersion string          `json:"schema_version"`
	ScenarioID    string          `json:"scenario_id"`
	Family        string          `json:"scenario_family"`
	Description   string          `json:"description"`
	Environment   string          `json:"environment"`
	Input         InputProfile    `json:"input_file"`
	ChunkSize     int64           `json:"chunk_size_bytes"`
	Agents        []Agent         `json:"agents"`
	Modes         []string        `json:"modes"`
	FaultPlan     []Fault         `json:"fault_plan"`
	Repetitions   int             `json:"repetitions"`
	Warmup        WarmupPolicy    `json:"warmup"`
	Runtime       RuntimeSettings `json:"runtime"`
	Features      FeatureProfile  `json:"features"`
	Seed          int64           `json:"seed"`
	Oracle        Oracle          `json:"fault_oracle"`
}

type InputProfile struct {
	Generator   string `json:"generator"`
	SizeBytes   int64  `json:"size_bytes"`
	ContentSeed int64  `json:"content_seed"`
}

type Agent struct {
	AgentID       string `json:"agent_id"`
	ReplicaSet    string `json:"replica_set"`
	FailureDomain string `json:"failure_domain"`
	Concurrency   int    `json:"concurrency"`
}

type Fault struct {
	FaultID     string  `json:"fault_id"`
	Kind        string  `json:"kind"`
	AgentID     string  `json:"agent_id,omitempty"`
	Class       string  `json:"class"`
	Rate        float64 `json:"rate,omitempty"`
	FirstN      int     `json:"first_n,omitempty"`
	DelayMS     int64   `json:"delay_ms,omitempty"`
	Period      int     `json:"period,omitempty"`
	ActiveCount int     `json:"active_count,omitempty"`
}

type Oracle struct {
	Available bool          `json:"available"`
	Agents    []OracleAgent `json:"agents"`
	Notes     string        `json:"notes,omitempty"`
}

type OracleAgent struct {
	AgentID string `json:"agent_id"`
	Class   string `json:"class"` // healthy, operational, security
	Label   string `json:"label"`
}

type WarmupPolicy struct {
	Runs    int  `json:"runs"`
	Discard bool `json:"discard_from_aggregation"`
}

type RuntimeSettings struct {
	LeaseMS     int64 `json:"lease_ms"`
	TimeoutMS   int64 `json:"timeout_ms"`
	RetryLimit  int   `json:"retry_limit"`
	TickMS      int64 `json:"tick_ms"`
	Concurrency int   `json:"concurrency"`
}

type FeatureProfile struct {
	Encryption               bool   `json:"encryption"`
	MerkleMode               string `json:"merkle_mode"`
	CapabilityMode           string `json:"capability_mode"`
	IdentityMode             string `json:"identity_mode"`
	StorageProfile           string `json:"storage_profile"`
	ErasureData              int    `json:"erasure_data_shards,omitempty"`
	ErasureParity            int    `json:"erasure_parity_shards,omitempty"`
	DiversityEnabled         bool   `json:"diversity_enabled"`
	DiversityReplicaSetSize  int    `json:"diversity_replica_set_size,omitempty"`
	DiversityMaxPerDomain    int    `json:"diversity_max_per_domain,omitempty"`
	DiversityAllowRelaxation bool   `json:"diversity_allow_relaxation,omitempty"`
	NetworkProfile           string `json:"network_profile"`
}

// RuntimeRun is the only plan shape consumed by the process launcher. It has
// no Oracle field by design, preventing evaluation labels from becoming a
// scheduler input.
type RuntimeRun struct {
	ScenarioPath        string          `json:"scenario_path"`
	ScenarioID          string          `json:"scenario_id"`
	ScenarioFamily      string          `json:"scenario_family"`
	Campaign            string          `json:"campaign"`
	Mode                string          `json:"mode"`
	SchedulerMode       string          `json:"scheduler_mode"`
	PredictionEnabled   bool            `json:"prediction_enabled"`
	Repetition          int             `json:"repetition"`
	Warmup              bool            `json:"warmup"`
	Seed                int64           `json:"seed"`
	Input               InputProfile    `json:"input_file"`
	ChunkSize           int64           `json:"chunk_size_bytes"`
	Agents              []Agent         `json:"agents"`
	FaultPlan           []Fault         `json:"fault_plan"`
	Runtime             RuntimeSettings `json:"runtime"`
	Features            FeatureProfile  `json:"features"`
	ConfigurationDigest string          `json:"normalized_configuration_digest"`
}

type RuntimePlan struct {
	SchemaVersion string       `json:"schema_version"`
	EvidenceClass string       `json:"evidence_class"`
	Runs          []RuntimeRun `json:"runs"`
}

type Metric struct {
	Applicability string   `json:"applicability"` // measured or not_applicable
	Value         *float64 `json:"value,omitempty"`
	Unit          string   `json:"unit,omitempty"`
	Reason        string   `json:"reason,omitempty"`
	Derivation    string   `json:"derivation"`
	TraceRefs     []string `json:"trace_refs,omitempty"`
}

type Artifact struct {
	Path              string `json:"path"`
	SHA256            string `json:"sha256"`
	SizeBytes         int64  `json:"size_bytes"`
	ImmutableAfterRun bool   `json:"immutable_after_run"`
}

type Validity struct {
	Status            string   `json:"status"` // valid, invalid, incomplete
	EventChainValid   bool     `json:"event_chain_valid"`
	AuditMACValid     bool     `json:"audit_mac_valid"`
	FinalHashVerified bool     `json:"final_hash_verified"`
	Errors            []string `json:"errors,omitempty"`
}

type ResultBundle struct {
	MetricDefinitionVersion string            `json:"metric_definition_version,omitempty"`
	SchemaVersion           string            `json:"schema_version"`
	EvidenceClass           string            `json:"evidence_class"`
	RunID                   string            `json:"run_id"`
	ScenarioID              string            `json:"scenario_id"`
	ScenarioFamily          string            `json:"scenario_family"`
	ScenarioDescription     string            `json:"scenario_description"`
	Seed                    int64             `json:"seed"`
	SoftwareRevision        string            `json:"software_revision"`
	ConfigurationDigest     string            `json:"normalized_configuration_digest"`
	InputSHA256             string            `json:"input_file_sha256"`
	InputSizeBytes          int64             `json:"input_file_size_bytes"`
	StartedAt               time.Time         `json:"started_at"`
	EndedAt                 time.Time         `json:"ended_at"`
	Mode                    string            `json:"mode"`
	PredictionEnabled       bool              `json:"prediction_enabled"`
	Warmup                  bool              `json:"warmup"`
	FixedConfiguration      map[string]any    `json:"fixed_configuration"`
	Metrics                 map[string]Metric `json:"metrics"`
	FaultOracle             Oracle            `json:"fault_oracle_summary"`
	Artifacts               []Artifact        `json:"artifacts"`
	Validity                Validity          `json:"validity"`
	KnownLimitations        []string          `json:"known_limitations"`
}

func LoadScenario(path string) (Scenario, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Scenario{}, err
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	var s Scenario
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&s); err != nil {
		return Scenario{}, fmt.Errorf("decode scenario JSON: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return Scenario{}, errors.New("scenario must contain exactly one JSON value")
	}
	if err := s.Validate(); err != nil {
		return Scenario{}, err
	}
	return s, nil
}

func (s Scenario) Validate() error {
	var problems []string
	if s.SchemaVersion != ScenarioSchemaV1 {
		problems = append(problems, "unsupported schema_version")
	}
	if strings.TrimSpace(s.ScenarioID) == "" || strings.TrimSpace(s.Family) == "" || strings.TrimSpace(s.Description) == "" {
		problems = append(problems, "scenario_id, scenario_family and description are required")
	}
	if s.Environment != EvidenceClass {
		problems = append(problems, "environment must be local controlled experiment")
	}
	if s.Input.SizeBytes <= 0 || s.Input.ContentSeed < 0 || s.ChunkSize <= 0 || s.Input.SizeBytes%s.ChunkSize != 0 {
		problems = append(problems, "positive input/chunk sizes are required and size_bytes must be divisible by chunk_size_bytes")
	}
	if s.Repetitions < 1 || s.Seed == 0 {
		problems = append(problems, "repetitions must be positive and seed non-zero")
	}
	if s.Warmup.Runs < 0 || (s.Warmup.Runs > 0 && !s.Warmup.Discard) {
		problems = append(problems, "warmup runs cannot be negative and must be discarded from aggregation")
	}
	if s.Runtime.LeaseMS <= 0 || s.Runtime.TimeoutMS <= 0 || s.Runtime.RetryLimit < 1 || s.Runtime.TickMS <= 0 || s.Runtime.Concurrency < 1 {
		problems = append(problems, "runtime durations, retry limit and concurrency must be positive")
	}
	if len(s.Agents) < 1 || len(s.Modes) < 1 {
		problems = append(problems, "at least one agent and mode are required")
	}
	seenModes, seenAgents := map[string]bool{}, map[string]bool{}
	for _, mode := range s.Modes {
		if !supportedModes[mode] {
			problems = append(problems, "unsupported mode "+mode)
		}
		if seenModes[mode] {
			problems = append(problems, "duplicate mode "+mode)
		}
		seenModes[mode] = true
	}
	if seenModes["dual-trust-adaptive-prediction"] && !seenModes["dual-trust-adaptive"] {
		problems = append(problems, "prediction mode is supplementary and requires dual-trust-adaptive in the same scenario")
	}
	for _, a := range s.Agents {
		if a.AgentID == "" || a.ReplicaSet == "" || a.Concurrency < 1 || seenAgents[a.AgentID] {
			problems = append(problems, "agent IDs/replica sets/concurrency must be valid and unique")
		}
		seenAgents[a.AgentID] = true
	}
	for _, f := range s.FaultPlan {
		if f.FaultID == "" || f.Kind == "" || (f.Class != "security" && f.Class != "operational" && f.Class != "none") {
			problems = append(problems, "fault entries require id, kind and class")
		}
		if f.AgentID != "" && !seenAgents[f.AgentID] {
			problems = append(problems, "fault references unknown agent "+f.AgentID)
		}
		if f.Rate < 0 || f.Rate > 1 {
			problems = append(problems, "fault rate must be in [0,1]")
		}
		if reason := unsupportedFaultTemplate(f); reason != "" {
			problems = append(problems, f.FaultID+": "+reason)
		}
	}
	if s.Oracle.Available {
		if len(s.Oracle.Agents) != len(s.Agents) {
			problems = append(problems, "available oracle must label every declared agent")
		}
		for _, o := range s.Oracle.Agents {
			if !seenAgents[o.AgentID] || (o.Class != "healthy" && o.Class != "operational" && o.Class != "security") {
				problems = append(problems, "oracle contains unknown agent or invalid class")
			}
		}
	}
	if s.Features.StorageProfile == "erasure-coded" && (s.Features.ErasureData < 1 || s.Features.ErasureParity < 1) {
		problems = append(problems, "erasure-coded profile requires data/parity shard counts")
	}
	if s.Features.StorageProfile != "replicated" && s.Features.StorageProfile != "erasure-coded" {
		problems = append(problems, "storage_profile must be replicated or erasure-coded")
	}
	if s.Features.MerkleMode != "full-list" && s.Features.MerkleMode != "merkle-root" {
		problems = append(problems, "merkle_mode must be full-list or merkle-root")
	}
	if s.Features.CapabilityMode != "disabled" || s.Features.IdentityMode != "legacy-authenticated" {
		problems = append(problems, "the local fairness runner currently requires capability_mode=disabled and identity_mode=legacy-authenticated")
	}
	if s.Features.NetworkProfile != "loopback-controlled" {
		problems = append(problems, "network_profile must be loopback-controlled for this local-only runner")
	}
	if s.Features.StorageProfile == "erasure-coded" && !s.Features.Encryption {
		problems = append(problems, "erasure-coded v4 profile requires encryption=true")
	}
	if s.Features.DiversityEnabled && (s.Features.DiversityReplicaSetSize < 1 || s.Features.DiversityMaxPerDomain < 0) {
		problems = append(problems, "diversity mode requires a positive replica-set size and non-negative per-domain limit")
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func unsupportedFaultTemplate(f Fault) string {
	switch f.Kind {
	case "slow_honest", "stale_session", "stale_chunk":
		if f.DelayMS != 8000 {
			return "deterministic local template requires delay_ms=8000"
		}
	case "intermittent_timeout", "lease_expiry":
		if f.Rate != 0.5 || f.FirstN != 1 {
			return "deterministic timeout template requires rate=0.5 and first_n=1"
		}
	case "corrupted_ciphertext", "corrupted_payload", "repeated_invalid_delivery", "altered_metadata", "replay", "withholding", "unavailable":
		if f.Rate != 1 {
			return "deterministic local template requires rate=1.0"
		}
	case "restart_resume", "coordinator_restart":
		if f.FirstN != 1 {
			return "deterministic restart template requires first_n=1"
		}
	default:
		return "unsupported deterministic fault kind"
	}
	return ""
}

func (s Scenario) NormalizedConfigurationDigest() string {
	// Deliberately excludes mode, repetition and seed: these are independent
	// variables. Everything that must remain fixed across baselines is included.
	material := s.FixedConfiguration()
	return digestJSON(material)
}

func (s Scenario) FixedConfiguration() map[string]any {
	agents := append([]Agent(nil), s.Agents...)
	faults := append([]Fault(nil), s.FaultPlan...)
	sort.Slice(agents, func(i, j int) bool { return agents[i].AgentID < agents[j].AgentID })
	sort.Slice(faults, func(i, j int) bool { return faults[i].FaultID < faults[j].FaultID })
	return map[string]any{
		"scenario_family":  s.Family,
		"input_file":       s.Input,
		"chunk_size_bytes": s.ChunkSize,
		"agents":           agents,
		"fault_plan":       faults,
		"runtime":          s.Runtime,
		"features":         s.Features,
	}
}

func (s Scenario) RuntimePlan(path string) RuntimePlan {
	plan := RuntimePlan{SchemaVersion: "cp2-runtime-plan/v1", EvidenceClass: EvidenceClass}
	campaign := campaignFor(s.FaultPlan)
	for _, mode := range s.Modes {
		for repetition := 1; repetition <= s.Warmup.Runs+s.Repetitions; repetition++ {
			seed := s.Seed + int64(repetition-1)
			plan.Runs = append(plan.Runs, RuntimeRun{ScenarioPath: path, ScenarioID: s.ScenarioID, ScenarioFamily: s.Family, Campaign: campaign, Mode: mode, SchedulerMode: schedulerMode(mode), PredictionEnabled: mode == "dual-trust-adaptive-prediction", Repetition: repetition, Warmup: repetition <= s.Warmup.Runs, Seed: seed, Input: s.Input, ChunkSize: s.ChunkSize, Agents: append([]Agent(nil), s.Agents...), FaultPlan: append([]Fault(nil), s.FaultPlan...), Runtime: s.Runtime, Features: s.Features, ConfigurationDigest: s.NormalizedConfigurationDigest()})
		}
	}
	// Reproducible order randomization avoids always running one mode warm/last.
	rng := rand.New(rand.NewSource(s.Seed))
	rng.Shuffle(len(plan.Runs), func(i, j int) { plan.Runs[i], plan.Runs[j] = plan.Runs[j], plan.Runs[i] })
	// Warmups must still precede measured observations.
	sort.SliceStable(plan.Runs, func(i, j int) bool { return plan.Runs[i].Warmup && !plan.Runs[j].Warmup })
	return plan
}

func schedulerMode(mode string) string {
	if mode == "dual-trust-adaptive-prediction" {
		return "dual-trust-adaptive"
	}
	return mode
}

func campaignFor(faults []Fault) string {
	if len(faults) == 0 {
		return "normal"
	}
	if len(faults) > 1 {
		allUnavailable := true
		hasSlow, hasRepeated := false, false
		for _, fault := range faults {
			if fault.Kind != "withholding" && fault.Kind != "unavailable" {
				allUnavailable = false
			}
			hasSlow = hasSlow || fault.Kind == "slow_honest"
			hasRepeated = hasRepeated || fault.Kind == "repeated_invalid_delivery"
		}
		if allUnavailable {
			return "domain-loss"
		}
		if hasSlow && hasRepeated {
			return "slow-malicious"
		}
		return "mixed-fault"
	}
	switch faults[0].Kind {
	case "slow_honest":
		return "slow-honest"
	case "intermittent_timeout", "lease_expiry":
		return "temporary-timeout"
	case "corrupted_ciphertext", "corrupted_payload", "repeated_invalid_delivery":
		return "tampered-chunk"
	case "altered_metadata":
		return "modified-metadata"
	case "stale_session", "stale_chunk":
		return "stale-chunk"
	case "replay":
		return "receipt-replay"
	case "withholding", "unavailable":
		return "drop"
	case "restart_resume", "coordinator_restart":
		return "coordinator-restart"
	default:
		return "normal"
	}
}
