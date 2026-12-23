package scheduler

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

const MaxSharedNetworkCooldownSeconds = 30

type Config struct {
	SelectionStrategy              string         `json:"selection_strategy,omitempty"`
	// S2 CP1-version models (s2_cp1.go); empty keeps the formal behaviour.
	ScoreFormula     string `json:"score_formula,omitempty"`
	ReliabilityModel string `json:"reliability_model,omitempty"`
	RequireProvenance              bool           `json:"require_provenance,omitempty"`
	EvidenceDestination            string         `json:"evidence_destination,omitempty"`
	PolicyVersion                  string         `json:"policy_version"`
	QuarantineMode                 string         `json:"quarantine_mode"`
	EWMAAlpha                      float64        `json:"ewma_alpha"`
	PerformanceWeight              float64        `json:"performance_weight"`
	ReliabilityWeight              float64        `json:"reliability_weight"`
	AvailabilityWeight             float64        `json:"availability_weight"`
	FairnessWeight                 float64        `json:"fairness_weight"`
	ExplorationEvery               int            `json:"exploration_every"`
	SuspiciousPenalty              int            `json:"suspicious_penalty"`
	QuarantinePenalty              int            `json:"quarantine_penalty"`
	QuarantineSeconds              int            `json:"quarantine_seconds"`
	PenaltyDecaySeconds            int            `json:"penalty_decay_seconds"`
	MaxInFlightPerAgent            int            `json:"max_in_flight_per_agent"`
	QuarantineReleasePenalty       int            `json:"quarantine_release_penalty"`
	ProbationAssignments           int            `json:"probation_assignments"`
	Penalties                      map[string]int `json:"penalties"`
	InitialSecurityTrust           float64        `json:"initial_security_trust"`
	InitialOperationalTrust        float64        `json:"initial_operational_reliability"`
	SecurityDeprioritizeAt         float64        `json:"security_deprioritize_below"`
	OperationalDeprioritizeAt      float64        `json:"operational_deprioritize_below"`
	AdaptiveQuarantineScore        float64        `json:"adaptive_quarantine_score"`
	EnableAuthenticatedRepeatGate  bool           `json:"enable_authenticated_repeat_gate"`
	AuthenticatedRepeatMinFailures int            `json:"authenticated_repeat_min_failures"`
	AuthenticatedRepeatMinSeverity float64        `json:"authenticated_repeat_min_severity"`
	MinimumSecurityEvidence        int            `json:"minimum_security_evidence"`
	EvidenceWindowSeconds          int            `json:"evidence_window_seconds"`
	EvidenceWindowSize             int            `json:"evidence_window_size"`
	FailureDensityWeight           float64        `json:"failure_density_weight"`
	ConsecutiveFailureWeight       float64        `json:"consecutive_failure_weight"`
	SeverityWeight                 float64        `json:"severity_weight"`
	PatternWeight                  float64        `json:"pattern_weight"`
	OnOffTransitionThreshold       int            `json:"on_off_transition_threshold"`
	SecurityDecayPerInterval       float64        `json:"security_decay_per_interval"`
	OperationalRecoveryStep        float64        `json:"operational_recovery_per_success"`
	SecurityRecoveryStep           float64        `json:"security_recovery_per_success"`
	NetworkWindowSeconds           int            `json:"network_window_seconds"`
	NetworkMinimumAgents           int            `json:"network_minimum_agents"`
	NetworkFailureRate             float64        `json:"network_failure_rate"`
	SharedNetworkPenaltyScale      float64        `json:"shared_network_penalty_scale"`
	SharedNetworkCooldownSeconds   int            `json:"shared_network_cooldown_seconds"`
	RecoveredSuccesses             int            `json:"recovered_successes"`
	EnableSecurityTrust            bool           `json:"enable_security_trust"`
	EnableOperationalTrust         bool           `json:"enable_operational_trust"`
	EnableAdaptiveThreshold        bool           `json:"enable_adaptive_threshold"`
	EnableQuarantine               bool           `json:"enable_quarantine"`
	EnableProbation                bool           `json:"enable_probation"`
	EnableExploration              bool           `json:"enable_exploration"`
	EnableSharedNetwork            bool           `json:"enable_shared_network_awareness"`
	EnableSelectiveReassign        bool           `json:"enable_selective_reassignment"`
	EnableEvidenceDecay            bool           `json:"enable_evidence_decay"`
	EnablePatternDetection         bool           `json:"enable_pattern_detection"`
	EnablePrediction               bool           `json:"enable_predictive_scheduling"`
	PredictionAlpha                float64        `json:"prediction_alpha"`
	PredictionTrendAlpha           float64        `json:"prediction_trend_alpha"`
	PredictionWeight               float64        `json:"prediction_weight"`
	PredictionMinimumObservations  int            `json:"prediction_minimum_observations"`
	PredictionLatencyScaleMS       float64        `json:"prediction_latency_scale_ms"`
	PredictionRecoveryPerSuccess   float64        `json:"prediction_recovery_per_success"`
	EnableDiversityScheduling      bool           `json:"enable_diversity_scheduling"`
	DiversityReplicaSetSize        int            `json:"diversity_replica_set_size"`
	DiversityMaxPerDomain          int            `json:"diversity_max_per_domain"`
	DiversityAllowRelaxation       bool           `json:"diversity_allow_relaxation"`
}

func DefaultConfig() Config {
	return Config{
		PolicyVersion:            "dual-trust-v2",
		QuarantineMode:           "adaptive",
		EWMAAlpha:                0.30,
		PerformanceWeight:        0.45,
		ReliabilityWeight:        0.40,
		AvailabilityWeight:       0.15,
		FairnessWeight:           0.10,
		ExplorationEvery:         10,
		SuspiciousPenalty:        3,
		QuarantinePenalty:        6,
		QuarantineSeconds:        30,
		PenaltyDecaySeconds:      60,
		MaxInFlightPerAgent:      2,
		QuarantineReleasePenalty: 2,
		ProbationAssignments:     2,
		Penalties: map[string]int{
			"timeout": 1, "stale": 2, "failed": 2, "invalid_receipt": 4,
			"hash_mismatch": 4, "metadata_mismatch": 4, "replay": 4,
			"final_hash_mismatch": 4, "unknown": 3,
		},
		InitialSecurityTrust:           1,
		InitialOperationalTrust:        1,
		SecurityDeprioritizeAt:         0.80,
		OperationalDeprioritizeAt:      0.55,
		AdaptiveQuarantineScore:        0.58,
		AuthenticatedRepeatMinFailures: 3,
		AuthenticatedRepeatMinSeverity: 2.0 / 3.0,
		MinimumSecurityEvidence:        2,
		EvidenceWindowSeconds:          120,
		EvidenceWindowSize:             12,
		FailureDensityWeight:           0.30,
		ConsecutiveFailureWeight:       0.20,
		SeverityWeight:                 0.40,
		PatternWeight:                  0.10,
		OnOffTransitionThreshold:       3,
		SecurityDecayPerInterval:       0.02,
		OperationalRecoveryStep:        0.08,
		SecurityRecoveryStep:           0.01,
		NetworkWindowSeconds:           5,
		NetworkMinimumAgents:           2,
		NetworkFailureRate:             0.50,
		SharedNetworkPenaltyScale:      0.20,
		SharedNetworkCooldownSeconds:   2,
		RecoveredSuccesses:             2,
		EnableSecurityTrust:            true,
		EnableOperationalTrust:         true,
		EnableAdaptiveThreshold:        true,
		EnableQuarantine:               true,
		EnableProbation:                true,
		EnableExploration:              true,
		EnableSharedNetwork:            true,
		EnableSelectiveReassign:        true,
		EnableEvidenceDecay:            true,
		EnablePatternDetection:         true,
		EnablePrediction:               true,
		PredictionAlpha:                0.25,
		PredictionTrendAlpha:           0.35,
		PredictionWeight:               0.30,
		PredictionMinimumObservations:  4,
		PredictionLatencyScaleMS:       1000,
		PredictionRecoveryPerSuccess:   0.08,
		EnableDiversityScheduling:      false,
		DiversityReplicaSetSize:        3,
		DiversityMaxPerDomain:          0,
		DiversityAllowRelaxation:       true,
	}
}

func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) Validate() error {
	if err := validateS2Models(c); err != nil {
		return err
	}
	if c.SelectionStrategy != "" && c.SelectionStrategy != "score" && c.SelectionStrategy != "round-robin" {
		return errors.New("selection_strategy must be score or round-robin")
	}
	if c.PolicyVersion == "" {
		return errors.New("policy_version is required")
	}
	if c.QuarantineMode != "fixed" && c.QuarantineMode != "adaptive" {
		return errors.New("quarantine_mode must be fixed or adaptive")
	}
	if c.EWMAAlpha <= 0 || c.EWMAAlpha > 1 {
		return errors.New("ewma_alpha must be in (0,1]")
	}
	if c.PerformanceWeight < 0 || c.ReliabilityWeight < 0 || c.AvailabilityWeight < 0 || c.FairnessWeight < 0 {
		return errors.New("scheduler weights must be non-negative")
	}
	if c.PerformanceWeight+c.ReliabilityWeight+c.AvailabilityWeight == 0 {
		return errors.New("at least one scheduler weight must be positive")
	}
	if c.SuspiciousPenalty <= 0 || c.QuarantinePenalty < c.SuspiciousPenalty {
		return errors.New("invalid suspicious/quarantine thresholds")
	}
	if c.QuarantineSeconds <= 0 || c.MaxInFlightPerAgent <= 0 {
		return errors.New("quarantine_seconds and max_in_flight_per_agent must be positive")
	}
	if c.QuarantineReleasePenalty < 0 || c.QuarantineReleasePenalty >= c.QuarantinePenalty || c.ProbationAssignments < 0 {
		return errors.New("invalid quarantine release/probation configuration")
	}
	for name, value := range map[string]float64{"initial_security_trust": c.InitialSecurityTrust, "initial_operational_reliability": c.InitialOperationalTrust, "security_deprioritize_below": c.SecurityDeprioritizeAt, "operational_deprioritize_below": c.OperationalDeprioritizeAt, "adaptive_quarantine_score": c.AdaptiveQuarantineScore, "network_failure_rate": c.NetworkFailureRate, "shared_network_penalty_scale": c.SharedNetworkPenaltyScale} {
		if value < 0 || value > 1 {
			return fmt.Errorf("%s must be in [0,1]", name)
		}
	}
	if c.MinimumSecurityEvidence < 1 || c.EvidenceWindowSeconds <= 0 || c.EvidenceWindowSize < 2 || c.OnOffTransitionThreshold < 1 || c.NetworkWindowSeconds <= 0 || c.NetworkMinimumAgents < 2 || c.RecoveredSuccesses < 1 || c.SharedNetworkCooldownSeconds <= 0 || c.SharedNetworkCooldownSeconds > MaxSharedNetworkCooldownSeconds {
		return errors.New("invalid evidence, network, or recovery configuration")
	}
	if c.EnableAuthenticatedRepeatGate && (c.AuthenticatedRepeatMinFailures < 3 || c.AuthenticatedRepeatMinFailures > c.EvidenceWindowSize || c.AuthenticatedRepeatMinSeverity <= 0 || c.AuthenticatedRepeatMinSeverity > 1) {
		return errors.New("invalid authenticated repeat gate configuration")
	}
	if c.FailureDensityWeight < 0 || c.ConsecutiveFailureWeight < 0 || c.SeverityWeight < 0 || c.PatternWeight < 0 || c.FailureDensityWeight+c.ConsecutiveFailureWeight+c.SeverityWeight+c.PatternWeight == 0 {
		return errors.New("adaptive evidence weights must be non-negative with at least one positive")
	}
	for name, value := range map[string]float64{"prediction_alpha": c.PredictionAlpha, "prediction_trend_alpha": c.PredictionTrendAlpha, "prediction_weight": c.PredictionWeight, "prediction_recovery_per_success": c.PredictionRecoveryPerSuccess} {
		if value < 0 || value > 1 {
			return fmt.Errorf("%s must be in [0,1]", name)
		}
	}
	if c.EnablePrediction && (c.PredictionMinimumObservations < 1 || c.PredictionLatencyScaleMS <= 0) {
		return errors.New("prediction minimum observations and latency scale must be positive")
	}
	if c.DiversityReplicaSetSize < 1 || c.DiversityMaxPerDomain < 0 {
		return errors.New("invalid diversity replica-set size or per-domain limit")
	}
	return nil
}

func (c Config) QuarantineDuration() time.Duration {
	return time.Duration(c.QuarantineSeconds) * time.Second
}

func (c Config) Digest() string {
	data, _ := json.Marshal(c)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
