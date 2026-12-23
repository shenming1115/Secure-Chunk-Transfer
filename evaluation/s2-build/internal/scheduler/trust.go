package scheduler

import (
	"fmt"
	"math"
	"sort"
	"time"
)

type AgentState string

const (
	AgentHealthy       AgentState = "healthy"
	AgentDeprioritized AgentState = "deprioritized"
	AgentQuarantined   AgentState = "quarantined"
	AgentProbation     AgentState = "probation"
	AgentRecovered     AgentState = "recovered"
)

type EvidenceClass string

const (
	EvidenceSecurity    EvidenceClass = "security"
	EvidenceOperational EvidenceClass = "operational"
	EvidenceSuccess     EvidenceClass = "success"
)

type EvidenceRecord struct {
	ID               string        `json:"id"`
	Timestamp        time.Time     `json:"timestamp"`
	Class            EvidenceClass `json:"class"`
	Reason           string        `json:"reason"`
	Severity         float64       `json:"severity"`
	CryptoConfidence float64       `json:"cryptographic_confidence"`
	Authenticated    bool          `json:"authenticated"`
	ChunkIndex       int           `json:"chunk_index"`
	Attempt          int           `json:"attempt"`
	SharedNetwork    bool          `json:"shared_network"`
}

type StateTransition struct {
	Timestamp time.Time  `json:"timestamp"`
	From      AgentState `json:"from"`
	To        AgentState `json:"to"`
	Reason    string     `json:"reason"`
	Evidence  string     `json:"evidence_id,omitempty"`
}

type networkFailure struct {
	Timestamp time.Time
	AgentID   string
}

type CandidateDecision struct {
	Rank                             int              `json:"rank,omitempty"`
	SelectionPool                    string           `json:"selection_pool,omitempty"`
	VerifiedSamples                  int              `json:"verified_samples,omitempty"`
	SecurityObservations             int              `json:"security_observations,omitempty"`
	OperationalObservations          int              `json:"operational_observations,omitempty"`
	VerifiedBytes                    int64            `json:"verified_bytes,omitempty"`
	ReportedTotalOperationDurationMS int64            `json:"reported_total_operation_duration_ms,omitempty"`
	MeasuredThroughputMbps           float64          `json:"measured_throughput_mbps,omitempty"`
	EWMAThroughputMbps               float64          `json:"ewma_throughput_mbps,omitempty"`
	EWMALatencyMS                    float64          `json:"ewma_latency_ms,omitempty"`
	AgentID                          string           `json:"agent_id"`
	Eligible                         bool             `json:"eligible"`
	Exclusion                        string           `json:"exclusion,omitempty"`
	State                            AgentState       `json:"state"`
	SecurityTrust                    float64          `json:"security_trust"`
	OperationalReliability           float64          `json:"operational_reliability"`
	PerformanceScore                 float64          `json:"performance_score"`
	Capacity                         int              `json:"capacity"`
	InFlight                         int              `json:"in_flight"`
	FairnessContribution             float64          `json:"fairness_contribution"`
	ExplorationCandidate             bool             `json:"exploration_candidate"`
	FinalScore                       float64          `json:"final_score"`
	AvailableSlots                   int              `json:"available_slots"`
	QueueDepth                       int              `json:"queue_depth"`
	CPUPressure                      float64          `json:"cpu_pressure"`
	MemoryPressure                   float64          `json:"memory_pressure"`
	DiskPressure                     float64          `json:"disk_pressure"`
	HasRequestedReplica              bool             `json:"has_requested_replica"`
	Forecast                         ForecastSnapshot `json:"operational_forecast"`
	AvailabilityScore                float64          `json:"availability_score"`
	PredictionFactor                 float64          `json:"prediction_factor"`
	ReasonCodes                      []string         `json:"reason_codes,omitempty"`
	FailureDomain                    string           `json:"failure_domain,omitempty"`
}

type CausalDecisionTrace struct {
	CaptureVersion        int                 `json:"capture_version,omitempty"`
	SelectionCriterion    string              `json:"selection_criterion,omitempty"`
	PolicyVersion         string              `json:"policy_version"`
	ConfigDigest          string              `json:"config_digest"`
	Timestamp             time.Time           `json:"timestamp"`
	ChunkIndex            int                 `json:"chunk_index"`
	ChunkSize             int64               `json:"chunk_size"`
	SharedNetworkDegraded bool                `json:"shared_network_degraded"`
	NetworkFailureRate    float64             `json:"network_failure_rate"`
	Candidates            []CandidateDecision `json:"candidates"`
	SelectedAgent         string              `json:"selected_agent,omitempty"`
	Reason                string              `json:"reason"`
	DiversityEnabled      bool                `json:"diversity_enabled"`
	PlacementGroup        string              `json:"placement_group,omitempty"`
	RequestedDomains      int                 `json:"requested_domains,omitempty"`
	CandidateDomains      []string            `json:"candidate_domains,omitempty"`
	SelectedDomains       []string            `json:"selected_domains,omitempty"`
	MaxPerDomain          int                 `json:"max_per_domain,omitempty"`
	DegradedDiversity     bool                `json:"degraded_diversity"`
	ConstraintRelaxation  string              `json:"constraint_relaxation,omitempty"`
}

func clamp01(value float64) float64 {
	return math.Max(0, math.Min(1, value))
}

func (s *State) ensureTrust(stats *AgentStats, now time.Time) {
	if stats.SecurityTrust == 0 && stats.SecurityObservations == 0 {
		stats.SecurityTrust = s.Config.InitialSecurityTrust
	}
	if stats.OperationalReliability == 0 && stats.OperationalObservations == 0 {
		stats.OperationalReliability = s.Config.InitialOperationalTrust
	}
	if stats.AgentState == "" {
		stats.AgentState = AgentHealthy
		stats.StateSince = now
	}
}

func (s *State) transition(stats *AgentStats, to AgentState, reason, evidenceID string, now time.Time) {
	s.ensureTrust(stats, now)
	if stats.AgentState == to {
		stats.LastTransitionReason = reason
		return
	}
	transition := StateTransition{Timestamp: now.UTC(), From: stats.AgentState, To: to, Reason: reason, Evidence: evidenceID}
	stats.AgentState = to
	stats.StateSince = now
	stats.LastTransitionReason = reason
	stats.Transitions = append(stats.Transitions, transition)
	if len(stats.Transitions) > s.Config.EvidenceWindowSize*2 {
		stats.Transitions = append([]StateTransition(nil), stats.Transitions[len(stats.Transitions)-s.Config.EvidenceWindowSize*2:]...)
	}
	stats.Quarantined = to == AgentQuarantined
	stats.Suspicious = to == AgentDeprioritized || to == AgentQuarantined || to == AgentProbation
}

func evidenceID(agentID, reason string, chunkIndex, attempt int, now time.Time) string {
	return fmt.Sprintf("%s:%s:%d:%d:%d", agentID, reason, chunkIndex, attempt, now.UnixNano())
}

func (s *State) appendSecurityObservation(stats *AgentStats, record EvidenceRecord, failure bool) {
	stats.SecurityEvidence = append(stats.SecurityEvidence, record)
	cutoff := record.Timestamp.Add(-time.Duration(s.Config.EvidenceWindowSeconds) * time.Second)
	start := 0
	for start < len(stats.SecurityEvidence) && (stats.SecurityEvidence[start].Timestamp.Before(cutoff) || len(stats.SecurityEvidence)-start > s.Config.EvidenceWindowSize) {
		start++
	}
	if start > 0 {
		stats.SecurityEvidence = append([]EvidenceRecord(nil), stats.SecurityEvidence[start:]...)
	}
	stats.SecurityObservations++
	if failure {
		stats.ConsecutiveSecurityFailures++
		stats.ConsecutiveSecuritySuccesses = 0
	} else {
		stats.ConsecutiveSecuritySuccesses++
		stats.ConsecutiveSecurityFailures = 0
	}
	s.recalculateSecurityTrust(stats)
}

func (s *State) recalculateSecurityTrust(stats *AgentStats) {
	if !s.Config.EnableSecurityTrust {
		stats.SecurityTrust = 1
		return
	}
	if len(stats.SecurityEvidence) == 0 {
		stats.SecurityTrust = s.Config.InitialSecurityTrust
		return
	}
	var failures, severity, transitions float64
	previousFailure := false
	for index, evidence := range stats.SecurityEvidence {
		failure := evidence.Class == EvidenceSecurity
		if failure {
			failures++
			severity += clamp01(evidence.Severity) * clamp01(evidence.CryptoConfidence)
		}
		if index > 0 && failure != previousFailure {
			transitions++
		}
		previousFailure = failure
	}
	density := failures / float64(len(stats.SecurityEvidence))
	severityAverage := 0.0
	if failures > 0 {
		severityAverage = severity / failures
	}
	consecutive := clamp01(float64(stats.ConsecutiveSecurityFailures) / float64(s.Config.MinimumSecurityEvidence))
	pattern := 0.0
	if s.Config.EnablePatternDetection && int(transitions) >= s.Config.OnOffTransitionThreshold && failures >= 2 {
		pattern = 1
		stats.OnOffPatternDetections++
	}
	weight := s.Config.FailureDensityWeight + s.Config.ConsecutiveFailureWeight + s.Config.SeverityWeight + s.Config.PatternWeight
	suspicion := (density*s.Config.FailureDensityWeight + consecutive*s.Config.ConsecutiveFailureWeight + severityAverage*s.Config.SeverityWeight + pattern*s.Config.PatternWeight) / weight
	stats.SecurityTrust = clamp01(1 - suspicion)
	stats.SecurityFailureDensity = density
	stats.SecuritySuspicionScore = suspicion
}

func (s *State) recordSecurityEvidence(agentID, reason string, severity, confidence float64, chunk *ChunkRecord, now time.Time) string {
	if s.IsProvenancePolicy() && !s.securityEvidenceAuthorized {
		return ""
	}
	stats := s.agentStats(agentID)
	s.ensureTrust(stats, now)
	id := evidenceID(agentID, reason, chunk.Index, chunk.Attempt, now)
	record := EvidenceRecord{ID: id, Timestamp: now.UTC(), Class: EvidenceSecurity, Reason: reason, Severity: clamp01(severity), CryptoConfidence: clamp01(confidence), Authenticated: chunk.ReceiptVerified && reason != "identity_mismatch", ChunkIndex: chunk.Index, Attempt: chunk.Attempt}
	s.appendSecurityObservation(stats, record, true)
	stats.SecurityFailures++
	if stats.AgentState == AgentProbation {
		stats.ProbationRelapses++
		s.quarantine(stats, "security_failure_during_probation:"+reason, id, now)
		return id
	}
	s.applyAgentState(stats, "security_evidence:"+reason, id, now)
	return id
}

func (s *State) recordHealthyEvidence(stats *AgentStats, chunk *ChunkRecord, now time.Time) {
	if s.IsProvenancePolicy() && !s.securityEvidenceAuthorized {
		return
	}
	s.ensureTrust(stats, now)
	id := evidenceID(chunk.AssignedAgent, "verified_success", chunk.Index, chunk.Attempt, now)
	s.appendSecurityObservation(stats, EvidenceRecord{ID: id, Timestamp: now.UTC(), Class: EvidenceSuccess, Reason: "verified_success", ChunkIndex: chunk.Index, Attempt: chunk.Attempt}, false)
	if s.Config.EnableEvidenceDecay {
		stats.SecurityTrust = clamp01(stats.SecurityTrust + s.Config.SecurityRecoveryStep)
	}
	if s.Config.EnableOperationalTrust {
		stats.OperationalReliability = clamp01(stats.OperationalReliability + s.Config.OperationalRecoveryStep)
	}
	stats.OperationalObservations++
	if stats.AgentState == AgentProbation && stats.ProbationRemaining <= 0 {
		stats.RecoverySuccesses = 0
		s.transition(stats, AgentRecovered, "probation_requirements_satisfied", id, now)
	} else if stats.AgentState == AgentRecovered {
		stats.RecoverySuccesses++
		if stats.RecoverySuccesses >= s.Config.RecoveredSuccesses {
			s.transition(stats, AgentHealthy, "recovery_success_requirement_satisfied", id, now)
		}
	} else {
		s.applyAgentState(stats, "verified_success", id, now)
	}
}

func (s *State) recordOperationalEvidence(agentID, reason string, severity float64, chunk *ChunkRecord, now time.Time) bool {
	stats := s.agentStats(agentID)
	s.ensureTrust(stats, now)
	shared := s.observeNetworkFailure(agentID, now)
	scale := 1.0
	if shared {
		scale = s.Config.SharedNetworkPenaltyScale
	}
	if s.Config.EnableOperationalTrust {
		stats.OperationalReliability = clamp01(stats.OperationalReliability - clamp01(severity)*scale)
	}
	stats.OperationalObservations++
	stats.OperationalEvidence = append(stats.OperationalEvidence, EvidenceRecord{ID: evidenceID(agentID, reason, chunk.Index, chunk.Attempt, now), Timestamp: now.UTC(), Class: EvidenceOperational, Reason: reason, Severity: clamp01(severity), ChunkIndex: chunk.Index, Attempt: chunk.Attempt, SharedNetwork: shared})
	if len(stats.OperationalEvidence) > s.Config.EvidenceWindowSize {
		stats.OperationalEvidence = append([]EvidenceRecord(nil), stats.OperationalEvidence[len(stats.OperationalEvidence)-s.Config.EvidenceWindowSize:]...)
	}
	s.applyAgentState(stats, "operational_evidence:"+reason, "", now)
	return shared
}

func (s *State) observeNetworkFailure(agentID string, now time.Time) bool {
	if !s.Config.EnableSharedNetwork {
		return false
	}
	s.NetworkFailures = append(s.NetworkFailures, networkFailure{Timestamp: now, AgentID: agentID})
	cutoff := now.Add(-time.Duration(s.Config.NetworkWindowSeconds) * time.Second)
	start := 0
	for start < len(s.NetworkFailures) && s.NetworkFailures[start].Timestamp.Before(cutoff) {
		start++
	}
	s.NetworkFailures = append([]networkFailure(nil), s.NetworkFailures[start:]...)
	agents := map[string]struct{}{}
	for _, failure := range s.NetworkFailures {
		agents[failure.AgentID] = struct{}{}
	}
	registered := 0
	for _, candidate := range s.Agents {
		if candidate.Registered {
			registered++
		}
	}
	if registered < len(agents) {
		registered = len(agents)
	}
	if registered == 0 {
		return false
	}
	s.NetworkFailureRate = float64(len(agents)) / float64(registered)
	wasDegraded := s.SharedNetworkDegraded
	s.SharedNetworkDegraded = len(agents) >= s.Config.NetworkMinimumAgents && s.NetworkFailureRate >= s.Config.NetworkFailureRate
	if s.SharedNetworkDegraded && !wasDegraded {
		s.CorrelatedDegradationDetections++
	}
	if s.SharedNetworkDegraded {
		cooldown := now.Add(time.Duration(s.Config.SharedNetworkCooldownSeconds) * time.Second)
		for agentID := range agents {
			stats := s.agentStats(agentID)
			if stats.OperationalCooldownUntil.Before(cooldown) {
				if !stats.CooldownRecoveryPending || !now.Before(stats.OperationalCooldownUntil) {
					s.CooldownActivations++
				}
				stats.OperationalCooldownUntil = cooldown
				stats.CooldownRecoveryPending = true
			}
		}
	}
	return s.SharedNetworkDegraded
}

func (s *State) applyAgentState(stats *AgentStats, reason, evidenceID string, now time.Time) {
	if s.cp1Fixed() {
		s.cp1FixedApplyState(stats, reason, evidenceID, now)
		return
	}
	if stats.Quarantined || stats.AgentState == AgentQuarantined {
		return
	}
	if stats.SecurityTrust < s.Config.SecurityDeprioritizeAt || stats.OperationalReliability < s.Config.OperationalDeprioritizeAt {
		s.transition(stats, AgentDeprioritized, reason, evidenceID, now)
		return
	}
	if stats.AgentState != AgentProbation && stats.AgentState != AgentRecovered {
		s.transition(stats, AgentHealthy, reason, evidenceID, now)
	}
}

func (s *State) adaptiveQuarantineRequired(stats *AgentStats) bool {
	if !s.Config.EnableQuarantine || !s.Config.EnableAdaptiveThreshold {
		return false
	}
	failures := 0
	for _, evidence := range stats.SecurityEvidence {
		if evidence.Class == EvidenceSecurity {
			failures++
		}
	}
	return failures >= s.Config.MinimumSecurityEvidence && stats.SecuritySuspicionScore >= s.Config.AdaptiveQuarantineScore
}

// authenticatedRepeatGateRequired is an additional, versioned candidate rule.
// Verified successes cannot erase repeated independent integrity failures, while
// operational/network evidence never contributes to this gate.
func (s *State) authenticatedRepeatGateRequired(stats *AgentStats) bool {
	if !s.Config.EnableQuarantine || !s.Config.EnableAuthenticatedRepeatGate {
		return false
	}
	seen := make(map[[2]int]struct{})
	for _, evidence := range stats.SecurityEvidence {
		if evidence.Class != EvidenceSecurity || !evidence.Authenticated || evidence.CryptoConfidence < 1 || evidence.Severity+1e-9 < s.Config.AuthenticatedRepeatMinSeverity || evidence.ID == "" {
			continue
		}
		key := [2]int{evidence.ChunkIndex, evidence.Attempt}
		seen[key] = struct{}{}
		if len(seen) >= s.Config.AuthenticatedRepeatMinFailures {
			return true
		}
	}
	return false
}

func (s *State) quarantine(stats *AgentStats, reason, evidenceID string, now time.Time) {
	if !s.Config.EnableQuarantine {
		return
	}
	stats.QuarantinedUntil = now.Add(s.QuarantineDuration)
	stats.ProbationRemaining = 0
	s.transition(stats, AgentQuarantined, reason, evidenceID, now)
}

func (s *State) DecisionTrace(index int, chunkSize int64, now time.Time, ttl time.Duration) CausalDecisionTrace {
	trace := CausalDecisionTrace{PolicyVersion: s.Config.PolicyVersion, ConfigDigest: s.Config.Digest(), Timestamp: now.UTC(), ChunkIndex: index, ChunkSize: chunkSize, SharedNetworkDegraded: s.SharedNetworkDegraded, NetworkFailureRate: s.NetworkFailureRate, DiversityEnabled: s.Config.EnableDiversityScheduling}
	ids := make([]string, 0, len(s.Agents))
	for id := range s.Agents {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	chunk := s.Chunks[index]
	for _, id := range ids {
		stats := s.Agents[id]
		s.ensureTrust(stats, now)
		availability, prediction := s.availabilityAndPrediction(stats)
		decision := CandidateDecision{AgentID: id, State: stats.AgentState, SecurityTrust: stats.SecurityTrust, OperationalReliability: stats.OperationalReliability, PerformanceScore: s.performanceScore(stats), Capacity: effectiveCapacity(stats, s.Config), InFlight: maxInt(stats.HeartbeatInFlight, stats.ActiveAssignments), AvailableSlots: stats.AvailableSlots, QueueDepth: stats.QueueDepth, CPUPressure: stats.CPUPressure, MemoryPressure: stats.MemoryPressure, DiskPressure: stats.DiskPressure, HasRequestedReplica: !stats.ReplicaInventoryKnown || stats.ReplicaChunks[index], Forecast: s.forecastSnapshot(stats), AvailabilityScore: availability, PredictionFactor: prediction, ReasonCodes: append([]string(nil), stats.ForecastReasonCodes...), FairnessContribution: 1 / (1 + float64(stats.Assigned)), FinalScore: s.agentScore(stats), VerifiedSamples: stats.Completed, VerifiedBytes: stats.VerifiedBytes, MeasuredThroughputMbps: stats.VerifiedThroughput, EWMAThroughputMbps: stats.EWMAThroughput, EWMALatencyMS: stats.EWMALatencyMS}
		decision.SecurityObservations, decision.OperationalObservations = stats.SecurityObservations, stats.OperationalObservations
		decision.ReportedTotalOperationDurationMS = stats.TotalDurationMS
		if s.Config.EnableDiversityScheduling && s.Inventory != nil {
			if placement, ok := s.Inventory.Placement(id); ok {
				decision.FailureDomain = placement.FailureDomain
			}
		}
		switch {
		case stats.Revoked:
			decision.Exclusion = "trusted_key_revoked"
		case !stats.Registered:
			decision.Exclusion = "not_registered"
		case !isAgentAlive(stats, now, ttl):
			decision.Exclusion = "heartbeat_expired"
		case now.Before(stats.OperationalCooldownUntil):
			decision.Exclusion = "operational_cooldown"
		case s.Policy != PolicyPerformanceOnly && stats.Quarantined:
			decision.Exclusion = "quarantined"
			decision.ReasonCodes = append(decision.ReasonCodes, "security_eligibility_boundary")
		case s.Config.EnableDiversityScheduling && decision.FailureDomain == "":
			decision.Exclusion = "trusted_inventory_missing"
		case chunkSize > 0 && stats.MaxChunkBytes > 0 && chunkSize > stats.MaxChunkBytes:
			decision.Exclusion = "chunk_exceeds_capability"
		case stats.ReplicaInventoryKnown && !stats.ReplicaChunks[index]:
			decision.Exclusion = "requested_replica_unavailable"
		case stats.CapacityReportV2 && stats.AvailableSlots <= 0:
			decision.Exclusion = "advertised_slots_exhausted"
		case decision.InFlight >= effectiveCapacity(stats, s.Config):
			decision.Exclusion = "capacity_exhausted"
		case stats.ProbationRemaining > 0 && decision.InFlight > 0:
			decision.Exclusion = "probation_inflight_limit"
		default:
			decision.Eligible = true
			decision.SelectionPool = "healthy"
			if chunk != nil && s.Policy != PolicyPerformanceOnly && hasAgent(chunk.AvoidAgents, id) {
				decision.SelectionPool = "fallback"
				decision.ReasonCodes = append(decision.ReasonCodes, "prior_failure_for_chunk")
			}
		}
		trace.Candidates = append(trace.Candidates, decision)
	}
	return trace
}

func effectiveCapacity(stats *AgentStats, cfg Config) int {
	capacity := stats.Capacity
	if capacity <= 0 || capacity > cfg.MaxInFlightPerAgent {
		capacity = cfg.MaxInFlightPerAgent
	}
	return capacity
}

func hasAgent(values map[string]struct{}, id string) bool {
	_, ok := values[id]
	return ok
}
