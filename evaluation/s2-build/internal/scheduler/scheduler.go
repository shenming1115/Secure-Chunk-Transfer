package scheduler

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/protocol"
)

type Policy string

func (s *State) isDualTrustPolicy() bool {
	return s.Policy == PolicyDualTrustAdaptive || s.Policy == PolicyDualTrustRepeat3 || s.IsProvenancePolicy()
}

func (s *State) IsProvenancePolicy() bool {
	return s.Policy == PolicyDualTrustProvenance || s.Policy == PolicyDualTrustProvenanceV2
}

const (
	PolicyDualTrustProvenanceV2   Policy = "dual-trust-provenance-v2"
	PolicyDualTrustProvenance     Policy = "dual-trust-provenance-v1"
	PolicyVerificationDrivenFixed Policy = "verification-driven-fixed"
	PolicyDualTrustAdaptive       Policy = "dual-trust-adaptive"
	PolicyDualTrustRepeat3        Policy = "dual-trust-adaptive-repeat3"
	PolicyVerificationDriven      Policy = PolicyVerificationDrivenFixed
	PolicyPerformanceOnly         Policy = "performance-only"
	PolicyVerificationOnly        Policy = "verification-only"
)

type ChunkState string

const (
	StatePending    ChunkState = "pending"
	StateInProgress ChunkState = "in_progress"
	StateCompleted  ChunkState = "completed"
	StateRejected   ChunkState = "rejected"
	StateFailed     ChunkState = "failed"
)

type ChunkRecord struct {
	Index           int
	ExpectedSize    int64
	State           ChunkState
	Attempt         int
	AssignedAgent   string
	AvoidAgents     map[string]struct{}
	LeaseDeadline   time.Time
	LastSentAt      time.Time
	CompletedAt     time.Time
	LastReason      string
	LastError       string
	ReceiptVerified bool
	// Set only after a verified receipt attests the entire erasure group. This
	// is Receiver reconstruction, not evidence of delivery by another Agent.
	ReconstructedFrom *int `json:"reconstructed_from,omitempty"`
	DurationMS        int64
	PlacementGroup    string
	ParityShards      int
	AssignedDomain    string
	PlacementWidth    int
}

type AgentStats struct {
	Assigned                        int
	Completed                       int
	Rejected                        int
	Failed                          int
	Timeout                         int
	Stale                           int
	TotalDurationMS                 int64
	AverageDuration                 int64
	LastSeen                        time.Time
	Registered                      bool
	AgentKeyID                      string
	Revoked                         bool
	RevokedAt                       time.Time
	Status                          string
	ReliabilityPenalty              int
	ReliabilityScore                float64
	HashMismatches                  int
	MetadataMismatches              int
	ReplayMismatches                int
	InvalidReceipts                 int
	VerifiedBytes                   int64
	VerifiedThroughput              float64
	EWMAThroughput                  float64
	EWMALatencyMS                   float64
	HeartbeatInFlight               int
	ActiveAssignments               int
	Capacity                        int
	AvailableSlots                  int
	CapacityReportV2                bool
	QueueDepth                      int
	CPUPressure                     float64
	MemoryPressure                  float64
	DiskPressure                    float64
	ReplicaInventoryKnown           bool
	ReplicaChunks                   map[int]bool
	MaxChunkBytes                   int64
	Capabilities                    []string
	LastPenaltyAt                   time.Time
	LastAssignedAt                  time.Time
	ProbationRemaining              int
	SecurityFailures                int
	TransportFailures               int
	HealthyCompletions              int
	Suspicious                      bool
	Quarantined                     bool
	QuarantinedUntil                time.Time
	SecurityTrust                   float64
	OperationalReliability          float64
	PerformanceScore                float64
	AgentState                      AgentState
	StateSince                      time.Time
	LastTransitionReason            string
	OperationalCooldownUntil        time.Time
	CooldownRecoveryPending         bool
	Transitions                     []StateTransition
	SecurityEvidence                []EvidenceRecord
	OperationalEvidence             []EvidenceRecord
	SecurityObservations            int
	OperationalObservations         int
	ConsecutiveSecurityFailures     int
	ConsecutiveSecuritySuccesses    int
	SecurityFailureDensity          float64
	SecuritySuspicionScore          float64
	OnOffPatternDetections          int
	ProbationRelapses               int
	RecoverySuccesses               int
	GroundTruth                     string
	ForecastObservations            int
	ForecastHeartbeatObservations   int
	EWMAValidCompletionRate         float64
	EWMATimeoutRate                 float64
	EWMARetryRate                   float64
	EWMAFailureRate                 float64
	EWMACapacitySaturation          float64
	EWMALatencyTrend                float64
	EWMASlotShrinkTrend             float64
	PreviousForecastLatencyMS       float64
	PreviousAvailableSlots          int
	PredictedOperationalRisk        float64
	PredictedOperationalReliability float64
	ForecastReasonCodes             []string
	LastForecastAt                  time.Time
}

type State struct {
	ReceiverEvidenceKeyring         *identity.Keyring `json:"-"`
	EvidenceKeyring                 *identity.Keyring `json:"-"`
	LastResultProvenance            *ResultProvenance `json:",omitempty"`
	UnattributedResults             uint64            `json:",omitempty"`
	securityEvidenceAuthorized      bool
	Chunks                          map[int]*ChunkRecord
	Agents                          map[string]*AgentStats
	MaxAttempts                     int
	LeaseTimeout                    time.Duration
	StaleResults                    int
	Timeouts                        int
	Requeues                        int
	MaxAttemptFailures              int
	UnattributedTimeouts            int
	Policy                          Policy
	QuarantineDuration              time.Duration
	FinalFileVerified               bool
	Config                          Config
	SelectionCount                  int
	RoundRobinAfter                 string `json:"round_robin_after,omitempty"`
	ProcessedResults                map[string]bool
	NetworkFailures                 []networkFailure
	SharedNetworkDegraded           bool
	NetworkFailureRate              float64
	LastDecisionTrace               CausalDecisionTrace
	OriginalAssignments             int
	RetryAttempts                   int
	UniqueChunksRetried             map[int]bool
	DuplicateRetriesPrevented       int
	CooldownActivations             int
	CorrelatedDegradationDetections int
	LateResultsReceived             int
	LateResultsAccepted             int
	LateResultsRejected             int
	EligibilityRecoveries           int
	Inventory                       *TrustedInventory `json:"-"`
}

var (
	ErrMissingReceipt  = errors.New("missing receiver receipt")
	ErrInvalidReceipt  = errors.New("invalid receiver receipt")
	ErrMismatchedChunk = errors.New("receipt does not match expected chunk")
	ErrStaleResult     = errors.New("stale result ignored")
	ErrDuplicateResult = errors.New("duplicate result ignored")
)

const (
	DefaultAgentHeartbeatTTL  = 5 * time.Second
	DefaultQuarantineDuration = 30 * time.Second
)

func NewState(totalChunks int) *State {
	return NewStateWithOptions(totalChunks, 3, 5*time.Second)
}

func NewStateWithOptions(totalChunks, maxAttempts int, leaseTimeout time.Duration) *State {
	return NewStateWithConfig(totalChunks, maxAttempts, leaseTimeout, DefaultConfig())
}

func NewStateWithConfig(totalChunks, maxAttempts int, leaseTimeout time.Duration, cfg Config) *State {
	if maxAttempts <= 0 {
		maxAttempts = 1
	}
	if leaseTimeout <= 0 {
		leaseTimeout = 5 * time.Second
	}
	chunks := make(map[int]*ChunkRecord, totalChunks)
	for i := 0; i < totalChunks; i++ {
		chunks[i] = &ChunkRecord{Index: i, State: StatePending, AvoidAgents: make(map[string]struct{})}
	}
	return &State{
		Chunks:              chunks,
		Agents:              make(map[string]*AgentStats),
		MaxAttempts:         maxAttempts,
		LeaseTimeout:        leaseTimeout,
		Policy:              PolicyVerificationDriven,
		QuarantineDuration:  cfg.QuarantineDuration(),
		Config:              cfg,
		ProcessedResults:    make(map[string]bool),
		UniqueChunksRetried: make(map[int]bool),
	}
}

func (s *State) SetPolicy(policy Policy) error {
	switch policy {
	case PolicyVerificationDrivenFixed, PolicyDualTrustAdaptive, PolicyDualTrustRepeat3, PolicyDualTrustProvenance, PolicyDualTrustProvenanceV2, PolicyPerformanceOnly, PolicyVerificationOnly:
		if (s.Config.RequireProvenance || s.Config.PolicyVersion == "dual-trust-v5-provenance2") && policy != PolicyDualTrustProvenanceV2 {
			return fmt.Errorf("provenance config requires dual-trust-provenance-v2; legacy policy contradicts security claim")
		}
		if policy == PolicyDualTrustProvenanceV2 && (!s.Config.RequireProvenance || s.Config.EvidenceDestination == "" || s.Config.PolicyVersion != "dual-trust-v5-provenance2" || !s.Config.EnableAuthenticatedRepeatGate) {
			return fmt.Errorf("provenance-v2 requires explicit versioned config, destination and repeat gate")
		}
		if policy == PolicyDualTrustProvenance && (!s.Config.EnableAuthenticatedRepeatGate || s.Config.PolicyVersion != "dual-trust-v4-provenance1") {
			return fmt.Errorf("provenance policy requires dual-trust-v4-provenance1 and repeat gate")
		}
		if policy == PolicyDualTrustRepeat3 && (!s.Config.EnableAuthenticatedRepeatGate || s.Config.PolicyVersion != "dual-trust-v3-authenticated-repeat3") {
			return errors.New("repeat3 policy requires its versioned authenticated repeat gate configuration")
		}
		s.Policy = policy
		return nil
	default:
		return fmt.Errorf("unknown scheduling policy %q", policy)
	}
}

// ConfigurePlacement derives placement cohorts from authenticated manifest metadata.
func (s *State) ConfigurePlacement(m *manifest.Manifest) {
	if m == nil {
		return
	}
	if m.StorageProfile == manifest.StorageProfileErasureCoded {
		width := m.ErasureCoding.DataShards + m.ErasureCoding.ParityShards
		for index, chunk := range m.Chunks {
			if record := s.Chunks[index]; record != nil {
				record.PlacementGroup = fmt.Sprintf("erasure:%d", chunk.GroupID)
				record.ParityShards = m.ErasureCoding.ParityShards
				record.PlacementWidth = width
			}
		}
		return
	}
	setSize := s.Config.DiversityReplicaSetSize
	if setSize < 1 {
		setSize = 1
	}
	for index := range m.Chunks {
		if record := s.Chunks[index]; record != nil {
			record.PlacementGroup = fmt.Sprintf("replica-set:%d", index/setSize)
			record.PlacementWidth = setSize
		}
	}
}

// ReconcileVerifiedChunks trusts only a receiver status whose HMAC and
// manifest digest were already verified by the caller.
func (s *State) ReconcileVerifiedChunks(indices []int, now time.Time) error {
	seen := make(map[int]bool, len(indices))
	for _, index := range indices {
		chunk, ok := s.Chunks[index]
		if !ok || seen[index] {
			return fmt.Errorf("invalid verified chunk index %d", index)
		}
		seen[index] = true
		// A verified receiver status can recover a chunk whose result was lost
		// when the coordinator stopped. It proves accepted bytes, but not which
		// agent's result the coordinator accepted. Keep that provenance distinct
		// from a normally verified agent receipt.
		if chunk.State != StateCompleted {
			chunk.AssignedAgent = ""
			chunk.LastReason = "receiver_attested_recovery"
		}
		chunk.State = StateCompleted
		chunk.ReceiptVerified = true
		chunk.CompletedAt = now
		chunk.AssignedDomain = ""
		chunk.LeaseDeadline = time.Time{}
	}
	return nil
}

func (s *State) AvoidAgents(index int) []string {
	chunk, ok := s.Chunks[index]
	if !ok || len(chunk.AvoidAgents) == 0 {
		return nil
	}
	agents := make([]string, 0, len(chunk.AvoidAgents))
	for agentID := range chunk.AvoidAgents {
		agents = append(agents, agentID)
	}
	return agents
}

func (s *State) MarkPublished(index int, now time.Time) (int, bool) {
	return s.MarkPublishedTo(index, "", now)
}

func (s *State) MarkPublishedTo(index int, agentID string, now time.Time) (int, bool) {
	if s.IsProvenancePolicy() {
		if stats := s.Agents[agentID]; stats == nil || stats.Quarantined || stats.Revoked {
			return 0, false
		}
	}
	chunk, ok := s.Chunks[index]
	if !ok || isTerminal(chunk.State) || chunk.Attempt >= s.MaxAttempts {
		return 0, false
	}
	if chunk.State == StateInProgress {
		s.DuplicateRetriesPrevented++
		return 0, false
	}
	chunk.Attempt++
	if chunk.Attempt == 1 {
		s.OriginalAssignments++
	} else {
		s.RetryAttempts++
		if s.UniqueChunksRetried == nil {
			s.UniqueChunksRetried = make(map[int]bool)
		}
		s.UniqueChunksRetried[index] = true
	}
	chunk.State = StateInProgress
	chunk.AssignedAgent = agentID
	chunk.AssignedDomain = ""
	if s.Config.EnableDiversityScheduling && s.Inventory != nil && agentID != "" {
		if placement, found := s.Inventory.Placement(agentID); found {
			chunk.AssignedDomain = placement.FailureDomain
		}
	}
	chunk.LastSentAt = now
	chunk.LeaseDeadline = now.Add(s.LeaseTimeout)
	chunk.LastError = ""
	chunk.ReceiptVerified = false
	if agentID != "" {
		stats := s.agentStats(agentID)
		stats.Assigned++
		stats.ActiveAssignments++
		stats.LastAssignedAt = now
		stats.LastSeen = now
	}
	return chunk.Attempt, true
}

func (s *State) RegisterAgent(agentID, status string, now time.Time) {
	stats := s.agentStats(agentID)
	stats.Registered = true
	stats.Status = status
	stats.LastSeen = now
}

func (s *State) RegisterHeartbeat(heartbeat protocol.AgentHeartbeat, now time.Time) {
	stats := s.agentStats(heartbeat.AgentID)
	stats.Registered = true
	if heartbeat.AgentKeyID != "" {
		stats.AgentKeyID = heartbeat.AgentKeyID
	}
	stats.Status = heartbeat.Status
	stats.LastSeen = now
	capacity := heartbeat.Capacity
	if heartbeat.MaxConcurrency > 0 {
		capacity = heartbeat.MaxConcurrency
	}
	if capacity <= 0 || capacity > s.Config.MaxInFlightPerAgent {
		capacity = s.Config.MaxInFlightPerAgent
	}
	inFlight := heartbeat.InFlight
	if inFlight < 0 {
		inFlight = capacity
	}
	if inFlight > capacity {
		inFlight = capacity
	}
	stats.HeartbeatInFlight = inFlight
	stats.Capacity = capacity
	if heartbeat.ProtocolVersion >= 2 {
		stats.CapacityReportV2 = true
		available := heartbeat.AvailableSlots
		if available < 0 {
			available = 0
		}
		if available > capacity-inFlight {
			available = capacity - inFlight
		}
		stats.AvailableSlots = available
		stats.QueueDepth = min(maxInt(heartbeat.QueueDepth, 0), 1_000_000)
		stats.CPUPressure = clamp01(heartbeat.CPUPressure)
		stats.MemoryPressure = clamp01(heartbeat.MemoryPressure)
		stats.DiskPressure = clamp01(heartbeat.DiskPressure)
		stats.ReplicaInventoryKnown = hasCapability(heartbeat.Capabilities, "replica-inventory")
		stats.ReplicaChunks = make(map[int]bool, len(heartbeat.ReplicaChunks))
		for _, index := range heartbeat.ReplicaChunks {
			if index >= 0 {
				stats.ReplicaChunks[index] = true
			}
		}
	} else {
		stats.CapacityReportV2 = false
		stats.AvailableSlots = capacity - inFlight
	}
	stats.MaxChunkBytes = heartbeat.MaxChunkBytes
	stats.Capabilities = append(stats.Capabilities[:0], heartbeat.Capabilities...)
	stats.GroundTruth = heartbeat.GroundTruth
	s.updateHeartbeatForecast(stats, heartbeat, now)
}

func (s *State) SelectAgent(index int, now time.Time, ttl time.Duration) (string, string, bool) {
	return s.SelectAgentForChunk(index, 0, now, ttl)
}

func (s *State) SelectAgentForChunk(index int, chunkSize int64, now time.Time, ttl time.Duration) (string, string, bool) {
	return s.SelectAgentForChunkWithAdmission(index, chunkSize, now, ttl, nil)
}

// SelectAgentForChunkWithAdmission records the candidates at the actual
// selection boundary. Admission may only narrow the existing security pool.
// The owner supplies a bounded reason code, never a credential or source error.
func (s *State) SelectAgentForChunkWithAdmission(index int, chunkSize int64, now time.Time, ttl time.Duration, admit func(string) string) (string, string, bool) {
	if ttl <= 0 {
		ttl = DefaultAgentHeartbeatTTL
	}
	chunk, ok := s.Chunks[index]
	if !ok {
		return "", "unknown_chunk", false
	}
	// Expiry and penalty recovery change eligibility and scores; capture after
	// those mutations, before publication updates assignment counts.
	for _, stats := range s.Agents {
		s.refreshQuarantine(stats, now)
		s.decayPenalty(stats, now)
	}
	s.LastDecisionTrace = s.DecisionTrace(index, chunkSize, now, ttl)
	s.LastDecisionTrace.CaptureVersion = 1
	byID := make(map[string]*CandidateDecision, len(s.LastDecisionTrace.Candidates))
	for i := range s.LastDecisionTrace.Candidates {
		c := &s.LastDecisionTrace.Candidates[i]
		byID[c.AgentID] = c
	}

	var healthy []*agentCandidate
	var fallback []*agentCandidate
	for agentID, stats := range s.Agents {
		if !stats.Registered || stats.Revoked || !isAgentAlive(stats, now, ttl) {
			continue
		}
		if now.Before(stats.OperationalCooldownUntil) {
			continue
		}
		if stats.CooldownRecoveryPending && !stats.OperationalCooldownUntil.IsZero() {
			stats.CooldownRecoveryPending = false
			stats.OperationalCooldownUntil = time.Time{}
			s.EligibilityRecoveries++
		}
		if chunkSize > 0 && stats.MaxChunkBytes > 0 && chunkSize > stats.MaxChunkBytes {
			continue
		}
		if stats.ReplicaInventoryKnown && !stats.ReplicaChunks[index] {
			continue
		}
		if stats.CapacityReportV2 && stats.AvailableSlots <= 0 {
			continue
		}
		capacity := stats.Capacity
		if capacity <= 0 || capacity > s.Config.MaxInFlightPerAgent {
			capacity = s.Config.MaxInFlightPerAgent
		}
		if maxInt(stats.HeartbeatInFlight, stats.ActiveAssignments) >= capacity {
			continue
		}
		if stats.ProbationRemaining > 0 && maxInt(stats.HeartbeatInFlight, stats.ActiveAssignments) > 0 {
			continue
		}
		if admit != nil {
			if reason := admit(agentID); reason != "" {
				if c := byID[agentID]; c != nil {
					c.Eligible = false
					c.SelectionPool = ""
					// Only defined admission codes can enter authenticated evidence.
					switch reason {
					case "adaptive_window", "adaptive_unavailable", "agent_evidence_mode_incompatible":
						c.Exclusion = reason
					default:
						c.Exclusion = "admission_denied"
					}
				}
				continue
			}
		}
		candidate := &agentCandidate{ID: agentID, Stats: stats}
		if s.Policy == PolicyPerformanceOnly {
			healthy = append(healthy, candidate)
			continue
		}
		if stats.Quarantined {
			continue
		}
		if _, avoided := chunk.AvoidAgents[agentID]; avoided {
			fallback = append(fallback, candidate)
			continue
		}
		healthy = append(healthy, candidate)
	}

	s.SelectionCount++
	healthy, diversityReason := s.diversityCandidates(healthy, chunk)
	fallback, _ = s.diversityCandidates(fallback, chunk)
	s.finalizeDecisionCandidates(healthy, fallback)
	if selected := s.bestCandidate(healthy); selected != nil {
		if s.Config.SelectionStrategy == "round-robin" {
			s.RoundRobinAfter = selected.ID
		}
		s.LastDecisionTrace.SelectedAgent = selected.ID
		s.recordSelectedDomain(selected.ID)
		if len(chunk.AvoidAgents) > 0 {
			s.LastDecisionTrace.Reason = "healthy_registered_avoiding_prior_failure"
			return selected.ID, "healthy_registered_avoiding_prior_failure", true
		}
		reason := "healthy_registered"
		if diversityReason != "" {
			reason = diversityReason
		}
		s.LastDecisionTrace.Reason = reason
		return selected.ID, reason, true
	}
	if selected := s.bestCandidate(fallback); selected != nil {
		if s.Config.SelectionStrategy == "round-robin" {
			s.RoundRobinAfter = selected.ID
		}
		s.LastDecisionTrace.SelectedAgent = selected.ID
		s.recordSelectedDomain(selected.ID)
		s.LastDecisionTrace.Reason = "fallback_no_healthy_agent"
		return selected.ID, "fallback_no_healthy_agent", true
	}
	s.LastDecisionTrace.Reason = "shared_queue_no_registered_agent"
	return "", "shared_queue_no_registered_agent", false
}

// RevokeAgent is called only by the Coordinator scheduler owner. It prevents
// new assignments and immediately releases active leases for reassignment.
func (s *State) RevokeAgent(agentID string, now time.Time) []int {
	stats := s.agentStats(agentID)
	stats.Revoked = true
	stats.RevokedAt = now.UTC()
	stats.Registered = false
	stats.Quarantined = true
	stats.AgentState = AgentQuarantined
	stats.LastTransitionReason = "trusted_keyring_revocation"
	var released []int
	for index, chunk := range s.Chunks {
		if chunk.State == StateInProgress && chunk.AssignedAgent == agentID {
			chunk.State = StatePending
			chunk.AssignedAgent = ""
			chunk.AssignedDomain = ""
			chunk.LeaseDeadline = time.Time{}
			chunk.LastError = "assignment_released_after_key_revocation"
			if stats.ActiveAssignments > 0 {
				stats.ActiveAssignments--
			}
			s.Requeues++
			released = append(released, index)
		}
	}
	return released
}

func (s *State) AuthorizeAgent(agentID string) {
	if stats := s.Agents[agentID]; stats != nil {
		stats.Revoked = false
		stats.RevokedAt = time.Time{}
		// Registration is restored only by a fresh authenticated heartbeat.
	}
}

func (s *State) diversityCandidates(input []*agentCandidate, chunk *ChunkRecord) ([]*agentCandidate, string) {
	if !s.Config.EnableDiversityScheduling {
		return input, ""
	}
	s.LastDecisionTrace.PlacementGroup = chunk.PlacementGroup
	if s.Inventory == nil {
		s.LastDecisionTrace.DegradedDiversity = true
		s.LastDecisionTrace.ConstraintRelaxation = "trusted_inventory_unavailable"
		return nil, "diversity_constraint_wait"
	}
	maxPerDomain := s.Config.DiversityMaxPerDomain
	if maxPerDomain == 0 {
		maxPerDomain = 1
		if chunk.ParityShards > 0 {
			maxPerDomain = chunk.ParityShards
		}
	}
	requested := chunk.PlacementWidth
	if requested < 1 {
		requested = 1
	}
	requested = (requested + maxPerDomain - 1) / maxPerDomain
	s.LastDecisionTrace.RequestedDomains = requested
	s.LastDecisionTrace.MaxPerDomain = maxPerDomain
	counts := map[string]int{}
	for _, record := range s.Chunks {
		if record.PlacementGroup == chunk.PlacementGroup && record.Index != chunk.Index && record.AssignedDomain != "" && (record.State == StateInProgress || record.State == StateCompleted) {
			counts[record.AssignedDomain]++
		}
	}
	selectedDomains := make([]string, 0, len(counts))
	for domain := range counts {
		selectedDomains = append(selectedDomains, domain)
	}
	sort.Strings(selectedDomains)
	s.LastDecisionTrace.SelectedDomains = selectedDomains
	candidateSet := map[string]bool{}
	preferred := make([]*agentCandidate, 0, len(input))
	for _, candidate := range input {
		placement, ok := s.Inventory.Placement(candidate.ID)
		if !ok {
			continue
		}
		candidateSet[placement.FailureDomain] = true
		if counts[placement.FailureDomain] < maxPerDomain {
			preferred = append(preferred, candidate)
		}
	}
	candidateDomains := make([]string, 0, len(candidateSet))
	allDomains := map[string]bool{}
	for _, domain := range selectedDomains {
		allDomains[domain] = true
	}
	for domain := range candidateSet {
		candidateDomains = append(candidateDomains, domain)
		allDomains[domain] = true
	}
	sort.Strings(candidateDomains)
	s.LastDecisionTrace.CandidateDomains = candidateDomains
	if len(allDomains) < requested {
		s.LastDecisionTrace.DegradedDiversity = true
		s.LastDecisionTrace.ConstraintRelaxation = "insufficient_eligible_failure_domains"
	}
	if len(preferred) > 0 {
		if s.LastDecisionTrace.DegradedDiversity {
			return preferred, "diversity_preferred_degraded"
		}
		return preferred, "diversity_preferred"
	}
	if len(input) > 0 && s.Config.DiversityAllowRelaxation {
		s.LastDecisionTrace.DegradedDiversity = true
		s.LastDecisionTrace.ConstraintRelaxation = "per_domain_limit_relaxed"
		return input, "diversity_relaxed_domain_limit"
	}
	return nil, "diversity_constraint_wait"
}

func (s *State) recordSelectedDomain(agentID string) {
	if !s.Config.EnableDiversityScheduling || s.Inventory == nil {
		return
	}
	if placement, ok := s.Inventory.Placement(agentID); ok {
		for _, domain := range s.LastDecisionTrace.SelectedDomains {
			if domain == placement.FailureDomain {
				return
			}
		}
		s.LastDecisionTrace.SelectedDomains = append(s.LastDecisionTrace.SelectedDomains, placement.FailureDomain)
		sort.Strings(s.LastDecisionTrace.SelectedDomains)
	}
}

func hasCapability(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func (s *State) DueTasks(now time.Time) []int {
	var due []int
	for index, chunk := range s.Chunks {
		switch chunk.State {
		case StatePending:
			due = append(due, index)
		case StateInProgress:
			if now.Before(chunk.LeaseDeadline) {
				continue
			}
			if chunk.Attempt >= s.MaxAttempts {
				chunk.State = StateFailed
				chunk.LastError = "max attempts exceeded after timeout"
				s.Timeouts++
				s.MaxAttemptFailures++
				s.markTimeout(chunk, now)
				continue
			}
			chunk.State = StatePending
			chunk.LastError = "lease timeout"
			s.Timeouts++
			s.Requeues++
			s.markTimeout(chunk, now)
			chunk.AssignedAgent = ""
			chunk.AssignedDomain = ""
			due = append(due, index)
		}
	}
	return due
}

func (s *State) ApplyVerifiedResult(result protocol.ChunkResult, m *manifest.Manifest, secret []byte, now time.Time) error {
	if s.IsProvenancePolicy() {
		return s.applyProvenanceResult(result, m, secret, now)
	}
	return s.applyLegacyResult(result, m, secret, now)
}

func (s *State) applyLegacyResult(result protocol.ChunkResult, m *manifest.Manifest, secret []byte, now time.Time) error {
	chunk, ok := s.Chunks[result.ChunkIndex]
	if !ok {
		s.StaleResults++
		return fmt.Errorf("%w: unknown chunk index %d", ErrStaleResult, result.ChunkIndex)
	}
	resultKey := fmt.Sprintf("%s/%s/%d/%d/%s/%s", result.FileID, result.SessionID, result.ChunkIndex, result.Attempt, result.AgentID, result.Status)
	if result.Receipt != nil {
		resultKey += "/" + result.Receipt.Signature
	}
	if s.ProcessedResults == nil {
		s.ProcessedResults = make(map[string]bool)
	}
	if s.ProcessedResults[resultKey] {
		return fmt.Errorf("%w: %s", ErrDuplicateResult, resultKey)
	}
	s.ProcessedResults[resultKey] = true
	stats := s.agentStats(result.AgentID)
	s.ensureTrust(stats, now)
	stats.LastSeen = now

	if isTerminal(chunk.State) || chunk.State != StateInProgress || result.Attempt != chunk.Attempt {
		if result.Attempt < chunk.Attempt || isTerminal(chunk.State) {
			s.LateResultsReceived++
			s.LateResultsRejected++
		}
		s.markStale(stats, now)
		return fmt.Errorf("%w: chunk=%d result_attempt=%d current_attempt=%d state=%s",
			ErrStaleResult, result.ChunkIndex, result.Attempt, chunk.Attempt, chunk.State)
	}
	if chunk.AssignedAgent != "" && result.AgentID != chunk.AssignedAgent {
		stats.Stale++
		s.StaleResults++
		if s.Policy != PolicyPerformanceOnly {
			s.recordSecurityEvidence(result.AgentID, "identity_mismatch", 1, 1, chunk, now)
		}
		if s.cp1Fixed() {
			s.cp1FixedQuarantineIfRequired(stats, now)
		}
		return fmt.Errorf("%w: chunk=%d assigned_agent=%s result_agent=%s",
			ErrStaleResult, result.ChunkIndex, chunk.AssignedAgent, result.AgentID)
	}

	wasSharedAssignment := chunk.AssignedAgent == ""
	chunk.AssignedAgent = result.AgentID
	chunk.DurationMS = result.DurationMS
	chunk.LastError = result.Error
	if wasSharedAssignment {
		stats.Assigned++
	} else if stats.ActiveAssignments > 0 {
		stats.ActiveAssignments--
	}
	storageFailure := result.Status == protocol.ResultRejected && result.Receipt != nil && result.Receipt.Reason == string(protocol.RejectWriteFailed) && VerifyReceiptForResult(result, m, secret) == nil
	if !storageFailure {
		s.addDuration(stats, result.DurationMS, m.Chunks[result.ChunkIndex].Size)
	}

	switch result.Status {
	case protocol.ResultCompleted:
		if err := VerifyReceiptForResult(result, m, secret); err != nil {
			stats.Failed++
			stats.InvalidReceipts++
			chunk.LastReason = "invalid_receipt"
			s.recordFailure(result.AgentID, chunk, s.penalty("invalid_receipt", 4), now)
			s.retryOrFail(chunk, stats, now, err.Error())
			return err
		}
		chunk.LastReason = result.Receipt.Reason
		chunk.State = StateCompleted
		chunk.CompletedAt = now
		chunk.ReceiptVerified = true
		if result.Receipt.ProtocolVersion >= 2 {
			for _, satisfiedIndex := range result.Receipt.SatisfiedChunks {
				if satisfiedIndex == result.ChunkIndex {
					continue
				}
				if satisfied, ok := s.Chunks[satisfiedIndex]; ok && !isTerminal(satisfied.State) {
					if satisfied.AssignedAgent != "" {
						if assigned := s.Agents[satisfied.AssignedAgent]; assigned != nil && assigned.ActiveAssignments > 0 {
							assigned.ActiveAssignments--
						}
					}
					satisfied.State = StateCompleted
					satisfied.CompletedAt = now
					satisfied.ReceiptVerified = true
					sourceIndex := result.ChunkIndex
					satisfied.ReconstructedFrom = &sourceIndex
					satisfied.LastReason = "erasure_group_reconstructed"
					satisfied.AssignedAgent = ""
					satisfied.AssignedDomain = ""
					satisfied.LeaseDeadline = time.Time{}
				}
			}
		}
		stats.Completed++
		stats.HealthyCompletions++
		s.updateOutcomeForecast(stats, result.DurationMS, result.Attempt > 1, false, false, true, now)
		if stats.ProbationRemaining > 0 {
			stats.ProbationRemaining--
		}
		s.recordHealthyEvidence(stats, chunk, now)
		// Results can arrive out of order: the receiver may finish the final
		// chunk before the coordinator has applied earlier result messages.
		// Only the coordinator's own terminal state may assert final verification.
		if result.Receipt.FinalFileVerified && s.TerminalCount() == m.TotalChunks {
			s.FinalFileVerified = true
		}
		stats.VerifiedBytes += m.Chunks[result.ChunkIndex].Size
		updateDerivedMetrics(stats)
	case protocol.ResultRejected:
		if err := VerifyReceiptForResult(result, m, secret); err != nil {
			stats.Failed++
			stats.InvalidReceipts++
			chunk.LastReason = "invalid_receipt"
			s.recordFailure(result.AgentID, chunk, s.penalty("invalid_receipt", 4), now)
			s.retryOrFail(chunk, stats, now, err.Error())
			return err
		}
		chunk.LastReason = result.Receipt.Reason
		chunk.ReceiptVerified = true
		if result.Receipt.Reason == string(protocol.RejectWriteFailed) {
			// An authenticated Receiver disk/sync/publish failure is not
			// evidence about the delivering Agent's security or reliability.
			s.retryOrFail(chunk, stats, now, "receiver storage failure")
			return nil
		}
		stats.Rejected++
		s.updateOutcomeForecast(stats, result.DurationMS, result.Attempt > 1, false, true, false, now)
		penalty := s.classifyRejection(stats, result.Receipt.Reason)
		s.recordFailure(result.AgentID, chunk, penalty, now)
		s.retryOrFail(chunk, stats, now, "receiver rejected: "+result.Receipt.Reason)
	case protocol.ResultFailed:
		stats.Failed++
		s.updateOutcomeForecast(stats, result.DurationMS, result.Attempt > 1, false, true, false, now)
		s.recordTransportFailure(result.AgentID, chunk, s.penalty("failed", 2), now)
		s.retryOrFail(chunk, stats, now, result.Error)
	default:
		stats.Failed++
		s.recordFailure(result.AgentID, chunk, s.penalty("unknown", 3), now)
		s.retryOrFail(chunk, stats, now, "unknown result status")
	}
	return nil
}

func VerifyReceiptForResult(result protocol.ChunkResult, m *manifest.Manifest, secret []byte) error {
	if result.Receipt == nil {
		return ErrMissingReceipt
	}
	receipt := result.Receipt
	if result.FileID != m.FileID || result.SessionID != m.SessionID {
		return ErrMismatchedChunk
	}
	if receipt.FileID != m.FileID ||
		receipt.FileVersion != m.FileVersion ||
		receipt.SessionID != m.SessionID ||
		receipt.ChunkIndex != result.ChunkIndex ||
		receipt.Attempt != result.Attempt ||
		receipt.AgentID != result.AgentID ||
		receipt.ChunkIndex < 0 ||
		receipt.ChunkIndex >= len(m.Chunks) {
		return ErrMismatchedChunk
	}

	expected := m.Chunks[receipt.ChunkIndex]
	if receipt.Nonce != expected.Nonce {
		return ErrMismatchedChunk
	}
	if m.FormatVersion >= 3 && m.VerificationMode == manifest.VerificationMerkleRoot {
		digest, err := hex.DecodeString(receipt.BLAKE3Hash)
		if err != nil || len(digest) != 32 {
			return ErrMismatchedChunk
		}
	} else if receipt.BLAKE3Hash != expected.BLAKE3Hash {
		return ErrMismatchedChunk
	}
	if receipt.FinalFileVerified && receipt.FinalFileHash != m.FinalFileHash {
		return ErrInvalidReceipt
	}

	switch result.Status {
	case protocol.ResultCompleted:
		if receipt.Status != string(protocol.ResultAccepted) {
			return ErrInvalidReceipt
		}
	case protocol.ResultRejected:
		if receipt.Status != string(protocol.ResultRejected) {
			return ErrInvalidReceipt
		}
	default:
		return ErrInvalidReceipt
	}

	fields := transfercrypto.ReceiptAuthFields{
		DestinationID: receipt.DestinationID, ReceiverKeyID: receipt.ReceiverKeyID,
		ContentProof: receipt.ContentProof, ObservedPayloadHash: receipt.ObservedPayloadHash, SourceAuthenticated: receipt.SourceAuthenticated,
		Version:            receipt.ProtocolVersion,
		FileID:             receipt.FileID,
		FileVersion:        receipt.FileVersion,
		SessionID:          receipt.SessionID,
		Index:              receipt.ChunkIndex,
		Attempt:            receipt.Attempt,
		AgentID:            receipt.AgentID,
		Status:             receipt.Status,
		Reason:             receipt.Reason,
		Nonce:              receipt.Nonce,
		Hash:               receipt.BLAKE3Hash,
		FinalFileHash:      receipt.FinalFileHash,
		FinalFileVerified:  receipt.FinalFileVerified,
		ReconstructedGroup: receipt.ReconstructedGroup,
		SatisfiedChunks:    receipt.SatisfiedChunks,
	}
	if receipt.ProtocolVersion >= 2 && len(receipt.SatisfiedChunks) > 0 {
		if m.StorageProfile != manifest.StorageProfileErasureCoded || receipt.ReconstructedGroup != expected.GroupID || len(receipt.SatisfiedChunks) != expected.DataShards+expected.ParityShards {
			return ErrInvalidReceipt
		}
		seen := make(map[int]bool, len(receipt.SatisfiedChunks))
		for _, index := range receipt.SatisfiedChunks {
			if index < 0 || index >= len(m.Chunks) || seen[index] || m.Chunks[index].GroupID != expected.GroupID {
				return ErrInvalidReceipt
			}
			seen[index] = true
		}
	}
	if !transfercrypto.VerifyReceiptSignature(secret, fields, receipt.Signature) {
		return ErrInvalidReceipt
	}
	return nil
}

func (s *State) Counts() (completed, rejected, failed int) {
	for _, chunk := range s.Chunks {
		switch chunk.State {
		case StateCompleted:
			completed++
		case StateRejected:
			rejected++
		case StateFailed:
			failed++
		}
	}
	return completed, rejected, failed
}

func (s *State) TerminalCount() int {
	completed, rejected, failed := s.Counts()
	return completed + rejected + failed
}

func (s *State) agentStats(agentID string) *AgentStats {
	if agentID == "" {
		agentID = "unknown"
	}
	stats, ok := s.Agents[agentID]
	if !ok {
		stats = &AgentStats{ReliabilityScore: 1, SecurityTrust: s.Config.InitialSecurityTrust, OperationalReliability: s.Config.InitialOperationalTrust, AgentState: AgentHealthy}
		s.Agents[agentID] = stats
	}
	return stats
}

func (s *State) markTimeout(chunk *ChunkRecord, now time.Time) {
	agentID := chunk.AssignedAgent
	if agentID == "" {
		s.UnattributedTimeouts++
		return
	}
	stats := s.agentStats(agentID)
	if stats.ActiveAssignments > 0 {
		stats.ActiveAssignments--
	}
	stats.Timeout++
	stats.TransportFailures++
	stats.LastSeen = now
	s.updateOutcomeForecast(stats, 0, chunk.Attempt > 1, true, true, false, now)
	s.recordTransportFailure(agentID, chunk, s.penalty("timeout", 1), now)
	if s.cp1Fixed() {
		s.cp1FixedQuarantineIfRequired(stats, now)
	}
}

func (s *State) markStale(stats *AgentStats, now time.Time) {
	s.StaleResults++
	stats.Stale++
	stats.TransportFailures++
	if s.Policy != PolicyPerformanceOnly {
		penalizeStats(stats, s.penalty("stale", 2), now, s.Config)
	}
	if s.cp1Fixed() {
		s.cp1FixedQuarantineIfRequired(stats, now)
	}
}

func (s *State) retryOrFail(chunk *ChunkRecord, stats *AgentStats, now time.Time, reason string) {
	chunk.LastError = reason
	if chunk.Attempt >= s.MaxAttempts {
		chunk.State = StateFailed
		chunk.CompletedAt = now
		s.MaxAttemptFailures++
		return
	}
	chunk.State = StatePending
	chunk.AssignedAgent = ""
	chunk.AssignedDomain = ""
	chunk.LeaseDeadline = time.Time{}
	s.Requeues++
}

func (s *State) addDuration(stats *AgentStats, durationMS, bytes int64) {
	if durationMS <= 0 {
		return
	}
	stats.TotalDurationMS += durationMS
	done := stats.Completed + stats.Rejected + stats.Failed + 1
	stats.AverageDuration = stats.TotalDurationMS / int64(done)
	alpha := s.Config.EWMAAlpha
	latency := float64(durationMS)
	throughput := metrics.ThroughputMbps(bytes, time.Duration(durationMS)*time.Millisecond)
	if stats.EWMALatencyMS == 0 {
		stats.EWMALatencyMS = latency
		stats.EWMAThroughput = throughput
	} else {
		stats.EWMALatencyMS = alpha*latency + (1-alpha)*stats.EWMALatencyMS
		stats.EWMAThroughput = alpha*throughput + (1-alpha)*stats.EWMAThroughput
	}
	updateDerivedMetrics(stats)
}

func (s *State) recordFailure(agentID string, chunk *ChunkRecord, amount int, now time.Time) {
	if s.IsProvenancePolicy() && !s.securityEvidenceAuthorized {
		return
	}
	if agentID == "" || s.Policy == PolicyPerformanceOnly {
		return
	}
	stats := s.agentStats(agentID)
	// Authenticated security evidence always bypasses operational cooldown.
	// Correlated latency may reduce operational penalties, but must never hide
	// cryptographic failure or defer quarantine evaluation.
	stats.OperationalCooldownUntil = time.Time{}
	stats.CooldownRecoveryPending = false
	penalizeStats(stats, amount, now, s.Config)
	if s.Config.EnableSelectiveReassign {
		chunk.AvoidAgents[agentID] = struct{}{}
	}
	reason := chunk.LastReason
	if reason == "" {
		reason = "authenticated_security_failure"
	}
	s.recordSecurityEvidence(agentID, reason, clamp01(float64(amount)/float64(maxInt(1, s.Config.QuarantinePenalty))), 1, chunk, now)
	s.quarantineIfRequired(stats, now)
}

func (s *State) recordTransportFailure(agentID string, chunk *ChunkRecord, amount int, now time.Time) {
	if agentID == "" || s.Policy == PolicyPerformanceOnly {
		return
	}
	stats := s.agentStats(agentID)
	stats.TransportFailures++
	penalizeStats(stats, amount, now, s.Config)
	reason := chunk.LastError
	if reason == "" {
		reason = "transport_failure"
	}
	// A correlated transport failure is evidence about the shared network,
	// not about this particular agent.  Keep the agent eligible for later
	// recovery instead of permanently adding it to the chunk's avoid-list;
	// security failures still use recordFailure and always avoid the source.
	shared := s.recordOperationalEvidence(agentID, reason, clamp01(float64(amount)/float64(maxInt(1, s.Config.QuarantinePenalty))), chunk, now)
	if shared {
		// Correlated failures are temporarily cooled down rather than
		// permanently avoided. This prevents retry amplification while still
		// allowing the agent to recover after the network window.
		stats.OperationalCooldownUntil = now.Add(time.Duration(s.Config.SharedNetworkCooldownSeconds) * time.Second)
		for _, failure := range s.NetworkFailures {
			for _, candidate := range s.Chunks {
				delete(candidate.AvoidAgents, failure.AgentID)
			}
		}
	} else if s.Config.EnableSelectiveReassign {
		chunk.AvoidAgents[agentID] = struct{}{}
	}
}

func penalizeStats(stats *AgentStats, amount int, now time.Time, cfg Config) {
	if amount <= 0 {
		return
	}
	stats.ReliabilityPenalty += amount
	stats.LastPenaltyAt = now
	if stats.ReliabilityPenalty >= cfg.SuspiciousPenalty {
		stats.Suspicious = true
	}
	updateDerivedMetrics(stats)
}

func (s *State) quarantineIfRequired(stats *AgentStats, now time.Time) {
	if s.cp1Fixed() {
		s.cp1FixedQuarantineIfRequired(stats, now)
		return
	}
	if s.isDualTrustPolicy() && s.Config.QuarantineMode == "adaptive" {
		evidenceID := ""
		if n := len(stats.SecurityEvidence); n > 0 && stats.SecurityEvidence[n-1].Class == EvidenceSecurity {
			evidenceID = stats.SecurityEvidence[n-1].ID
		}
		if s.adaptiveQuarantineRequired(stats) {
			s.quarantine(stats, "adaptive_security_evidence_threshold", evidenceID, now)
		} else if (s.Policy == PolicyDualTrustRepeat3 || s.IsProvenancePolicy()) && s.authenticatedRepeatGateRequired(stats) {
			s.quarantine(stats, "authenticated_repeated_security_failures", evidenceID, now)
		}
		return
	}
	if stats.ReliabilityPenalty >= s.Config.QuarantinePenalty {
		s.quarantine(stats, "fixed_security_penalty_threshold", "", now)
	}
}

func (s *State) classifyRejection(stats *AgentStats, reason string) int {
	switch protocol.RejectionReason(reason) {
	case protocol.RejectHashMismatch, protocol.RejectAEADFailure, protocol.RejectMerkleProof, protocol.RejectErasureReconstruction:
		stats.HashMismatches++
		return s.penalty("hash_mismatch", 4)
	case protocol.RejectReplayNonce:
		stats.ReplayMismatches++
		return s.penalty("replay", 4)
	case protocol.RejectInvalidHMAC, protocol.RejectWrongIndex, protocol.RejectWrongOffset, protocol.RejectWrongSize, protocol.RejectWrongFileVersion, protocol.RejectManifestMismatch, protocol.RejectAgentIdentity:
		stats.MetadataMismatches++
		return s.penalty("metadata_mismatch", 4)
	case protocol.RejectFinalHashMismatch:
		return s.penalty("final_hash_mismatch", 4)
	default:
		return s.penalty("unknown", 3)
	}
}

func (s *State) penalty(name string, fallback int) int {
	if value, ok := s.Config.Penalties[name]; ok {
		return value
	}
	return fallback
}

func updateDerivedMetrics(stats *AgentStats) {
	stats.ReliabilityScore = math.Max(0, 1-float64(stats.ReliabilityPenalty)/10)
	if stats.TotalDurationMS > 0 {
		stats.VerifiedThroughput = metrics.ThroughputMbps(stats.VerifiedBytes, time.Duration(stats.TotalDurationMS)*time.Millisecond)
	}
}

func (s *State) refreshQuarantine(stats *AgentStats, now time.Time) {
	if s.cp1Fixed() && s.cp1FixedRequarantine(stats, now) {
		return
	}
	if !stats.Quarantined || stats.QuarantinedUntil.IsZero() || now.Before(stats.QuarantinedUntil) {
		return
	}
	stats.Quarantined = false
	stats.QuarantinedUntil = time.Time{}
	stats.ReliabilityPenalty = s.Config.QuarantineReleasePenalty
	if s.Config.EnableProbation {
		stats.ProbationRemaining = s.Config.ProbationAssignments
		s.transition(stats, AgentProbation, "quarantine_cooldown_elapsed", "", now)
	} else {
		stats.ProbationRemaining = 0
		s.transition(stats, AgentRecovered, "quarantine_cooldown_elapsed_probation_disabled", "", now)
	}
	updateDerivedMetrics(stats)
}

func (s *State) decayPenalty(stats *AgentStats, now time.Time) {
	if stats.ReliabilityPenalty == 0 || stats.LastPenaltyAt.IsZero() || s.Config.PenaltyDecaySeconds <= 0 {
		return
	}
	interval := time.Duration(s.Config.PenaltyDecaySeconds) * time.Second
	steps := int(now.Sub(stats.LastPenaltyAt) / interval)
	if steps <= 0 {
		return
	}
	stats.ReliabilityPenalty = maxInt(0, stats.ReliabilityPenalty-steps)
	stats.Suspicious = stats.ReliabilityPenalty >= s.Config.SuspiciousPenalty
	stats.LastPenaltyAt = stats.LastPenaltyAt.Add(time.Duration(steps) * interval)
	updateDerivedMetrics(stats)
}

type agentCandidate struct {
	ID    string
	Stats *AgentStats
}

func isAgentAlive(stats *AgentStats, now time.Time, ttl time.Duration) bool {
	if stats.LastSeen.IsZero() {
		return false
	}
	return now.Sub(stats.LastSeen) <= ttl
}

func (s *State) bestCandidate(candidates []*agentCandidate) *agentCandidate {
	if len(candidates) == 0 {
		return nil
	}
	best := candidates[0]
	if s.Config.SelectionStrategy == "round-robin" {
		ordered := append([]*agentCandidate(nil), candidates...)
		sort.Slice(ordered, func(i, j int) bool { return s.roundRobinLess(ordered[i].ID, ordered[j].ID) })
		return ordered[0]
	}
	if s.Config.EnableExploration && s.Config.ExplorationEvery > 0 && s.SelectionCount%s.Config.ExplorationEvery == 0 {
		for _, candidate := range candidates[1:] {
			if candidate.Stats.Assigned < best.Stats.Assigned || (candidate.Stats.Assigned == best.Stats.Assigned && candidate.ID < best.ID) {
				best = candidate
			}
		}
		return best
	}
	for _, candidate := range candidates[1:] {
		if s.agentScore(candidate.Stats) > s.agentScore(best.Stats) || (s.agentScore(candidate.Stats) == s.agentScore(best.Stats) && candidate.ID < best.ID) {
			best = candidate
		}
	}
	return best
}

func (s *State) agentScore(stats *AgentStats) float64 {
	performance := s.performanceScore(stats)
	stats.PerformanceScore = performance
	operational := math.Max(0.01, stats.OperationalReliability)
	security := math.Max(0.01, stats.SecurityTrust)
	if !s.Config.EnableOperationalTrust {
		operational = 1
	}
	if !s.Config.EnableSecurityTrust {
		security = 1
	}
	availability, forecastFactor := s.availabilityAndPrediction(stats)
	fairness := 1 / (1 + float64(stats.Assigned))
	probation := 1.0
	if stats.ProbationRemaining > 0 {
		probation = 0.5
	}
	if s.cp1Fixed() {
		return s.cp1FixedScore(stats, performance)
	}
	if s.Config.ScoreFormula == ScoreFormulaCP1Additive && s.Policy != PolicyPerformanceOnly && s.Policy != PolicyVerificationOnly {
		// CP1 §3.8.1 uses S and O as they are (review B2): no 0.01 floor.
		// The enable switches keep their meaning (1 when that trust is off);
		// ConfigureCP1Additive leaves both on.
		rawSecurity, rawOperational := stats.SecurityTrust, stats.OperationalReliability
		if !s.Config.EnableSecurityTrust {
			rawSecurity = 1
		}
		if !s.Config.EnableOperationalTrust {
			rawOperational = 1
		}
		return s.cp1AdditiveScore(performance, rawSecurity, rawOperational)
	}
	switch s.Policy {
	case PolicyPerformanceOnly:
		return performance * availability * forecastFactor * math.Pow(fairness, s.Config.FairnessWeight)
	case PolicyVerificationOnly:
		return security * availability * probation * forecastFactor * math.Pow(fairness, s.Config.FairnessWeight)
	default:
		return math.Pow(performance, s.Config.PerformanceWeight) * math.Pow(security, s.Config.ReliabilityWeight) * math.Pow(operational, s.Config.AvailabilityWeight) * availability * forecastFactor * probation * math.Pow(fairness, s.Config.FairnessWeight)
	}
}

func (s *State) availabilityAndPrediction(stats *AgentStats) (float64, float64) {
	capacity := effectiveCapacity(stats, s.Config)
	load := maxInt(stats.HeartbeatInFlight, stats.ActiveAssignments)
	availability := math.Max(0.01, 1-float64(load)/float64(capacity))
	if stats.AvailableSlots == 0 && load < capacity {
		availability *= 0.1
	}
	pressure := math.Max(stats.CPUPressure, math.Max(stats.MemoryPressure, stats.DiskPressure))
	availability *= math.Max(0.1, 1-pressure)
	availability /= 1 + math.Log1p(float64(stats.QueueDepth))
	forecast := 1.0
	// Prediction belongs to the proposed Dual-Trust adaptive method. Baseline
	// policies may still collect forecast telemetry, but their score remains
	// neutral so formal comparisons preserve the original policy semantics.
	if s.Config.EnablePrediction && s.isDualTrustPolicy() && stats.ForecastObservations >= s.Config.PredictionMinimumObservations {
		forecast = math.Max(0.05, stats.PredictedOperationalReliability)
	}
	if !s.isDualTrustPolicy() {
		return availability, 1
	}
	return availability, (1 - s.Config.PredictionWeight) + s.Config.PredictionWeight*forecast
}

func (s *State) performanceScore(stats *AgentStats) float64 {
	throughputScore := 0.5
	if stats.EWMAThroughput > 0 {
		throughputScore = stats.EWMAThroughput / (stats.EWMAThroughput + 10)
	}
	latencyScore := 0.5
	if stats.EWMALatencyMS > 0 {
		latencyScore = 1 / (1 + stats.EWMALatencyMS/1000)
	}
	return (throughputScore + latencyScore) / 2
}

type DecisionSnapshot struct {
	AgentID                string     `json:"agent_id"`
	Score                  float64    `json:"score"`
	ReliabilityScore       float64    `json:"reliability_score"`
	Penalty                int        `json:"penalty"`
	Assigned               int        `json:"assigned"`
	InFlight               int        `json:"in_flight"`
	Capacity               int        `json:"capacity"`
	EWMAThroughput         float64    `json:"ewma_throughput_mbps"`
	EWMALatencyMS          float64    `json:"ewma_latency_ms"`
	ProbationRemaining     int        `json:"probation_remaining"`
	SecurityTrust          float64    `json:"security_trust"`
	OperationalReliability float64    `json:"operational_reliability"`
	PerformanceScore       float64    `json:"performance_score"`
	State                  AgentState `json:"state"`
}

func (s *State) DecisionFor(agentID string) DecisionSnapshot {
	stats := s.Agents[agentID]
	if stats == nil {
		return DecisionSnapshot{AgentID: agentID}
	}
	return DecisionSnapshot{AgentID: agentID, Score: s.agentScore(stats), ReliabilityScore: stats.ReliabilityScore, Penalty: stats.ReliabilityPenalty, Assigned: stats.Assigned, InFlight: maxInt(stats.HeartbeatInFlight, stats.ActiveAssignments), Capacity: stats.Capacity, EWMAThroughput: stats.EWMAThroughput, EWMALatencyMS: stats.EWMALatencyMS, ProbationRemaining: stats.ProbationRemaining, SecurityTrust: stats.SecurityTrust, OperationalReliability: stats.OperationalReliability, PerformanceScore: stats.PerformanceScore, State: stats.AgentState}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func isTerminal(state ChunkState) bool {
	return state == StateCompleted || state == StateRejected || state == StateFailed
}
