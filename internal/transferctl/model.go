package transferctl

import (
	"time"

	"github.com/capstone/secure-transfer/internal/scheduler"
)

type ConnectionState string

const (
	Connected    ConnectionState = "connected"
	Stale        ConnectionState = "stale"
	Disconnected ConnectionState = "disconnected"
)

type SourceHealth struct {
	State       ConnectionState `json:"state"`
	LastSuccess time.Time       `json:"last_success,omitempty"`
	Error       string          `json:"error,omitempty"`
}

type Overview struct {
	EvidenceMode            string  `json:"evidence_mode,omitempty"`
	ReceiptProtocol         int     `json:"receipt_protocol,omitempty"`
	ContentClaimProtocol    int     `json:"content_claim_protocol,omitempty"`
	ManifestVersion         int     `json:"manifest_version"`
	DigestAlgorithm         string  `json:"digest_algorithm,omitempty"`
	Lifecycle               string  `json:"lifecycle"`
	CompletedChunks         int     `json:"completed_chunks"`
	TotalChunks             int     `json:"total_chunks"`
	Progress                float64 `json:"progress"`
	FinalVerified           bool    `json:"final_verified"`
	CheckpointAuthenticated bool    `json:"checkpoint_authenticated"`
	Policy                  string  `json:"policy,omitempty"`
	StorageProfile          string  `json:"storage_profile,omitempty"`
	Verification            string  `json:"verification_mode,omitempty"`
	Encryption              bool    `json:"encryption"`
	KeyEnvelope             string  `json:"key_envelope_status"`
	VerifiedBytes           int64   `json:"verified_bytes"`
	TotalBytes              int64   `json:"total_bytes"`
	ElapsedMS               int64   `json:"elapsed_ms"`
	ThroughputMbps          float64 `json:"verified_throughput_mbps"`
	Resumed                 bool    `json:"resumed"`
	ResumeBytesAvoided      int64   `json:"resume_bytes_avoided"`
	FinalValidation         string  `json:"final_blake3_validation"`
	CompletedGroups         int     `json:"completed_groups,omitempty"`
	TotalGroups             int     `json:"total_groups,omitempty"`
	DegradedDiversity       bool    `json:"degraded_diversity"`
	SharedNetwork           bool    `json:"shared_network_degraded"`
	Pending                 int     `json:"pending"`
	InProgress              int     `json:"in_progress"`
	Rejected                int     `json:"rejected"`
	Failed                  int     `json:"failed"`
	Retries                 int     `json:"retries"`
}

type AgentView struct {
	ID                   string               `json:"id"`
	State                scheduler.AgentState `json:"state"`
	Registered           bool                 `json:"registered"`
	Revoked              bool                 `json:"revoked"`
	KeyStatus            string               `json:"key_status"`
	FailureDomain        string               `json:"failure_domain,omitempty"`
	SchedulingStatus     string               `json:"scheduling_status"`
	SecurityTrust        float64              `json:"security_trust"`
	OperationalTrust     float64              `json:"operational_reliability"`
	PerformanceScore     float64              `json:"performance_score"`
	Assigned             int                  `json:"assigned"`
	Completed            int                  `json:"completed"`
	Rejected             int                  `json:"rejected"`
	Timeouts             int                  `json:"timeouts"`
	InFlight             int                  `json:"in_flight"`
	Capacity             int                  `json:"capacity"`
	AvailableSlots       int                  `json:"available_slots"`
	QueueDepth           int                  `json:"queue_depth"`
	PredictedReliability float64              `json:"predicted_operational_reliability"`
	LastSeen             time.Time            `json:"last_seen,omitempty"`
	LastReason           string               `json:"last_transition_reason,omitempty"`
}

type EventView struct {
	Attempt    int                            `json:"attempt,omitempty"`
	TaskID     string                         `json:"task_id,omitempty"`
	Decision   *scheduler.CausalDecisionTrace `json:"decision,omitempty"`
	Timestamp  time.Time                      `json:"timestamp"`
	Category   string                         `json:"category"`
	Type       string                         `json:"type"`
	AgentID    string                         `json:"agent_id,omitempty"`
	ChunkIndex int                            `json:"chunk_index,omitempty"`
	Reference  string                         `json:"reference,omitempty"`
	Status     string                         `json:"status,omitempty"`
	Reason     string                         `json:"reason,omitempty"`
	DurationMS int64                          `json:"duration_ms,omitempty"`
	Trace      string                         `json:"trace_id,omitempty"`
	Details    map[string]any                 `json:"details,omitempty"`
}

type EvidenceView struct {
	Path           string            `json:"path"`
	Classification string            `json:"classification"`
	RunID          string            `json:"run_id,omitempty"`
	Scenario       string            `json:"scenario_id,omitempty"`
	Mode           string            `json:"mode,omitempty"`
	Seed           int64             `json:"seed,omitempty"`
	EvidenceClass  string            `json:"evidence_class,omitempty"`
	Validity       string            `json:"validity,omitempty"`
	Metrics        map[string]string `json:"metrics,omitempty"`
	Reasons        []string          `json:"reasons,omitempty"`
}

type Snapshot struct {
	Mode        string                        `json:"mode"`
	GeneratedAt time.Time                     `json:"generated_at"`
	State       ConnectionState               `json:"connection_state"`
	SessionID   string                        `json:"session_id"`
	Sources     map[string]SourceHealth       `json:"sources"`
	Overview    Overview                      `json:"overview"`
	Agents      []AgentView                   `json:"agents"`
	Events      []EventView                   `json:"events"`
	Decisions   []EventView                   `json:"decisions"`
	Trace       scheduler.CausalDecisionTrace `json:"scheduler_trace"`
	Evidence    []EvidenceView                `json:"evidence"`
}

type Options struct {
	ReceiverURL, ManifestPath, Secret, SecretFile string
	CAFile, CertFile, KeyFile, ServerName         string
	EventsPath, CheckpointPath, EvidencePath      string
	EventBuffer                                   int
	StaleAfter                                    time.Duration
}
