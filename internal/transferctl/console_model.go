package transferctl

import "time"

// Console DTOs are a whitelist. Raw evidence, source errors, key paths,
// capability tokens and raw scheduler traces never enter a browser response.
type ConsoleStatus struct {
	GeneratedAt      time.Time         `json:"generated_at"`
	ConnectionState  ConnectionState   `json:"connection_state"`
	Authenticated    bool              `json:"authenticated"`
	Batch            ConsoleBatch      `json:"batch"`
	Files            []ConsoleFile     `json:"files"`
	Agents           []ConsoleAgent    `json:"agents"`
	Events           []ConsoleEvent    `json:"events"`
	Decisions        []ConsoleDecision `json:"decisions"`
	DecisionsCurrent bool              `json:"decisions_current"`
	CSRFToken        string            `json:"csrf_token,omitempty"`
}

// Decision history is projected only from authenticated selection-time events.
type ConsoleDecision struct {
	Timestamp             time.Time          `json:"timestamp"`
	TaskID                string             `json:"task_id,omitempty"`
	ChunkIndex            int                `json:"chunk_index"`
	Attempt               int                `json:"attempt"`
	Outcome               string             `json:"outcome"`
	SelectedAgent         string             `json:"selected_agent,omitempty"`
	Reason                string             `json:"reason"`
	Criterion             string             `json:"criterion"`
	PolicyVersion         string             `json:"policy_version"`
	ConfigDigest          string             `json:"config_digest"`
	SharedNetworkDegraded bool               `json:"shared_network_degraded"`
	Candidates            []ConsoleCandidate `json:"candidates"`
	CandidateCount        int                `json:"candidate_count"`
}
type ConsoleCandidate struct {
	AgentID                          string   `json:"agent_id"`
	Rank                             int      `json:"rank"`
	Eligible                         bool     `json:"eligible"`
	Selected                         bool     `json:"selected"`
	Pool                             string   `json:"pool"`
	Exclusion                        string   `json:"exclusion,omitempty"`
	State                            string   `json:"state"`
	Score                            *float64 `json:"score"`
	SecurityTrust                    *float64 `json:"security_trust"`
	OperationalReliability           *float64 `json:"operational_reliability"`
	SecurityObservations             int      `json:"security_observations"`
	OperationalObservations          int      `json:"operational_observations"`
	VerifiedSamples                  int      `json:"verified_samples"`
	VerifiedBytes                    int64    `json:"verified_bytes"`
	ReportedTotalOperationDurationMS int64    `json:"reported_total_operation_duration_ms"`
	VerifiedThroughputSource         string   `json:"verified_throughput_source"`
	VerifiedThroughputMbps           *float64 `json:"verified_throughput_mbps"`
	OperationEWMAThroughputMbps      *float64 `json:"operation_ewma_throughput_mbps"`
	OperationEWMALatencyMS           *float64 `json:"operation_ewma_latency_ms"`
	PredictionFactor                 *float64 `json:"prediction_factor"`
	PredictionWarmup                 bool     `json:"prediction_warmup"`
	InFlight                         int      `json:"in_flight"`
	Capacity                         int      `json:"capacity"`
	AvailableSlots                   int      `json:"available_slots"`
}
type ConsoleBatch struct {
	ID             string  `json:"id"`
	State          string  `json:"state"`
	Desired        string  `json:"desired"`
	Generation     uint64  `json:"generation"`
	InFlight       int     `json:"in_flight"`
	CompletedFiles int     `json:"completed_files"`
	TotalFiles     int     `json:"total_files"`
	VerifiedBytes  int64   `json:"verified_bytes"`
	TotalBytes     int64   `json:"total_bytes"`
	Progress       float64 `json:"progress"`
	ThroughputMbps float64 `json:"throughput_mbps"`
	CanPause       bool    `json:"can_pause"`
	CanResume      bool    `json:"can_resume"`
	CanCancel      bool    `json:"can_cancel"`
	Reason         string  `json:"reason,omitempty"`
}
type ConsoleFile struct {
	TaskID          string  `json:"task_id"`
	Name            string  `json:"name"`
	State           string  `json:"state"`
	Desired         string  `json:"desired"`
	Generation      uint64  `json:"generation"`
	InFlight        int     `json:"in_flight"`
	CompletedChunks int     `json:"completed_chunks"`
	TotalChunks     int     `json:"total_chunks"`
	VerifiedBytes   int64   `json:"verified_bytes"`
	TotalBytes      int64   `json:"total_bytes"`
	Progress        float64 `json:"progress"`
	ThroughputMbps  float64 `json:"throughput_mbps"`
	Retries         int     `json:"retries"`
	RetryReason     string  `json:"retry_reason,omitempty"`
	FinalVerified   bool    `json:"final_verified"`
	CanPause        bool    `json:"can_pause"`
	CanResume       bool    `json:"can_resume"`
	CanCancel       bool    `json:"can_cancel"`
}
type ConsoleAgent struct {
	ID                     string  `json:"id"`
	State                  string  `json:"state"`
	Registered             bool    `json:"registered"`
	Revoked                bool    `json:"revoked"`
	SecurityTrust          float64 `json:"security_trust"`
	OperationalReliability float64 `json:"operational_reliability"`
	InFlight               int     `json:"in_flight"`
	Capacity               int     `json:"capacity"`
	Completed              int     `json:"completed"`
	Timeouts               int     `json:"timeouts"`
}
type ConsoleEvent struct {
	Timestamp  time.Time `json:"timestamp"`
	Type       string    `json:"type"`
	TaskID     string    `json:"task_id,omitempty"`
	AgentID    string    `json:"agent_id,omitempty"`
	Status     string    `json:"status,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	ChunkIndex int       `json:"chunk_index"`
}
