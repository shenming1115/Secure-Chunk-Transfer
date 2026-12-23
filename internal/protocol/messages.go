package protocol

import (
	"strings"
	"time"
)

const (
	SubjectChunkTasks     = "transfer.task"
	SubjectChunkResults   = "transfer.result"
	SubjectAgentHeartbeat = "transfer.agent.heartbeat"
	SubjectDeadLetter     = "transfer.dlq"
	AgentQueueGroup       = "replica-agents"
	ChunkMetadataHeader   = "X-Secure-Chunk-Metadata"
)

type ChunkTask struct {
	EvidenceProtocol    int      `json:"evidence_protocol,omitempty"`
	EvidenceDestination string   `json:"evidence_destination,omitempty"`
	TraceID             string   `json:"trace_id"`
	FileID              string   `json:"file_id"`
	FileVersion         string   `json:"file_version"`
	SessionID           string   `json:"session_id"`
	ManifestID          string   `json:"manifest_id,omitempty"`
	ManifestDigest      string   `json:"manifest_digest,omitempty"`
	Attempt             int      `json:"attempt"`
	SenderURL           string   `json:"sender_url"`
	ReceiverURL         string   `json:"receiver_url"`
	AgentHint           string   `json:"agent_hint,omitempty"`
	AssignmentSignature string   `json:"assignment_signature"`
	CapabilityToken     string   `json:"capability_token,omitempty"`
	AvoidAgents         []string `json:"avoid_agents,omitempty"`
	Chunk               Chunk    `json:"chunk"`

	// ReceiverID names the destination lane in multi-receiver sessions. It is
	// empty (and omitted) for single-receiver transfers.
	ReceiverID string `json:"receiver_id,omitempty"`
}

type Chunk struct {
	Index             int               `json:"chunk_index"`
	Offset            int64             `json:"offset"`
	Size              int64             `json:"size"`
	BLAKE3Hash        string            `json:"blake3_hash,omitempty"`
	Nonce             string            `json:"nonce"`
	HMACSignature     string            `json:"hmac_signature"`
	PlaintextSize     int64             `json:"plaintext_size,omitempty"`
	PlaintextHash     string            `json:"plaintext_blake3,omitempty"`
	PayloadHash       string            `json:"payload_blake3,omitempty"`
	AEADNonce         string            `json:"aead_nonce,omitempty"`
	MerkleProof       []MerkleProofNode `json:"merkle_proof,omitempty"`
	GroupID           int               `json:"group_id,omitempty"`
	ShardIndex        int               `json:"shard_index,omitempty"`
	ShardRole         string            `json:"shard_role,omitempty"`
	DataShards        int               `json:"data_shards,omitempty"`
	ParityShards      int               `json:"parity_shards,omitempty"`
	OriginalGroupSize int64             `json:"original_group_size,omitempty"`
	OriginalShardSize int64             `json:"original_shard_size,omitempty"`
	GroupHash         string            `json:"group_blake3,omitempty"`
}

// MerkleProofNode is an ordered authentication-path element. SiblingLeft
// removes any ambiguity about concatenation order.
type MerkleProofNode struct {
	Hash        string `json:"hash"`
	SiblingLeft bool   `json:"sibling_left"`
}

type ChunkResultStatus string

const (
	ResultAccepted  ChunkResultStatus = "accepted"
	ResultCompleted ChunkResultStatus = "completed"
	ResultRejected  ChunkResultStatus = "rejected"
	ResultFailed    ChunkResultStatus = "failed"
)

type RejectionReason string

const (
	RejectInvalidHMAC           RejectionReason = "invalid_hmac"
	RejectUnknownSession        RejectionReason = "unknown_session"
	RejectReplayNonce           RejectionReason = "replay_nonce"
	RejectHashMismatch          RejectionReason = "hash_mismatch"
	RejectWrongIndex            RejectionReason = "wrong_chunk_index"
	RejectWrongOffset           RejectionReason = "wrong_chunk_offset"
	RejectWrongSize             RejectionReason = "wrong_chunk_size"
	RejectWrongFileVersion      RejectionReason = "wrong_file_version"
	RejectMalformed             RejectionReason = "malformed_request"
	RejectWriteFailed           RejectionReason = "write_failed"
	RejectFinalHashMismatch     RejectionReason = "final_hash_mismatch"
	RejectAEADFailure           RejectionReason = "aead_authentication_failed"
	RejectMerkleProof           RejectionReason = "invalid_merkle_proof"
	RejectManifestMismatch      RejectionReason = "manifest_mismatch"
	RejectSessionExpired        RejectionReason = "session_expired"
	RejectAgentIdentity         RejectionReason = "invalid_agent_identity"
	RejectCapability            RejectionReason = "invalid_or_expired_capability"
	RejectErasureReconstruction RejectionReason = "erasure_reconstruction_failed"
)

type ChunkResult struct {
	ProtocolVersion int               `json:"protocol_version,omitempty"`
	ManifestID      string            `json:"manifest_id,omitempty"`
	ManifestDigest  string            `json:"manifest_digest,omitempty"`
	TraceID         string            `json:"trace_id"`
	FileID          string            `json:"file_id"`
	SessionID       string            `json:"session_id"`
	ChunkIndex      int               `json:"chunk_index"`
	Attempt         int               `json:"attempt"`
	AgentID         string            `json:"agent_id"`
	Status          ChunkResultStatus `json:"status"`
	Reason          string            `json:"reason,omitempty"`
	ReceiverStatus  string            `json:"receiver_status,omitempty"`
	ReceiverReason  string            `json:"receiver_reason,omitempty"`
	Receipt         *Receipt          `json:"receipt,omitempty"`
	Error           string            `json:"error,omitempty"`
	DurationMS      int64             `json:"duration_ms"`
	StartedAt       time.Time         `json:"started_at"`
	CompletedAt     time.Time         `json:"completed_at"`
	AgentKeyID      string            `json:"agent_key_id,omitempty"`
	RequestID       string            `json:"request_id,omitempty"`
	AgentSignature  string            `json:"agent_signature,omitempty"`
	CapabilityToken string            `json:"capability_token,omitempty"`

	// ReceiverID echoes ChunkTask.ReceiverID so the Coordinator can route the
	// result to its destination lane. Omitted for single-receiver transfers.
	ReceiverID string `json:"receiver_id,omitempty"`
}

type Receipt struct {
	DestinationID     string `json:"destination_id,omitempty"`
	ReceiverKeyID     string `json:"receiver_key_id,omitempty"`
	ReceiverSignature string `json:"receiver_signature,omitempty"`
	// Receipt v3 binds actual payload provenance; absent in historical v1/v2.
	ContentProof        *AgentDeliveryClaim `json:"content_proof,omitempty"`
	ObservedPayloadHash string              `json:"observed_payload_hash,omitempty"`
	SourceAuthenticated bool                `json:"source_authenticated,omitempty"`
	ProtocolVersion     int                 `json:"protocol_version,omitempty"`
	FileID              string              `json:"file_id"`
	FileVersion         string              `json:"file_version"`
	SessionID           string              `json:"session_id"`
	ChunkIndex          int                 `json:"chunk_index"`
	Attempt             int                 `json:"attempt"`
	AgentID             string              `json:"agent_id"`
	Status              string              `json:"status"`
	Reason              string              `json:"reason"`
	Nonce               string              `json:"nonce"`
	BLAKE3Hash          string              `json:"blake3_hash"`
	FinalFileHash       string              `json:"final_file_hash,omitempty"`
	FinalFileVerified   bool                `json:"final_file_verified,omitempty"`
	Signature           string              `json:"signature"`
	ReconstructedGroup  int                 `json:"reconstructed_group,omitempty"`
	SatisfiedChunks     []int               `json:"satisfied_chunks,omitempty"`
}

type ErasureGroupStatus struct {
	GroupID        int  `json:"group_id"`
	VerifiedShards int  `json:"verified_shards"`
	RequiredShards int  `json:"required_shards"`
	TotalShards    int  `json:"total_shards"`
	Reconstructed  bool `json:"reconstructed"`
}

type AgentHeartbeat struct {
	ProtocolVersion int       `json:"protocol_version,omitempty"`
	AgentID         string    `json:"agent_id"`
	Timestamp       time.Time `json:"timestamp"`
	Status          string    `json:"status,omitempty"`
	Capabilities    []string  `json:"capabilities,omitempty"`
	InFlight        int       `json:"in_flight"`
	Capacity        int       `json:"capacity"`
	MaxConcurrency  int       `json:"max_concurrency,omitempty"`
	AvailableSlots  int       `json:"available_slots,omitempty"`
	QueueDepth      int       `json:"queue_depth,omitempty"`
	CPUPressure     float64   `json:"cpu_pressure,omitempty"`
	MemoryPressure  float64   `json:"memory_pressure,omitempty"`
	DiskPressure    float64   `json:"disk_pressure,omitempty"`
	ReplicaChunks   []int     `json:"replica_chunks,omitempty"`
	MaxChunkBytes   int64     `json:"max_chunk_bytes,omitempty"`
	GroundTruth     string    `json:"ground_truth,omitempty"`
	Signature       string    `json:"signature,omitempty"`
	AgentKeyID      string    `json:"agent_key_id,omitempty"`
	RequestID       string    `json:"request_id,omitempty"`
	AgentSignature  string    `json:"agent_signature,omitempty"`
}

// AgentDeliveryClaim authenticates Agent provenance separately from the
// Coordinator assignment and Receiver receipt.
type AgentDeliveryClaim struct {
	DestinationID     string    `json:"destination_id,omitempty"`
	ExpectedChunk     *Chunk    `json:"expected_chunk,omitempty"`
	ProtocolVersion   int       `json:"protocol_version"`
	AgentID           string    `json:"agent_id"`
	AgentKeyID        string    `json:"agent_key_id"`
	SessionID         string    `json:"session_id"`
	ManifestID        string    `json:"manifest_id"`
	ManifestDigest    string    `json:"manifest_digest"`
	ChunkIndex        int       `json:"chunk_index"`
	Attempt           int       `json:"attempt"`
	PayloadHash       string    `json:"payload_hash"`
	GroupID           int       `json:"group_id,omitempty"`
	ShardIndex        int       `json:"shard_index,omitempty"`
	ShardRole         string    `json:"shard_role,omitempty"`
	DataShards        int       `json:"data_shards,omitempty"`
	ParityShards      int       `json:"parity_shards,omitempty"`
	OriginalGroupSize int64     `json:"original_group_size,omitempty"`
	OriginalShardSize int64     `json:"original_shard_size,omitempty"`
	GroupHash         string    `json:"group_blake3,omitempty"`
	Timestamp         time.Time `json:"timestamp"`
	RequestID         string    `json:"request_id"`
	Signature         string    `json:"signature"`
}

func TargetedTaskSubject(agentID string) string {
	return SubjectChunkTasks + "." + SanitizeAgentID(agentID)
}

func SanitizeAgentID(agentID string) string {
	var b strings.Builder
	for _, r := range agentID {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r)
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}
