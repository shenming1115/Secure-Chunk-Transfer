package scheduler

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/capstone/secure-transfer/internal/storageutil"
	"os"
	"path/filepath"
	"time"
)

const checkpointVersion = 5

type checkpointEnvelope struct {
	Version        int       `json:"version"`
	FileID         string    `json:"file_id"`
	SessionID      string    `json:"session_id"`
	SavedAt        time.Time `json:"saved_at"`
	State          *State    `json:"state"`
	ManifestDigest string    `json:"manifest_digest,omitempty"`
	Lifecycle      string    `json:"lifecycle,omitempty"`
	ExpiresAt      time.Time `json:"expires_at,omitempty"`
	MAC            string    `json:"checkpoint_mac,omitempty"`
}

type CheckpointMetadata struct {
	ManifestDigest string
	Lifecycle      string
	ExpiresAt      time.Time
	AuthKey        []byte
}

func SaveCheckpoint(path, fileID, sessionID string, state *State) error {
	return SaveCheckpointWithMetadata(path, fileID, sessionID, state, CheckpointMetadata{})
}

func SaveCheckpointWithMetadata(path, fileID, sessionID string, state *State, metadata CheckpointMetadata) error {
	if path == "" {
		return nil
	}
	if state == nil {
		return errors.New("checkpoint state is nil")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".checkpoint-*.json")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	_ = tmp.Chmod(0o600)
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	envelope := checkpointEnvelope{Version: 4, FileID: fileID, SessionID: sessionID, SavedAt: time.Now().UTC(), State: state, ManifestDigest: metadata.ManifestDigest, Lifecycle: metadata.Lifecycle, ExpiresAt: metadata.ExpiresAt}
	if len(metadata.AuthKey) > 0 {
		envelope.Version = checkpointVersion
		envelope.MAC = checkpointMAC(envelope, metadata.AuthKey)
	}
	if err := enc.Encode(envelope); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return storageutil.AtomicReplace(tmpPath, path)
}

func LoadCheckpoint(path, fileID, sessionID string) (*State, error) {
	return LoadCheckpointWithMetadata(path, fileID, sessionID, CheckpointMetadata{})
}

func LoadCheckpointWithMetadata(path, fileID, sessionID string, expected CheckpointMetadata) (*State, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var envelope checkpointEnvelope
	if err := json.NewDecoder(f).Decode(&envelope); err != nil {
		return nil, err
	}
	if envelope.Version != 1 && envelope.Version != 2 && envelope.Version != 3 && envelope.Version != 4 && envelope.Version != checkpointVersion {
		return nil, fmt.Errorf("unsupported checkpoint version %d", envelope.Version)
	}
	if len(expected.AuthKey) > 0 {
		if err := verifyCheckpointEnvelope(envelope, expected.AuthKey); err != nil {
			return nil, err
		}
	} else if envelope.Version >= checkpointVersion {
		return nil, errors.New("checkpoint authentication key required")
	}
	if envelope.FileID != fileID || envelope.SessionID != sessionID {
		return nil, errors.New("checkpoint does not match manifest file/session")
	}
	if expected.ManifestDigest != "" && envelope.ManifestDigest != expected.ManifestDigest {
		return nil, errors.New("checkpoint manifest digest mismatch")
	}
	if !envelope.ExpiresAt.IsZero() && time.Now().After(envelope.ExpiresAt) {
		return nil, errors.New("checkpoint session expired")
	}
	if envelope.State == nil {
		return nil, errors.New("checkpoint contains no state")
	}
	state := envelope.State
	if state.Chunks == nil || state.Agents == nil {
		return nil, errors.New("checkpoint state maps are missing")
	}
	if state.ProcessedResults == nil {
		state.ProcessedResults = make(map[string]bool)
	}
	if state.UniqueChunksRetried == nil {
		state.UniqueChunksRetried = make(map[int]bool)
	}
	if err := state.Config.Validate(); err != nil {
		state.Config = DefaultConfig()
	}
	state.QuarantineDuration = state.Config.QuarantineDuration()
	for _, chunk := range state.Chunks {
		if chunk.AvoidAgents == nil {
			chunk.AvoidAgents = make(map[string]struct{})
		}
		if chunk.State == StateInProgress {
			chunk.State = StatePending
			chunk.AssignedAgent = ""
			chunk.AssignedDomain = ""
			chunk.LeaseDeadline = time.Time{}
		}
	}
	for _, stats := range state.Agents {
		// ActiveAssignments describes leases owned by this running scheduler,
		// not historical assignments. Every restored in-progress chunk above
		// was requeued, so none of its persisted reservations remains live.
		// Rebuild the counter without changing trust or cumulative metrics;
		// current Agent load is still supplied by a fresh heartbeat.
		stats.ActiveAssignments = 0
		state.ensureTrust(stats, envelope.SavedAt)
		if stats.Quarantined {
			stats.AgentState = AgentQuarantined
		}
	}
	for _, chunk := range state.Chunks {
		if chunk.State == StateInProgress && chunk.AssignedAgent != "" {
			if stats := state.Agents[chunk.AssignedAgent]; stats != nil {
				stats.ActiveAssignments++
			}
		}
	}
	return state, nil
}

// VerifyCheckpointMAC checks a version-5 checkpoint before displaying its state.
// Legacy checkpoints cannot pass authentication, even if their JSON is valid.
func VerifyCheckpointMAC(data, key []byte) error {
	var envelope checkpointEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		return err
	}
	return verifyCheckpointEnvelope(envelope, key)
}

func verifyCheckpointEnvelope(envelope checkpointEnvelope, key []byte) error {
	if len(key) == 0 || envelope.Version != checkpointVersion || envelope.MAC == "" {
		return errors.New("checkpoint MAC unavailable")
	}
	want, err := hex.DecodeString(envelope.MAC)
	if err != nil || len(want) != sha256.Size {
		return errors.New("checkpoint MAC invalid")
	}
	got, err := hex.DecodeString(checkpointMAC(envelope, key))
	if err != nil || !hmac.Equal(got, want) {
		return errors.New("checkpoint MAC invalid")
	}
	return nil
}

func checkpointMAC(envelope checkpointEnvelope, key []byte) string {
	envelope.MAC = ""
	data, err := json.Marshal(envelope)
	if err != nil {
		return ""
	}
	derived := sha256.Sum256(append([]byte("secure-transfer-checkpoint-v5\x00"), key...))
	mac := hmac.New(sha256.New, derived[:])
	_, _ = mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}
