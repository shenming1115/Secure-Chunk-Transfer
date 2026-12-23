package scheduler

import (
	"fmt"

	"github.com/capstone/secure-transfer/internal/manifest"
)

func (s *State) ValidateInvariants(m *manifest.Manifest) error {
	if s == nil || m == nil {
		return fmt.Errorf("state and manifest are required")
	}
	if len(s.Chunks) != m.TotalChunks {
		return fmt.Errorf("chunk state count %d does not match manifest %d", len(s.Chunks), m.TotalChunks)
	}
	completed := 0
	for index, chunk := range s.Chunks {
		if index < 0 || index >= m.TotalChunks || chunk.Index != index {
			return fmt.Errorf("invalid chunk state index map=%d record=%d", index, chunk.Index)
		}
		if chunk.Attempt < 0 || chunk.Attempt > s.MaxAttempts {
			return fmt.Errorf("chunk %d attempt %d outside [0,%d]", index, chunk.Attempt, s.MaxAttempts)
		}
		if chunk.State == StateCompleted {
			completed++
			if !chunk.ReceiptVerified {
				return fmt.Errorf("chunk %d completed without verified receipt", index)
			}
			reconstructed := false
			if source := chunk.ReconstructedFrom; source != nil {
				parent := s.Chunks[*source]
				reconstructed = m.StorageProfile == manifest.StorageProfileErasureCoded && *source != index && *source >= 0 && *source < len(m.Chunks) && parent != nil && parent.State == StateCompleted && parent.ReceiptVerified && m.Chunks[*source].GroupID == m.Chunks[index].GroupID
				if !reconstructed {
					return fmt.Errorf("chunk %d has invalid Receiver reconstruction source", index)
				}
			}
			if chunk.AssignedAgent == "" && chunk.LastReason != "receiver_attested_recovery" && !reconstructed {
				return fmt.Errorf("chunk %d completed without accepted agent identity", index)
			}
		}
	}
	if s.FinalFileVerified && completed != m.TotalChunks {
		return fmt.Errorf("final verification set with only %d/%d completed chunks", completed, m.TotalChunks)
	}
	for agentID, stats := range s.Agents {
		if stats.AgentState == AgentQuarantined && !stats.Quarantined {
			return fmt.Errorf("agent %s state/legacy quarantine flags disagree", agentID)
		}
		if stats.SecurityTrust < 0 || stats.SecurityTrust > 1 || stats.OperationalReliability < 0 || stats.OperationalReliability > 1 {
			return fmt.Errorf("agent %s trust scores outside [0,1]", agentID)
		}
	}
	return nil
}
