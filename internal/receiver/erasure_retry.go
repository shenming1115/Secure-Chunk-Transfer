package receiver

import (
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
)

var errErasureReconstructionIntegrity = errors.New("erasure reconstruction integrity failure")

func erasureReconstructionRejection(err error) protocol.RejectionReason {
	if errors.Is(err, errErasureReconstructionIntegrity) {
		return protocol.RejectErasureReconstruction
	}
	return protocol.RejectWriteFailed
}

func (s *Store) readyForFinalFileLocked(sessionID string, m *manifest.Manifest) bool {
	if m.StorageProfile == manifest.StorageProfileErasureCoded {
		return allErasureGroupsReconstructed(m, s.reconstructedGroups[sessionID])
	}
	return len(s.completed[sessionID]) == m.TotalChunks
}

// Only already authenticated, durable shard payloads are used here. Completion
// of local reconstruction is not new Agent delivery evidence and consumes no
// nonce or assignment. Every reconstructed write must sync before its bitmap is
// advertised; final publication still passes the whole-file hash and ledger gate.
func (s *Store) retryErasureGroupsLocked(sessionID string, m *manifest.Manifest) (bool, error) {
	groups := make([]int, 0)
	for group, shards := range s.erasureShardData[sessionID] {
		if !s.reconstructedGroups[sessionID][group] && len(shards) >= m.ErasureCoding.DataShards {
			groups = append(groups, group)
		}
	}
	sort.Ints(groups)
	changed := false
	for _, group := range groups {
		if err := s.reconstructGroupLocked(sessionID, group, m); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}

func (s *Store) writeReconstructedGroupLocked(data []byte, offset int64) error {
	if s.out == nil || !s.staged {
		return errors.New("reconstruction requires the writable staging file")
	}
	if offset < 0 || int64(len(data)) > s.maxStagingBytes || offset > s.maxStagingBytes-int64(len(data)) {
		return ErrTransferLimit
	}
	if err := s.checkRemainingSpace(); err != nil {
		return err
	}
	var n int
	var err error
	if s.reconstructionWrite != nil {
		n, err = s.reconstructionWrite(s.out, data, offset)
	} else {
		n, err = s.out.WriteAt(data, offset)
	}
	if err != nil {
		return fmt.Errorf("write reconstructed group: %w", err)
	}
	if n != len(data) {
		return fmt.Errorf("write reconstructed group: %w", io.ErrShortWrite)
	}
	if s.reconstructionSync != nil {
		err = s.reconstructionSync(s.out)
	} else {
		err = s.out.Sync()
	}
	if err != nil {
		return fmt.Errorf("sync reconstructed group: %w", err)
	}
	return nil
}
