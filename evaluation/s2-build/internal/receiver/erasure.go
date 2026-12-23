package receiver

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

func (s *Store) acceptErasureShardLocked(req UploadRequest, verified protocol.Chunk, plaintext []byte, session *sessionState) UploadResponse {
	if err := manifest.ValidateErasureChunk(session.manifest, verified); err != nil {
		return s.rejected(req, protocol.RejectManifestMismatch)
	}
	if completed, ok := s.completed[req.SessionID][req.ChunkIndex]; ok {
		if sameChunkMetadata(completed, req) {
			if _, err := s.retryErasureGroupsLocked(req.SessionID, session.manifest); err != nil {
				s.finalError[req.SessionID] = err.Error()
				_ = s.persistLedgerLocked()
				return s.rejected(req, erasureReconstructionRejection(err))
			}
			return s.accepted(req)
		}
		return s.rejected(req, protocol.RejectReplayNonce)
	}
	if err := s.checkRemainingSpace(); err != nil {
		return s.rejected(req, protocol.RejectWriteFailed)
	}
	dir := filepath.Dir(s.erasureShardPath(req.SessionID, req.GroupID, req.ShardIndex))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return s.rejected(req, protocol.RejectWriteFailed)
	}
	path := s.erasureShardPath(req.SessionID, req.GroupID, req.ShardIndex)
	tmp, err := os.CreateTemp(dir, ".verified-shard-*")
	if err != nil {
		return s.rejected(req, protocol.RejectWriteFailed)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	_ = tmp.Chmod(0o600)
	if _, err = tmp.Write(plaintext); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = replaceFile(tmpPath, path)
	}
	if err != nil {
		return s.rejected(req, protocol.RejectWriteFailed)
	}
	if s.erasureShardData[req.SessionID][req.GroupID] == nil {
		s.erasureShardData[req.SessionID][req.GroupID] = make(map[int][]byte)
	}
	s.erasureShardData[req.SessionID][req.GroupID][req.ShardIndex] = append([]byte(nil), plaintext...)
	s.completed[req.SessionID][req.ChunkIndex] = verified
	s.usedNonce[req.SessionID][req.Nonce] = struct{}{}
	if len(s.erasureShardData[req.SessionID][req.GroupID]) >= req.DataShards && !s.reconstructedGroups[req.SessionID][req.GroupID] {
		if err := s.reconstructGroupLocked(req.SessionID, req.GroupID, session.manifest); err != nil {
			s.finalVerified[req.SessionID] = false
			s.finalError[req.SessionID] = err.Error()
			_ = s.persistLedgerLocked()
			return s.rejected(req, erasureReconstructionRejection(err))
		}
	}
	s.markSessionProgressLocked(req.SessionID)
	if allErasureGroupsReconstructed(session.manifest, s.reconstructedGroups[req.SessionID]) {
		if err := s.verifyFinalFileLocked(req.SessionID, session.manifest); err != nil {
			_ = s.persistLedgerLocked()
			return s.rejected(req, finalFileRejection(err))
		}
		s.markSessionProgressLocked(req.SessionID)
	}
	return s.accepted(req)
}

func (s *Store) reconstructGroupLocked(sessionID string, groupID int, m *manifest.Manifest) error {
	profile := erasure.Profile{DataShards: m.ErasureCoding.DataShards, ParityShards: m.ErasureCoding.ParityShards}
	shards := make([][]byte, profile.DataShards+profile.ParityShards)
	var descriptor protocol.Chunk
	for _, chunk := range m.Chunks {
		if chunk.GroupID == groupID {
			descriptor = chunk
			if data, ok := s.erasureShardData[sessionID][groupID][chunk.ShardIndex]; ok {
				shards[chunk.ShardIndex] = append([]byte(nil), data...)
			}
		}
	}
	if descriptor.OriginalGroupSize <= 0 {
		return fmt.Errorf("%w: unknown erasure group", errErasureReconstructionIntegrity)
	}
	group, err := erasure.Reconstruct(shards, int(descriptor.OriginalGroupSize), profile)
	if err != nil {
		return fmt.Errorf("%w: %v", errErasureReconstructionIntegrity, err)
	}
	if !transfercrypto.VerifyBLAKE3Hex(group, descriptor.GroupHash) {
		return fmt.Errorf("%w: reconstructed group hash mismatch", errErasureReconstructionIntegrity)
	}
	if err := s.writeReconstructedGroupLocked(group, descriptor.Offset); err != nil {
		return err
	}
	s.reconstructedGroups[sessionID][groupID] = true
	return nil
}

func allErasureGroupsReconstructed(m *manifest.Manifest, reconstructed map[int]bool) bool {
	groups := map[int]bool{}
	for _, chunk := range m.Chunks {
		groups[chunk.GroupID] = true
	}
	for group := range groups {
		if !reconstructed[group] {
			return false
		}
	}
	return true
}

func replaceFile(source, destination string) error {
	return storageutil.AtomicReplace(source, destination)
}

func (s *Store) erasureShardPath(sessionID string, groupID, shardIndex int) string {
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(sessionID)))
	return filepath.Join(filepath.Dir(s.outPath), filepath.Base(s.outPath)+".verified-shards", digest, fmt.Sprintf("group-%06d-shard-%03d.bin", groupID, shardIndex))
}
