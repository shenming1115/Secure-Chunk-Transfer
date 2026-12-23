package receiver

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

const receiverLedgerVersion = 3

func (s *Store) syncOutputLocked() error {
	if s.outputSync != nil {
		return s.outputSync(s.out)
	}
	return s.out.Sync()
}

type receiverLedger struct {
	Version     int                      `json:"version"`
	SavedAt     time.Time                `json:"saved_at"`
	StagingFile string                   `json:"staging_file,omitempty"`
	Sessions    map[string]ledgerSession `json:"sessions"`
}

type ledgerSession struct {
	HistoryGeneration   uint64                 `json:"history_generation,omitempty"`
	FileID              string                 `json:"file_id"`
	FileVersion         string                 `json:"file_version"`
	Completed           map[int]protocol.Chunk `json:"completed"`
	UsedNonces          []string               `json:"used_nonces"`
	FinalHash           string                 `json:"final_hash,omitempty"`
	FinalVerified       bool                   `json:"final_verified"`
	FinalError          string                 `json:"final_error,omitempty"`
	ManifestDigest      string                 `json:"manifest_digest,omitempty"`
	Lifecycle           string                 `json:"lifecycle,omitempty"`
	CreatedAt           time.Time              `json:"created_at,omitempty"`
	UpdatedAt           time.Time              `json:"updated_at,omitempty"`
	ExpiresAt           time.Time              `json:"expires_at,omitempty"`
	ReconstructedGroups []int                  `json:"reconstructed_groups,omitempty"`
}

func (s *Store) persistLedgerLocked() error {
	if s.ledgerPath == "" {
		return nil
	}
	// Persist data before advertising its verified receipt in the ledger.
	if s.out != nil && s.staged {
		if err := s.syncOutputLocked(); err != nil {
			return err
		}
	}
	return s.writeLedgerLocked()
}

// writeLedgerLocked requires all payload bytes advertised by the ledger to
// already be durable. Call persistLedgerLocked unless that proof is local to
// the current locked operation; a failed ledger write never supplies it.
func (s *Store) writeLedgerLocked() error {
	if s.ledgerPath == "" {
		return nil
	}
	ledger := receiverLedger{Version: receiverLedgerVersion, SavedAt: time.Now().UTC(), StagingFile: filepath.Base(s.partialPath), Sessions: make(map[string]ledgerSession, len(s.sessions))}
	for sessionID, session := range s.sessions {
		nonces := make([]string, 0, len(s.usedNonce[sessionID]))
		for nonce := range s.usedNonce[sessionID] {
			nonces = append(nonces, nonce)
		}
		completed := make(map[int]protocol.Chunk, len(s.completed[sessionID]))
		for index, chunk := range s.completed[sessionID] {
			completed[index] = chunk
		}
		groups := make([]int, 0, len(s.reconstructedGroups[sessionID]))
		for group, reconstructed := range s.reconstructedGroups[sessionID] {
			if reconstructed {
				groups = append(groups, group)
			}
		}
		ledger.Sessions[sessionID] = ledgerSession{FileID: session.manifest.FileID, FileVersion: session.manifest.FileVersion, ManifestDigest: session.manifestDigest, Lifecycle: session.lifecycle, CreatedAt: session.createdAt, UpdatedAt: session.updatedAt, ExpiresAt: session.expiresAt, Completed: completed, UsedNonces: nonces, FinalHash: s.finalHash[sessionID], FinalVerified: s.finalVerified[sessionID], FinalError: s.finalError[sessionID], ReconstructedGroups: groups}
		v := ledger.Sessions[sessionID]
		v.HistoryGeneration = s.historyGeneration
		ledger.Sessions[sessionID] = v
	}
	var err error
	encoded, err := json.MarshalIndent(ledger, "", "  ")
	if err == nil {
		err = s.checkLedgerSpace(uint64(len(encoded)) + 1)
	}
	if err == nil && s.ledgerWrite != nil {
		err = s.ledgerWrite(s.ledgerPath, ledger)
	} else if err == nil {
		err = storageutil.WriteJSON(s.ledgerPath, s.ledgerTemporaryPrefix()+"*", ledger)
	}
	if err != nil {
		for id := range s.finalVerified {
			s.finalVerified[id] = false
			s.finalError[id] = err.Error()
		}
		return err
	}
	s.releaseCompletedWriterLocked()
	return nil
}

func (s *Store) restoreLedger() error {
	if s.ledgerPath == "" {
		return nil
	}
	data, err := readBoundedShard(s.ledgerPath, s.maxLedgerBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var ledger receiverLedger
	if err := json.Unmarshal(data, &ledger); err != nil {
		return fmt.Errorf("decode receiver ledger: %w", err)
	}
	if ledger.Version != 1 && ledger.Version != 2 && ledger.Version != receiverLedgerVersion {
		return fmt.Errorf("unsupported receiver ledger version %d", ledger.Version)
	}
	for sessionID, saved := range ledger.Sessions {
		session, ok := s.sessions[sessionID]
		if !ok {
			continue
		}
		// Historical work may predate this process; in-memory crypto timers
		// cannot honestly cover all chunks after a Receiver restart.
		if len(saved.Completed) > 0 || len(saved.ReconstructedGroups) > 0 {
			session.cryptoComplete = false
		}
		if saved.FileID != session.manifest.FileID || saved.FileVersion != session.manifest.FileVersion {
			return fmt.Errorf("receiver ledger manifest mismatch for session %s", sessionID)
		}
		if ledger.Version >= 2 && saved.ManifestDigest != session.manifestDigest {
			return fmt.Errorf("receiver ledger manifest digest mismatch for session %s", sessionID)
		}
		if ledger.Version >= 2 && !saved.ExpiresAt.IsZero() && time.Now().After(saved.ExpiresAt) {
			session.lifecycle = "expired"
			session.updatedAt = time.Now().UTC()
			continue
		}
		if ledger.Version >= 2 {
			session.lifecycle, session.createdAt, session.updatedAt, session.expiresAt = saved.Lifecycle, saved.CreatedAt, saved.UpdatedAt, saved.ExpiresAt
		}
		repairing := false
		for index, savedChunk := range saved.Completed {
			expected, ok := session.chunks[index]
			if !ok || !sameLedgerChunk(savedChunk, expected) {
				return fmt.Errorf("receiver ledger chunk metadata mismatch session=%s chunk=%d", sessionID, index)
			}
			if session.manifest.FormatVersion >= 3 {
				if session.manifest.VerificationMode == "full-list" {
					if savedChunk.PlaintextHash != expected.PlaintextHash || savedChunk.PayloadHash != expected.PayloadHash {
						return fmt.Errorf("receiver ledger v3 hash mismatch session=%s chunk=%d", sessionID, index)
					}
				} else if !manifest.VerifyMerkleProofV3(session.manifest.ManifestID, session.manifest.SessionID, session.manifest.FileID, session.manifest.FileVersion, session.manifest.MerkleRoot, savedChunk, savedChunk.MerkleProof) {
					return fmt.Errorf("receiver ledger Merkle proof mismatch session=%s chunk=%d", sessionID, index)
				}
			}
			if session.manifest.StorageProfile == manifest.StorageProfileErasureCoded {
				path := s.erasureShardPath(sessionID, savedChunk.GroupID, savedChunk.ShardIndex)
				data, readErr := readBoundedShard(path, savedChunk.PlaintextSize)
				if readErr != nil {
					if !errors.Is(readErr, os.ErrNotExist) {
						return fmt.Errorf("restore verified erasure shard %d: %w", index, readErr)
					}
					repairing = true
					continue
				}
				if int64(len(data)) != savedChunk.PlaintextSize || !transfercrypto.VerifyBLAKE3Hex(data, savedChunk.PlaintextHash) {
					repairing = true
					continue
				}
				if s.erasureShardData[sessionID][savedChunk.GroupID] == nil {
					s.erasureShardData[sessionID][savedChunk.GroupID] = make(map[int][]byte)
				}
				s.erasureShardData[sessionID][savedChunk.GroupID][savedChunk.ShardIndex] = data
				s.completed[sessionID][index] = savedChunk
				s.usedNonce[sessionID][expected.Nonce] = struct{}{}
				continue
			}
			plainSize, plainHash := expected.Size, expected.BLAKE3Hash
			if session.manifest.FormatVersion >= 3 {
				plainSize, plainHash = savedChunk.PlaintextSize, savedChunk.PlaintextHash
			}
			data := make([]byte, plainSize)
			n, readErr := s.out.ReadAt(data, expected.Offset)
			if readErr != nil && readErr != io.EOF {
				return fmt.Errorf("restore receiver chunk %d: %w", index, readErr)
			}
			if int64(n) != plainSize || !transfercrypto.VerifyBLAKE3Hex(data, plainHash) {
				// Only bytes failing startup verification lose their completion and
				// nonce reservation. Correct chunks retain the existing replay gate.
				repairing = true
				continue
			}
			s.completed[sessionID][index] = savedChunk
			s.usedNonce[sessionID][expected.Nonce] = struct{}{}
		}
		if session.manifest.StorageProfile == manifest.StorageProfileErasureCoded {
			if !s.staged {
				for _, chunk := range session.manifest.Chunks {
					s.reconstructedGroups[sessionID][chunk.GroupID] = true
				}
			}
			for group, shards := range s.erasureShardData[sessionID] {
				if !s.staged {
					continue
				}
				if len(shards) < session.manifest.ErasureCoding.DataShards {
					continue
				}
				if err := s.reconstructGroupLocked(sessionID, group, session.manifest); err != nil {
					return fmt.Errorf("restore reconstructed erasure group %d: %w", group, err)
				}
			}
		}
		if repairing {
			session.lifecycle = "recovering"
			session.updatedAt = time.Now().UTC()
		}
		if len(s.completed[sessionID]) == session.manifest.TotalChunks || session.manifest.StorageProfile == manifest.StorageProfileErasureCoded && allErasureGroupsReconstructed(session.manifest, s.reconstructedGroups[sessionID]) {
			if err := s.verifyFinalFileLocked(sessionID, session.manifest); err != nil {
				return err
			}
		}
	}
	return s.persistLedgerLocked()
}

func sameLedgerChunk(a, b protocol.Chunk) bool {
	base := a.Index == b.Index && a.Offset == b.Offset && a.Size == b.Size && a.Nonce == b.Nonce && a.AEADNonce == b.AEADNonce && (b.BLAKE3Hash == "" || a.BLAKE3Hash == b.BLAKE3Hash) && (b.HMACSignature == "" || a.HMACSignature == b.HMACSignature) && (b.PlaintextSize == 0 || a.PlaintextSize == b.PlaintextSize)
	if !base || b.DataShards == 0 {
		return base
	}
	return a.GroupID == b.GroupID && a.ShardIndex == b.ShardIndex && a.ShardRole == b.ShardRole && a.DataShards == b.DataShards && a.ParityShards == b.ParityShards && a.OriginalGroupSize == b.OriginalGroupSize && a.OriginalShardSize == b.OriginalShardSize && a.GroupHash == b.GroupHash
}
