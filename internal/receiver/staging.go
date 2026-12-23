package receiver

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/storageutil"
	"github.com/capstone/secure-transfer/internal/versionstore"
)

// openStagingFile validates ledger ownership before opening an existing partial.
// An old published output remains intact throughout copy-on-resume migration.
func (s *Store) openStagingFile() (*os.File, bool, error) {
	var saved receiverLedger
	ledgerBytes, err := readBoundedShard(s.ledgerPath, s.maxLedgerBytes)
	hasLedger := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, true, err
	}
	if hasLedger {
		if err := json.Unmarshal(ledgerBytes, &saved); err != nil {
			return nil, true, fmt.Errorf("decode receiver ledger: %w", err)
		}
		if saved.Version < 1 || saved.Version > receiverLedgerVersion {
			return nil, true, errors.New("unsupported receiver ledger version")
		}
		if saved.Version >= 3 && saved.StagingFile != filepath.Base(s.partialPath) {
			return nil, true, errors.New("receiver ledger staging path mismatch")
		}
		for id, session := range s.sessions {
			old, ok := saved.Sessions[id]
			if !ok {
				return nil, true, errors.New("existing receiver ledger does not own this manifest session")
			}
			if old.FileID != session.manifest.FileID || old.FileVersion != session.manifest.FileVersion || saved.Version >= 2 && old.ManifestDigest != session.manifestDigest {
				return nil, true, errors.New("receiver ledger manifest identity mismatch")
			}
			if s.history != nil && old.HistoryGeneration > 0 {
				current, e := s.history.Current(s.historyRel)
				if e == nil {
					if current.Generation != old.HistoryGeneration {
						return nil, true, ErrSuperseded
					}
					s.historyGeneration = current.Generation
				} else if !errors.Is(e, versionstore.ErrPending) {
					return nil, true, e
				}
			}
		}
		if saved.Version < receiverLedgerVersion {
			if err := s.checkLedgerSpace(uint64(len(ledgerBytes))); err != nil {
				return nil, true, err
			}
			if err := preserveLegacyLedger(s.ledgerPath, saved.Version, ledgerBytes); err != nil {
				return nil, true, err
			}
		}
		// A completed file can be reopened without a second full-size allocation.
		// Hash the complete final file, even when size/mtime still match.
		if len(s.sessions) == 1 {
			for id, session := range s.sessions {
				old := saved.Sessions[id]
				_, stageErr := os.Lstat(s.partialPath)
				completePayload := len(old.Completed) == session.manifest.TotalChunks
				if session.manifest.StorageProfile == manifest.StorageProfileErasureCoded {
					groups := make(map[int]bool, len(old.ReconstructedGroups))
					for _, group := range old.ReconstructedGroups {
						groups[group] = true
					}
					completePayload = allErasureGroupsReconstructed(session.manifest, groups)
				}
				if errors.Is(stageErr, os.ErrNotExist) && (old.FinalVerified && old.FinalHash == session.manifest.FinalFileHash || s.history != nil && completePayload) && (session.manifest.StorageProfile == manifest.StorageProfileErasureCoded || completePayload) {
					if f, openErr := openVerifiedFinal(s.outPath, session.manifest); openErr == nil {
						return f, false, nil
					}
				}
			}
		}
	}
	if info, stageErr := os.Lstat(s.partialPath); stageErr == nil {
		if !hasLedger {
			return nil, true, errors.New("existing receiver staging file has no manifest-bound ownership ledger")
		}
		if !info.Mode().IsRegular() {
			return nil, true, errors.New("receiver staging path must be a regular file")
		}
		if info.Size() > s.maxStagingBytes {
			return nil, true, ErrTemporaryLimit
		}
		f, err := os.OpenFile(s.partialPath, os.O_RDWR, 0o600)
		return f, true, err
	} else if !errors.Is(stageErr, os.ErrNotExist) {
		return nil, true, stageErr
	}
	if hasLedger {
		if info, sourceErr := os.Lstat(s.outPath); sourceErr == nil {
			if !info.Mode().IsRegular() {
				return nil, true, errors.New("receiver recovery output must be a regular file")
			}
			if info.Size() > s.maxStagingBytes {
				return nil, true, ErrTransferLimit
			}
			if err := s.checkRemainingSpace(); err != nil {
				return nil, true, err
			}
			source, err := os.Open(s.outPath)
			if err != nil {
				return nil, true, err
			}
			defer source.Close()
			tmp, err := os.CreateTemp(filepath.Dir(s.outPath), s.streamTemporaryPrefix()+"migration-*")
			if err != nil {
				return nil, true, err
			}
			tmpPath := tmp.Name()
			defer os.Remove(tmpPath)
			var copied int64
			copied, err = io.Copy(tmp, io.LimitReader(source, info.Size()+1))
			if err == nil && copied != info.Size() {
				err = errors.New("receiver migration source size changed")
			}
			if err == nil {
				err = tmp.Sync()
			}
			if closeErr := tmp.Close(); err == nil {
				err = closeErr
			}
			if err == nil {
				err = storageutil.AtomicReplace(tmpPath, s.partialPath)
			}
			if err != nil {
				return nil, true, fmt.Errorf("migrate receiver output to staging: %w", err)
			}
		} else if !errors.Is(sourceErr, os.ErrNotExist) {
			return nil, true, sourceErr
		}
	}
	if !hasLedger {
		// Establish ownership before creating a partial. A crash between these
		// two operations leaves an empty, recoverable session rather than an
		// unowned file which would block a safe retry.
		if err := s.checkRemainingSpace(); err != nil {
			return nil, true, err
		}
		if err := s.persistLedgerLocked(); err != nil {
			return nil, true, err
		}
	}
	f, err := os.OpenFile(s.partialPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if hasLedger && errors.Is(err, os.ErrExist) {
		f, err = os.OpenFile(s.partialPath, os.O_RDWR, 0o600)
	}
	return f, true, err
}

func openVerifiedFinal(path string, m *manifest.Manifest) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() != m.TotalFileSize {
		return nil, errors.New("completed receiver output size mismatch")
	}
	f, err := storageutil.OpenShared(path)
	if err != nil {
		return nil, err
	}
	digest, err := transfercrypto.BLAKE3ReaderHex(f)
	if err != nil || digest != m.FinalFileHash {
		_ = f.Close()
		return nil, errors.New("completed receiver output hash mismatch")
	}
	return f, nil
}

func preserveLegacyLedger(path string, version int, data []byte) error {
	base := fmt.Sprintf("%s.pre-staging-v%d.json", path, version)
	backup, err := os.OpenFile(base, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		backup, err = os.CreateTemp(filepath.Dir(path), filepath.Base(path)+fmt.Sprintf(".pre-staging-v%d-*.json", version))
	}
	if err != nil {
		return err
	}
	_, err = backup.Write(data)
	if err == nil {
		err = backup.Sync()
	}
	if closeErr := backup.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Chmod(backup.Name(), 0o400)
	}
	if err == nil {
		err = storageutil.SyncDirectory(filepath.Dir(backup.Name()))
	}
	return err
}

func (s *Store) checkRemainingSpace() error {
	if !s.staged {
		return nil
	}
	var required, streamBytes uint64
	add := func(size int64) error {
		if size <= 0 {
			return errors.New("receiver remaining size must be positive")
		}
		var err error
		required, err = addResourceBytes(required, uint64(size))
		return err
	}
	for sessionID, session := range s.sessions {
		groups := make(map[int]bool)
		for _, chunk := range session.manifest.Chunks {
			if chunk.Size > 0 && uint64(chunk.Size)+1 > streamBytes {
				streamBytes = uint64(chunk.Size) + 1
			}
			if session.manifest.StorageProfile == manifest.StorageProfileErasureCoded {
				if _, ok := s.completed[sessionID][chunk.Index]; !ok && chunk.PlaintextSize > 0 {
					if err := add(chunk.PlaintextSize); err != nil {
						return err
					}
				}
				if !groups[chunk.GroupID] && !s.reconstructedGroups[sessionID][chunk.GroupID] && chunk.OriginalGroupSize > 0 {
					if err := add(chunk.OriginalGroupSize); err != nil {
						return err
					}
					groups[chunk.GroupID] = true
				}
			} else if _, ok := s.completed[sessionID][chunk.Index]; !ok {
				size := chunk.Size
				if session.manifest.FormatVersion >= 3 {
					size = chunk.PlaintextSize
				}
				if size > 0 {
					if err := add(size); err != nil {
						return err
					}
				}
			}
		}
	}
	err := s.resources.checkSpace(s.resourceReservation, filepath.Dir(s.outPath), required, streamBytes, s.spaceCheck)
	if err != nil {
		recordResourceRefusal(err)
	}
	return err
}

func finalFileRejection(err error) protocol.RejectionReason {
	if errors.Is(err, ErrFinalFileHashMismatch) {
		return protocol.RejectFinalHashMismatch
	}
	return protocol.RejectWriteFailed
}

func samePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func requireDistinctPaths(paths ...string) error {
	for i, path := range paths {
		abs, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		info, _ := os.Stat(path)
		for _, previous := range paths[:i] {
			other, err := filepath.Abs(previous)
			if err != nil {
				return err
			}
			oldInfo, _ := os.Stat(previous)
			if samePath(abs, other) || info != nil && oldInfo != nil && os.SameFile(info, oldInfo) {
				return errors.New("receiver final, staging and ledger paths must be distinct")
			}
		}
	}
	return nil
}
