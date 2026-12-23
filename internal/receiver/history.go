package receiver

import (
	"errors"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/storageutil"
	"github.com/capstone/secure-transfer/internal/versionstore"
	"os"
)

var ErrSuperseded = errors.New("receiver target was superseded by another publication")

func historyMetadata(m *manifest.Manifest) versionstore.Metadata {
	return versionstore.Metadata{FileID: m.FileID, FileVersion: m.FileVersion, ManifestDigest: manifest.IdentityDigest(m), SessionID: m.SessionID, Hash: m.FinalFileHash, Size: m.TotalFileSize}
}

func (s *Store) checkCurrentLocked() error {
	if s.asyncFinalize {
		return s.checkPublishedIdentityLocked()
	}
	if s.superseded {
		return ErrSuperseded
	}
	if s.staged {
		return nil
	}
	actual, err := storageutil.SnapshotFile(s.outPath)
	changed := errors.Is(err, os.ErrNotExist) || errors.Is(err, storageutil.ErrFileChanged)
	if err == nil {
		if s.publishedInfo != nil && !os.SameFile(s.publishedInfo, actual.Info) {
			changed = true
		}
		for id, session := range s.sessions {
			if actual.Hash != session.manifest.FinalFileHash || actual.Size != session.manifest.TotalFileSize {
				changed = true
				s.finalHash[id] = actual.Hash
			}
		}
		if !changed && s.history != nil && s.historyGeneration > 0 {
			v, e := s.history.Current(s.historyRel)
			if e != nil {
				if errors.Is(e, versionstore.ErrConflict) || errors.Is(e, versionstore.ErrNotFound) {
					changed = true
				} else {
					err = e
				}
			} else if v.Generation != s.historyGeneration {
				changed = true
			}
		}
	}
	if changed {
		s.superseded = true
		for id, session := range s.sessions {
			s.finalVerified[id] = false
			s.finalError[id] = ErrSuperseded.Error()
			session.lifecycle = "superseded"
		}
		return ErrSuperseded
	}
	return err
}

// releaseCompletedWriterLocked runs only after the final ledger is durable.
// Completed Stores remain immutable shared-read snapshots, so rollback can run
// while their service remains online; all subsequent status/uploads are guarded.
func (s *Store) releaseCompletedWriterLocked() {
	if s.staged || s.publishPending || s.writer == nil {
		return
	}
	for id := range s.sessions {
		if !s.finalVerified[id] {
			return
		}
	}
	_ = s.writer.Close()
	s.writer = nil
}
