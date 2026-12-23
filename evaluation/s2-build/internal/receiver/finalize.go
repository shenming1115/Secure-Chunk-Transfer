package receiver

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/storageutil"
	"github.com/zeebo/blake3"
)

const (
	lifecycleFinalizing = "finalizing"
	// A published file is otherwise only compared by identity; see
	// checkPublishedIdentityLocked for the trade-off this period bounds.
	defaultFinalRecheckInterval = 5 * time.Minute
)

// Asynchronous finalization is opt-in (StoreOptions.AsyncFinalize, S2 1 GiB
// condition only). The default keeps the synchronous path that the formal
// experiment and batch flows depend on. Ported from the multi-receiver fix in
// 1247469, which gated it on two or more recipients instead.
func usesAsyncFinalize(manifests []*manifest.Manifest, options StoreOptions) bool {
	if !options.AsyncFinalize || len(manifests) != 1 || options.History != nil {
		return false
	}
	return manifests[0].StorageProfile != manifest.StorageProfileErasureCoded
}

// startFinalizeLocked begins background finalization when it is still owed. The
// whole-file work runs outside Store.mu so /status and duplicate uploads stay
// bounded. A transient failure is retried by the next caller; a hash mismatch is
// sticky and is reported as a final error instead of "finalizing".
func (s *Store) startFinalizeLocked(sessionID string, session *sessionState) {
	if !s.asyncFinalize || s.finalizeRunning || s.finalMismatch || s.closing || s.closed || s.superseded || session.lifecycle == "expired" {
		return
	}
	if !s.readyForFinalFileLocked(sessionID, session.manifest) || s.finalVerified[sessionID] && s.verifiedIdentity != nil {
		return
	}
	s.finalizeRunning = true
	session.lifecycle = lifecycleFinalizing
	session.updatedAt = time.Now().UTC()
	s.backgroundJobs.Add(1)
	go func() {
		defer s.backgroundJobs.Done()
		err := s.finalizeOnce(sessionID, session.manifest)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.finalizeRunning = false
		if err == nil {
			return
		}
		if session.lifecycle == lifecycleFinalizing {
			session.lifecycle = "completed"
		}
		if s.finalizeContext.Err() != nil || s.superseded {
			return
		}
		s.finalVerified[sessionID] = false
		s.finalError[sessionID] = err.Error()
		s.finalMismatch = errors.Is(err, ErrFinalFileHashMismatch)
		_ = s.persistLedgerLocked()
	}()
}

// finalizeOnce hashes and publishes the staging file if that is still pending,
// then confirms the published file with a freshly computed snapshot. Only that
// snapshot may mark the session verified, so a Coordinator's final confirmation
// is always backed by a whole-file hash taken after publication.
func (s *Store) finalizeOnce(sessionID string, m *manifest.Manifest) error {
	s.mu.Lock()
	staged, out := s.staged, s.out
	var prepareErr error
	if staged {
		prepareErr = s.checkRemainingSpace()
	} else if s.publishPending {
		if prepareErr = storageutil.SyncDirectory(filepath.Dir(s.outPath)); prepareErr == nil {
			s.publishPending = false
		}
	}
	s.mu.Unlock()
	if prepareErr != nil {
		return prepareErr
	}
	if staged {
		if err := s.hashAndPublish(sessionID, m, out); err != nil {
			return err
		}
	}
	if s.finalizeHook != nil {
		s.finalizeHook("post_publish_hash")
	}
	snapshot, snapshotErr := storageutil.SnapshotFileContext(s.finalizeContext, s.outPath)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.finalizeAbortedLocked(sessionID); err != nil {
		return err
	}
	if errors.Is(snapshotErr, os.ErrNotExist) || errors.Is(snapshotErr, storageutil.ErrFileChanged) {
		s.markSupersededLocked()
		return ErrSuperseded
	}
	if snapshotErr != nil {
		return snapshotErr
	}
	if snapshot.Hash != m.FinalFileHash || snapshot.Size != m.TotalFileSize || s.publishedInfo != nil && !os.SameFile(s.publishedInfo, snapshot.Info) {
		s.finalHash[sessionID] = snapshot.Hash
		s.markSupersededLocked()
		return ErrSuperseded
	}
	s.finalHash[sessionID] = snapshot.Hash
	// The ledger records final_verified, so the session is marked before the
	// write; if the write fails, the mark is withdrawn before Store.mu is
	// released, so /status never reports a verified file whose ledger update
	// failed (review B5).
	s.verifiedIdentity = snapshot.Info
	s.markFinalVerifiedLocked(sessionID)
	if err := s.persistLedgerLocked(); err != nil {
		s.finalVerified[sessionID] = false
		s.verifiedIdentity = nil
		s.finalError[sessionID] = err.Error()
		return err
	}
	if !s.recheckRunning {
		s.recheckRunning = true
		s.backgroundJobs.Add(1)
		go s.runFinalRechecks(sessionID, m)
	}
	return nil
}

func (s *Store) hashAndPublish(sessionID string, m *manifest.Manifest, out *os.File) error {
	// All chunks are durable and duplicates never write, so out cannot change
	// while Store.mu is released. Store.Close waits for this job before closing it.
	if err := out.Truncate(m.TotalFileSize); err != nil {
		return err
	}
	if err := s.syncFile(out); err != nil {
		return err
	}
	if s.finalizeHook != nil {
		s.finalizeHook("staging_hash")
	}
	hasher := blake3.New()
	timed := &timedHasher{h: hasher}
	_, hashErr := io.Copy(timed, contextReader{s.finalizeContext, io.NewSectionReader(out, 0, m.TotalFileSize)})
	s.mu.Lock()
	defer s.mu.Unlock()
	if session := s.sessions[sessionID]; session != nil {
		session.finalHashNS += timed.nanoseconds
	}
	if err := s.finalizeAbortedLocked(sessionID); err != nil {
		return err
	}
	if hashErr != nil {
		return hashErr
	}
	return s.publishFinalLocked(sessionID, m, hex.EncodeToString(hasher.Sum(nil)))
}

func (s *Store) finalizeAbortedLocked(sessionID string) error {
	if s.superseded || s.closing || s.closed {
		return ErrSuperseded
	}
	if session := s.sessions[sessionID]; session == nil || session.lifecycle == "expired" {
		return fmt.Errorf("session %s is no longer finalizable", sessionID)
	}
	return nil
}

// runFinalRechecks re-hashes the published file outside Store.mu, detecting a
// change that preserved the identity compared by /status.
func (s *Store) runFinalRechecks(sessionID string, m *manifest.Manifest) {
	defer s.backgroundJobs.Done()
	ticker := time.NewTicker(s.finalRecheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.finalizeContext.Done():
			return
		case <-ticker.C:
		}
		snapshot, err := storageutil.SnapshotFileContext(s.finalizeContext, s.outPath)
		s.mu.Lock()
		changed := errors.Is(err, os.ErrNotExist) || errors.Is(err, storageutil.ErrFileChanged) || err == nil && (snapshot.Hash != m.FinalFileHash || snapshot.Size != m.TotalFileSize)
		if changed && s.finalizeContext.Err() == nil {
			if err == nil {
				s.finalHash[sessionID] = snapshot.Hash
			}
			s.markSupersededLocked()
		}
		done := s.superseded
		s.mu.Unlock()
		if done {
			return
		}
	}
}

// checkPublishedIdentityLocked replaces the per-request double hash for an
// asynchronously finalized Store. It compares the path's file identity, size and
// modification time with the state pinned by the last full hash.
//
// Trade-off: a same-size change that also restores the modification time is not
// noticed here, only by the next background recheck. The Receiver is trusted in
// this threat model; the check guards against accidental replacement. Every
// chunk hash, the final whole-file hash and the fresh post-publication hash
// required for FinalFileVerified are unchanged.
func (s *Store) checkPublishedIdentityLocked() error {
	if s.superseded {
		return ErrSuperseded
	}
	if s.staged {
		return nil
	}
	current, err := os.Lstat(s.outPath)
	if errors.Is(err, os.ErrNotExist) {
		s.markSupersededLocked()
		return ErrSuperseded
	}
	if err != nil {
		return err
	}
	changed := false
	if s.verifiedIdentity != nil {
		changed = !storageutil.SameIdentity(s.verifiedIdentity, current)
	} else if s.publishedInfo != nil {
		// The modification time is only pinned by the first post-publication hash.
		changed = !current.Mode().IsRegular() || !os.SameFile(s.publishedInfo, current) || current.Size() != s.publishedInfo.Size()
	}
	if changed {
		s.markSupersededLocked()
		return ErrSuperseded
	}
	return nil
}

func (s *Store) markSupersededLocked() {
	s.superseded = true
	for id, session := range s.sessions {
		s.finalVerified[id] = false
		s.finalError[id] = ErrSuperseded.Error()
		session.lifecycle = "superseded"
	}
}

func (s *Store) syncFile(f *os.File) error {
	if s.outputSync != nil {
		return s.outputSync(f)
	}
	return f.Sync()
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (c contextReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
