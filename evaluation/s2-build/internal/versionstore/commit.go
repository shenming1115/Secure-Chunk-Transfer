package versionstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/capstone/secure-transfer/internal/storageutil"
)

// Publish archives the actual previous bytes before publishing a verified
// staging file. lease must own the same target throughout this operation.
// A durable authenticated pending transaction survives process interruption.
func (s *Store) Publish(ctx context.Context, rel, stage string, meta Metadata, lease *storageutil.FileLock) (Version, error) {
	if err := checkContext(ctx); err != nil {
		return Version{}, err
	}
	target, err := s.target(rel)
	if err != nil {
		return Version{}, err
	}
	if !lease.Owns(target) {
		return Version{}, ErrBusy
	}
	if err := validMetadata(meta); err != nil {
		return Version{}, err
	}
	stageAbs, err := filepath.Abs(stage)
	if err != nil {
		return Version{}, err
	}
	if canonical(stageAbs) == canonical(target) || canonical(filepath.Dir(stageAbs)) != canonical(filepath.Dir(target)) {
		return Version{}, errors.New("history publication requires separate same-directory staging")
	}
	if err := storageutil.CheckTrustedPath(stageAbs); err != nil {
		return Version{}, err
	}
	l, err := s.lock()
	if err != nil {
		return Version{}, err
	}
	defer l.Close()
	f, err := s.load(rel)
	if err != nil {
		return Version{}, err
	}
	if err = s.collectGarbage(&f); err != nil {
		return Version{}, err
	}
	if f.Pending != nil {
		if f.Pending.StagingFile != filepath.Base(stageAbs) || !matchesMetadata(f.Pending.New, meta) {
			return Version{}, ErrPending
		}
		return s.finishPending(ctx, &f, target, stageAbs)
	}
	staged, err := storageutil.SnapshotFile(stageAbs)
	if errors.Is(err, os.ErrNotExist) && f.Current != nil && matchesMetadata(*f.Current, meta) {
		if _, err = s.currentSnapshot(f, target); err != nil {
			return Version{}, err
		}
		v := *f.Current
		v.Current = true
		return v, nil
	}
	if err != nil {
		return Version{}, err
	}
	if staged.Hash != meta.Hash || staged.Size != meta.Size {
		return Version{}, ErrCorrupt
	}
	return s.beginAndPublish(ctx, &f, target, stageAbs, meta, "transfer", "", &staged)
}

func validMetadata(m Metadata) error {
	if m.FileID == "" || m.FileVersion == "" || !validHash(m.Hash) || m.Size < 0 {
		return errors.New("history publication requires verified file identity, version, digest and size")
	}
	return nil
}
func matchesMetadata(v Version, m Metadata) bool {
	return v.FileID == m.FileID && v.FileVersion == m.FileVersion && v.ManifestDigest == m.ManifestDigest && v.SessionID == m.SessionID && v.Hash == m.Hash && v.Size == m.Size
}

func (s *Store) currentSnapshot(f fileIndex, target string) (storageutil.FileSnapshot, error) {
	snap, err := storageutil.SnapshotFile(target)
	if err != nil {
		return snap, err
	}
	if f.Current != nil && (snap.Hash != f.Current.Hash || snap.Size != f.Current.Size) {
		return snap, ErrConflict
	}
	return snap, nil
}

func (s *Store) beginAndPublish(ctx context.Context, f *fileIndex, target, stage string, m Metadata, kind, restored string, staged *storageutil.FileSnapshot) (Version, error) {
	current, err := s.currentSnapshot(*f, target)
	absent := errors.Is(err, os.ErrNotExist)
	if err != nil && !absent {
		return Version{}, err
	}
	if absent && f.Current != nil {
		return Version{}, ErrConflict
	}
	var old *Version
	generation := f.Generation
	if !absent {
		if f.Current != nil {
			v := *f.Current
			old = &v
		} else {
			if generation == math.MaxUint64 {
				return Version{}, ErrCapacity
			}
			generation++
			v, e := s.newVersion(f.RelativePath, Metadata{FileID: "local:" + current.Hash, FileVersion: "observed-local", Hash: current.Hash, Size: current.Size}, generation, "local-snapshot", "")
			if e != nil {
				return Version{}, e
			}
			old = &v
		}
		old.ArchivedAt = time.Now().UTC()
		old.ExpiresAt = old.ArchivedAt.Add(s.o.TTL)
		s.signVersion(old)
	}
	if generation == math.MaxUint64 {
		return Version{}, ErrCapacity
	}
	if err = s.makeRoom(f, old); err != nil {
		return Version{}, err
	}
	needed := indexReserve
	if old != nil {
		if uint64(old.Size) > math.MaxUint64-needed {
			return Version{}, ErrCapacity
		}
		needed += uint64(old.Size)
	}
	if err = s.checkQuota(needed); err != nil {
		return Version{}, err
	}
	if err = s.o.SpaceCheck(s.o.Directory, needed); err != nil {
		return Version{}, err
	}
	if err = checkContext(ctx); err != nil {
		return Version{}, err
	}
	if err = staged.Matches(stage); err != nil {
		return Version{}, ErrConflict
	}
	if absent {
		if _, e := os.Lstat(target); !errors.Is(e, os.ErrNotExist) {
			return Version{}, ErrConflict
		}
	} else if err = current.Matches(target); err != nil {
		return Version{}, ErrConflict
	}
	next, err := s.newVersion(f.RelativePath, m, generation+1, kind, restored)
	if err != nil {
		return Version{}, err
	}
	f.Pending = &transaction{Old: old, New: next, ExpectedAbsent: absent, ExpectedHash: current.Hash, StagingFile: filepath.Base(stage)}
	if err = s.save(f); err != nil {
		return Version{}, err
	}
	return s.finishPending(ctx, f, target, stage)
}

func (s *Store) finishPending(ctx context.Context, f *fileIndex, target, stage string) (Version, error) {
	p := f.Pending
	if p == nil {
		return Version{}, ErrPending
	}
	if err := checkContext(ctx); err != nil {
		return Version{}, err
	}
	staged, stageErr := storageutil.SnapshotFile(stage)
	if errors.Is(stageErr, os.ErrNotExist) {
		current, err := storageutil.SnapshotFile(target)
		if err != nil || current.Hash != p.New.Hash || current.Size != p.New.Size {
			return Version{}, ErrConflict
		}
		if p.Old != nil && !p.OldComplete {
			return Version{}, ErrCorrupt
		}
		if p.Old != nil {
			if err = s.verifyBlob(*p.Old); err != nil {
				return Version{}, err
			}
		}
		if err = storageutil.SyncDirectory(filepath.Dir(target)); err != nil {
			return Version{}, err
		}
		return s.completePending(f)
	}
	if stageErr != nil {
		return Version{}, stageErr
	}
	if staged.Hash != p.New.Hash || staged.Size != p.New.Size {
		return Version{}, ErrCorrupt
	}
	current, err := storageutil.SnapshotFile(target)
	if p.ExpectedAbsent {
		if !errors.Is(err, os.ErrNotExist) {
			return Version{}, ErrConflict
		}
	} else if err != nil || current.Hash != p.ExpectedHash || p.Old == nil || current.Size != p.Old.Size {
		return Version{}, ErrConflict
	}
	if p.Old != nil && !p.OldComplete {
		if err = s.captureOld(*p.Old, target, current); err != nil {
			return Version{}, err
		}
		p.OldComplete = true
		if err = s.save(f); err != nil {
			return Version{}, err
		}
	}
	if p.Old != nil {
		if err = s.verifyBlob(*p.Old); err != nil {
			return Version{}, err
		}
	}
	if err = checkContext(ctx); err != nil {
		return Version{}, err
	}
	if err = staged.Matches(stage); err != nil {
		return Version{}, ErrConflict
	}
	if p.ExpectedAbsent {
		if _, e := os.Lstat(target); !errors.Is(e, os.ErrNotExist) {
			return Version{}, ErrConflict
		}
	} else if err = current.Matches(target); err != nil {
		return Version{}, ErrConflict
	}
	if err = s.o.Publish(stage, target); err != nil {
		return Version{}, err
	}
	actual, err := storageutil.SnapshotFile(target)
	if err != nil || actual.Hash != p.New.Hash || actual.Size != p.New.Size {
		return Version{}, ErrConflict
	}
	return s.completePending(f)
}

func (s *Store) captureOld(v Version, target string, snapshot storageutil.FileSnapshot) error {
	path := s.blob(v.RelativePath, v.ID)
	if err := storageutil.CheckTrustedPath(path); err != nil {
		return err
	}
	// An authenticated pending transaction owns this exact random filename.
	// A complete copy is reused; an interrupted copy is safely overwritten.
	if err := s.verifyBlob(v); err == nil {
		return snapshot.Matches(target)
	}
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return ErrCorrupt
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Recovery may encounter unknown interrupted copies. Charge the complete
	// new temporary copy as well as those existing assets before writing.
	if v.Size == math.MaxInt64 {
		return ErrCapacity
	}
	needed := uint64(v.Size) + indexReserve
	if err := s.checkQuota(needed); err != nil {
		return err
	}
	if err := s.o.SpaceCheck(s.o.Directory, needed); err != nil {
		return err
	}
	input, err := storageutil.OpenShared(target)
	if err != nil {
		return err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(snapshot.Info, info) {
		return ErrConflict
	}
	output, err := os.CreateTemp(filepath.Dir(path), ".history-capture-*")
	if err != nil {
		return err
	}
	tempPath := output.Name()
	defer os.Remove(tempPath)
	n, copyErr := io.Copy(output, io.LimitReader(input, v.Size+1))
	if copyErr == nil && n != v.Size {
		copyErr = ErrConflict
	}
	if copyErr == nil {
		copyErr = output.Sync()
	}
	if closeErr := output.Close(); copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		return copyErr
	}
	copied, err := storageutil.SnapshotFile(tempPath)
	if err != nil || copied.Hash != v.Hash || copied.Size != v.Size {
		return ErrCorrupt
	}
	if err = snapshot.Matches(target); err != nil {
		return ErrConflict
	}
	if err = storageutil.AtomicReplace(tempPath, path); err != nil {
		return err
	}
	return s.verifyBlob(v)
}

// completePending writes the authenticated new generation before any GC. An
// index-write failure retains the pending journal and old archived bytes.
func (s *Store) completePending(f *fileIndex) (Version, error) {
	p := f.Pending
	if p == nil {
		return Version{}, ErrPending
	}
	next := *f
	if p.Old != nil {
		next.History = append(append([]Version{}, f.History...), *p.Old)
	}
	v := p.New
	next.Current = &v
	next.Generation = v.Generation
	next.Pending = nil
	if err := s.save(&next); err != nil {
		return Version{}, err
	}
	*f = next
	v.Current = true
	return v, nil
}

func (s *Store) makeRoom(f *fileIndex, incoming *Version) error {
	if incoming != nil && incoming.Size > s.o.MaxBytesPerFile {
		return ErrCapacity
	}
	history := append([]Version{}, f.History...)
	sort.Slice(history, func(i, j int) bool { return history[i].ArchivedAt.Before(history[j].ArchivedAt) })
	var bytes int64
	for _, v := range history {
		if v.Size > math.MaxInt64-bytes {
			return ErrCapacity
		}
		bytes += v.Size
	}
	count := len(history)
	if incoming != nil {
		if incoming.Size > math.MaxInt64-bytes {
			return ErrCapacity
		}
		bytes += incoming.Size
		count++
	}
	retire := map[string]bool{}
	now := time.Now()
	for _, v := range history {
		expired := !v.ExpiresAt.IsZero() && now.After(v.ExpiresAt)
		if expired || count > s.o.MaxVersionsPerFile || bytes > s.o.MaxBytesPerFile {
			retire[v.ID] = true
			count--
			bytes -= v.Size
		}
	}
	if count > s.o.MaxVersionsPerFile || bytes > s.o.MaxBytesPerFile {
		return ErrCapacity
	}
	if len(retire) == 0 {
		return nil
	}
	kept := make([]Version, 0, len(f.History))
	for _, v := range f.History {
		if retire[v.ID] {
			f.Garbage = append(f.Garbage, v)
		} else {
			kept = append(kept, v)
		}
	}
	f.History = kept
	if err := s.save(f); err != nil {
		return err
	}
	return s.collectGarbage(f)
}

func (s *Store) collectGarbage(f *fileIndex) error {
	if len(f.Garbage) == 0 {
		return nil
	}
	for _, v := range f.Garbage {
		if err := s.verifyVersion(v, f.RelativePath); err != nil {
			return err
		}
		path := s.blob(v.RelativePath, v.ID)
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := s.verifyBlob(v); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	if err := storageutil.SyncDirectory(s.dir(f.RelativePath)); err != nil {
		return err
	}
	next := *f
	next.Garbage = nil
	if err := s.save(&next); err != nil {
		return err
	}
	*f = next
	return nil
}

// Usage includes private metadata, pending copies and unknown orphan files.
// Rollback stages reside beside their target for same-volume publication and
// are charged too. Unknown assets are counted, never collected as owned data.
func (s *Store) Usage() (uint64, error) {
	l, e := s.lock()
	if e != nil {
		return 0, e
	}
	defer l.Close()
	return s.usageLocked()
}
func (s *Store) usageLocked() (uint64, error) {
	var used uint64
	charge := func(info os.FileInfo) error {
		if info.Size() < 0 {
			return ErrCorrupt
		}
		// Conservative minimum allocation also bounds zero-byte files and
		// directory/index proliferation without claiming exact disk blocks.
		bytes := uint64(info.Size())
		if bytes < 4096 {
			bytes = 4096
		}
		if bytes > math.MaxUint64-used {
			return ErrCapacity
		}
		used += bytes
		return nil
	}
	err := filepath.WalkDir(s.o.Directory, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e := storageutil.CheckTrustedPath(path); e != nil {
			return e
		}
		info, e := entry.Info()
		if e != nil {
			return e
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return ErrCorrupt
		}
		return charge(info)
	})
	if err == nil {
		err = filepath.WalkDir(s.o.Root, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || !strings.HasPrefix(entry.Name(), ".history-rollback-") {
				return nil
			}
			if e := storageutil.CheckTrustedPath(path); e != nil {
				return e
			}
			info, e := entry.Info()
			if e != nil {
				return e
			}
			if !info.Mode().IsRegular() {
				return ErrCorrupt
			}
			return charge(info)
		})
	}
	return used, err
}
func (s *Store) checkQuota(additional uint64) error {
	used, e := s.usageLocked()
	if e != nil {
		return e
	}
	if additional > math.MaxUint64-used || used+additional > uint64(s.o.MaxTotalBytes) {
		return ErrCapacity
	}
	return nil
}

// Recover completes only the authenticated pending publication for this file.
// A live Receiver writer is an explicit conflict; no lease is forcibly broken.
func (s *Store) Recover(ctx context.Context, rel string) (Version, error) {
	target, e := s.target(rel)
	if e != nil {
		return Version{}, e
	}
	lease, e := storageutil.AcquireWriterLock(target)
	if e != nil {
		return Version{}, e
	}
	defer lease.Close()
	l, e := s.lock()
	if e != nil {
		return Version{}, e
	}
	defer l.Close()
	f, e := s.load(rel)
	if e != nil {
		return Version{}, e
	}
	if f.Pending == nil {
		if f.Current == nil {
			return Version{}, ErrNotFound
		}
		if _, e = s.currentSnapshot(f, target); e != nil {
			return Version{}, e
		}
		v := *f.Current
		v.Current = true
		return v, nil
	}
	return s.finishPending(ctx, &f, target, filepath.Join(filepath.Dir(target), f.Pending.StagingFile))
}

// Rollback copies a freshly verified historical version into same-directory
// staging, then uses the same journaled publication path as a normal transfer.
func (s *Store) Rollback(ctx context.Context, r RollbackRequest) (Version, error) {
	if !validID(r.VersionID) || r.ExpectedGeneration == 0 || !validHash(r.ExpectedCurrentHash) {
		return Version{}, ErrConflict
	}
	target, err := s.target(r.RelativePath)
	if err != nil {
		return Version{}, err
	}
	lease, err := storageutil.AcquireWriterLock(target)
	if err != nil {
		return Version{}, err
	}
	defer lease.Close()
	l, err := s.lock()
	if err != nil {
		return Version{}, err
	}
	defer l.Close()
	f, err := s.load(r.RelativePath)
	if err != nil {
		return Version{}, err
	}
	if f.Pending != nil {
		p := f.Pending
		// An independently authorized retry resumes only this exact rollback
		// intent. Another operation cannot adopt its staging file or CAS input.
		if p.New.SourceKind != "rollback" || p.New.RestoredFrom != r.VersionID || f.Generation != r.ExpectedGeneration || p.ExpectedHash != r.ExpectedCurrentHash {
			return Version{}, ErrPending
		}
		return s.finishPending(ctx, &f, target, filepath.Join(filepath.Dir(target), p.StagingFile))
	}
	if f.Current == nil || f.Current.Generation != r.ExpectedGeneration || f.Current.Hash != r.ExpectedCurrentHash {
		return Version{}, ErrConflict
	}
	current, err := s.currentSnapshot(f, target)
	if err != nil {
		return Version{}, ErrConflict
	}
	var chosen *Version
	for _, v := range f.History {
		if v.ID == r.VersionID {
			vv := v
			chosen = &vv
			break
		}
	}
	if chosen == nil {
		return Version{}, ErrNotFound
	}
	if !chosen.ExpiresAt.IsZero() && time.Now().After(chosen.ExpiresAt) {
		return Version{}, ErrExpired
	}
	if err = s.verifyBlob(*chosen); err != nil {
		return Version{}, err
	}
	if err = checkContext(ctx); err != nil {
		return Version{}, err
	}
	// Reserve both the rollback stage and the old current archive before
	// creating either one. A crash-created same-directory stage remains
	// charged on the next process start.
	needed := uint64(chosen.Size) + indexReserve
	if uint64(current.Size) > math.MaxUint64-needed {
		return Version{}, ErrCapacity
	}
	needed += uint64(current.Size)
	if err = s.checkQuota(needed); err != nil {
		return Version{}, err
	}
	if err = s.o.SpaceCheck(filepath.Dir(target), uint64(chosen.Size)+indexReserve); err != nil {
		return Version{}, err
	}
	temp, err := os.CreateTemp(filepath.Dir(target), ".history-rollback-*")
	if err != nil {
		return Version{}, err
	}
	stage := temp.Name()
	defer temp.Close()
	// Keep a journal-owned stage after a pending transaction is created. It is
	// needed for process recovery if publication fails or is interrupted.
	keep := false
	defer func() {
		if !keep {
			disk, e := s.load(r.RelativePath)
			keep = e == nil && disk.Pending != nil && disk.Pending.StagingFile == filepath.Base(stage)
		}
		if !keep {
			_ = os.Remove(stage)
		}
	}()
	in, err := storageutil.OpenShared(s.blob(r.RelativePath, chosen.ID))
	if err != nil {
		return Version{}, err
	}
	n, copyErr := io.Copy(temp, in)
	_ = in.Close()
	if copyErr == nil && n != chosen.Size {
		copyErr = ErrCorrupt
	}
	if copyErr == nil {
		copyErr = temp.Sync()
	}
	if closeErr := temp.Close(); copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		return Version{}, copyErr
	}
	staged, err := storageutil.SnapshotFile(stage)
	if err != nil || staged.Hash != chosen.Hash || staged.Size != chosen.Size {
		return Version{}, ErrCorrupt
	}
	if err = current.Matches(target); err != nil {
		return Version{}, ErrConflict
	}
	meta := Metadata{FileID: chosen.FileID, FileVersion: chosen.FileVersion, ManifestDigest: chosen.ManifestDigest, SessionID: chosen.SessionID, Hash: chosen.Hash, Size: chosen.Size}
	v, err := s.beginAndPublish(ctx, &f, target, stage, meta, "rollback", chosen.ID, &staged)
	keep = f.Pending != nil
	if err != nil {
		return Version{}, fmt.Errorf("rollback publication: %w", err)
	}
	return v, nil
}
