package versionstore

import (
	"context"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

// ObserveCurrent initializes Receiver-authenticated metadata for bytes which
// already exist. It creates no Agent attribution or new transfer completion.
func (s *Store) ObserveCurrent(ctx context.Context, rel string, m Metadata) (Version, error) {
	target, e := s.target(rel)
	if e != nil {
		return Version{}, e
	}
	lease, e := storageutil.AcquireWriterLock(target)
	if e != nil {
		return Version{}, e
	}
	defer lease.Close()
	return s.ObserveCurrentWithLease(ctx, rel, m, lease)
}

func (s *Store) ObserveCurrentWithLease(ctx context.Context, rel string, m Metadata, lease *storageutil.FileLock) (Version, error) {
	if e := validMetadata(m); e != nil {
		return Version{}, e
	}
	if e := checkContext(ctx); e != nil {
		return Version{}, e
	}
	target, e := s.target(rel)
	if e != nil {
		return Version{}, e
	}
	if !lease.Owns(target) {
		return Version{}, ErrBusy
	}
	l, e := s.lock()
	if e != nil {
		return Version{}, e
	}
	defer l.Close()
	f, e := s.load(rel)
	if e != nil {
		return Version{}, e
	}
	if f.Pending != nil {
		return Version{}, ErrPending
	}
	snap, e := storageutil.SnapshotFile(target)
	if e != nil || snap.Hash != m.Hash || snap.Size != m.Size {
		return Version{}, ErrConflict
	}
	if f.Current != nil {
		if f.Current.Hash != m.Hash || f.Current.Size != m.Size {
			return Version{}, ErrConflict
		}
		v := *f.Current
		v.Current = true
		return v, nil
	}
	if e = s.checkQuota(indexReserve); e != nil {
		return Version{}, e
	}
	if e = s.o.SpaceCheck(s.o.Directory, indexReserve); e != nil {
		return Version{}, e
	}
	v, e := s.newVersion(rel, m, 1, "verified-existing", "")
	if e != nil {
		return Version{}, e
	}
	if e = snap.Matches(target); e != nil {
		return Version{}, ErrConflict
	}
	f.Current = &v
	f.Generation = 1
	if e = s.save(&f); e != nil {
		return Version{}, e
	}
	v.Current = true
	return v, nil
}
