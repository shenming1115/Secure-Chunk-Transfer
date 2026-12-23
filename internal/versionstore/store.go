// Package versionstore keeps independently authenticated local Receiver history.
// It never substitutes historical verification for current batch completion.
package versionstore

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/capstone/secure-transfer/internal/storageutil"
)

var (
	ErrBusy         = storageutil.ErrLocked
	ErrConflict     = errors.New("history current generation or target content changed")
	ErrCorrupt      = errors.New("history authentication or content verification failed")
	ErrExpired      = errors.New("history version expired")
	ErrNotFound     = errors.New("history version not found")
	ErrCapacity     = errors.New("history retention capacity exceeded")
	ErrPending      = errors.New("another publication is pending recovery")
	ErrUnauthorized = errors.New("history management authorization failed")
)

const indexReserve = uint64(2 << 20)

type Options struct {
	Directory, Root, ReceiverID string
	// Secret is an independent, stable Receiver history key, never a batch key.
	Secret                         []byte
	MaxVersionsPerFile             int
	MaxBytesPerFile, MaxTotalBytes int64
	TTL                            time.Duration
	ResolvePath                    func(root, relative string) (string, error)
	SpaceCheck                     func(string, uint64) error
	Publish                        func(string, string) error
	// Persist is a fault-injection seam. Nil uses durable atomic WriteJSON.
	Persist func(string, string, any) error
}

type Store struct {
	o      Options
	rootID string
	replay managementReplay
}

// Version is an explicit public whitelist: there are no host paths or keys.
type Version struct {
	ID             string    `json:"id"`
	Generation     uint64    `json:"generation"`
	RootID         string    `json:"root_id"`
	RelativePath   string    `json:"relative_path"`
	FileID         string    `json:"file_id"`
	FileVersion    string    `json:"file_version"`
	ManifestDigest string    `json:"manifest_digest,omitempty"`
	SessionID      string    `json:"session_id,omitempty"`
	ReceiverID     string    `json:"receiver_id"`
	Hash           string    `json:"hash"`
	Size           int64     `json:"size"`
	SourceKind     string    `json:"source_kind"`
	RestoredFrom   string    `json:"restored_from,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	ArchivedAt     time.Time `json:"archived_at,omitempty"`
	ExpiresAt      time.Time `json:"expires_at,omitempty"`
	Current        bool      `json:"current"`
	Expired        bool      `json:"expired"`
	MAC            string    `json:"mac"`
}

type Metadata struct {
	FileID, FileVersion, ManifestDigest, SessionID, Hash string
	Size                                                 int64
}
type RollbackRequest struct {
	RelativePath        string `json:"relative_path"`
	VersionID           string `json:"version_id"`
	ExpectedGeneration  uint64 `json:"expected_generation"`
	ExpectedCurrentHash string `json:"expected_current_hash"`
}

type repository struct {
	Version    int    `json:"version"`
	RootID     string `json:"root_id"`
	ReceiverID string `json:"receiver_id"`
	MAC        string `json:"mac"`
}
type transaction struct {
	Old            *Version `json:"old,omitempty"`
	New            Version  `json:"new"`
	ExpectedAbsent bool     `json:"expected_absent"`
	ExpectedHash   string   `json:"expected_hash,omitempty"`
	StagingFile    string   `json:"staging_file"`
	OldComplete    bool     `json:"old_complete"`
}
type fileIndex struct {
	Version      int          `json:"version"`
	RootID       string       `json:"root_id"`
	ReceiverID   string       `json:"receiver_id"`
	RelativePath string       `json:"relative_path"`
	Generation   uint64       `json:"generation"`
	Current      *Version     `json:"current,omitempty"`
	History      []Version    `json:"history"`
	Garbage      []Version    `json:"garbage,omitempty"`
	Pending      *transaction `json:"pending,omitempty"`
	MAC          string       `json:"mac"`
}

func canonical(p string) string {
	p = filepath.Clean(p)
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	return p
}
func inside(a, b string) bool {
	r, e := filepath.Rel(canonical(a), canonical(b))
	return e == nil && (r == "." || r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator)) && !filepath.IsAbs(r))
}
func pathID(rel string) string {
	if runtime.GOOS == "windows" {
		rel = strings.ToLower(rel)
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(rel)))
}
func validID(id string) bool {
	b, e := hex.DecodeString(id)
	return e == nil && len(b) == 16 && id == strings.ToLower(id)
}
func validHash(hash string) bool {
	b, e := hex.DecodeString(hash)
	return e == nil && len(b) == 32 && hash == strings.ToLower(hash)
}
func newID() (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", e
	}
	return hex.EncodeToString(b[:]), nil
}

func Open(o Options) (*Store, error) {
	if !filepath.IsAbs(o.Root) || !filepath.IsAbs(o.Directory) || o.ReceiverID == "" || len(o.Secret) < 32 || o.ResolvePath == nil {
		return nil, errors.New("history requires absolute distinct roots, Receiver identity, independent key of at least 32 bytes and safe path resolver")
	}
	if inside(o.Root, o.Directory) || inside(o.Directory, o.Root) {
		return nil, errors.New("history and target roots must not overlap")
	}
	if o.MaxVersionsPerFile == 0 {
		o.MaxVersionsPerFile = 5
	}
	if o.MaxBytesPerFile == 0 {
		o.MaxBytesPerFile = 256 << 20
	}
	if o.MaxTotalBytes == 0 {
		o.MaxTotalBytes = 1 << 30
	}
	if o.TTL == 0 {
		o.TTL = 30 * 24 * time.Hour
	}
	if o.MaxVersionsPerFile < 1 || o.MaxVersionsPerFile > 1000 || o.MaxBytesPerFile < 1 || o.MaxTotalBytes < int64(2*indexReserve) || o.TTL <= 0 {
		return nil, errors.New("invalid bounded history retention options")
	}
	if o.SpaceCheck == nil {
		o.SpaceCheck = storageutil.CheckSpace
	}
	if o.Publish == nil {
		o.Publish = storageutil.AtomicReplace
	}
	if o.Persist == nil {
		o.Persist = storageutil.WriteJSON
	}
	o.Secret = append([]byte(nil), o.Secret...)
	if err := storageutil.CheckTrustedPath(o.Root); err != nil {
		return nil, err
	}
	if err := storageutil.EnsurePrivateDirectory(o.Directory); err != nil {
		return nil, err
	}
	s := &Store{o: o, rootID: fmt.Sprintf("%x", sha256.Sum256([]byte(canonical(o.Root))))}
	l, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer l.Close()
	path := filepath.Join(o.Directory, "repository.json")
	data, err := storageutil.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		entries, e := os.ReadDir(o.Directory)
		if e != nil {
			return nil, e
		}
		for _, entry := range entries {
			if entry.Name() != "repository.lock" {
				return nil, errors.New("history directory has unowned contents and no authenticated repository")
			}
		}
		r := repository{Version: 1, RootID: s.rootID, ReceiverID: o.ReceiverID}
		r.MAC = s.mac("repository", r)
		if err := o.Persist(path, ".history-repository-*", r); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else {
		var r repository
		if json.Unmarshal(data, &r) != nil {
			return nil, ErrCorrupt
		}
		mac := r.MAC
		r.MAC = ""
		if r.Version != 1 || r.RootID != s.rootID || r.ReceiverID != o.ReceiverID || !s.equalMAC("repository", r, mac) {
			return nil, ErrCorrupt
		}
	}
	return s, nil
}

func (s *Store) lock() (*storageutil.FileLock, error) {
	if err := storageutil.CheckTrustedPath(s.o.Directory); err != nil {
		return nil, err
	}
	return storageutil.AcquireFileLock(filepath.Join(s.o.Directory, "repository.lock"))
}
func (s *Store) mac(domain string, v any) string {
	b, _ := json.Marshal(v)
	h := hmac.New(sha256.New, s.o.Secret)
	_, _ = h.Write([]byte("secure-transfer/history/v1/" + domain + "\x00"))
	_, _ = h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}
func (s *Store) equalMAC(domain string, v any, mac string) bool {
	a, e := hex.DecodeString(mac)
	if e != nil {
		return false
	}
	b, _ := hex.DecodeString(s.mac(domain, v))
	return hmac.Equal(a, b)
}
func (s *Store) signVersion(v *Version) {
	v.MAC = ""
	v.Current = false
	v.Expired = false
	v.MAC = s.mac("version", *v)
}
func (s *Store) verifyVersion(v Version, rel string) error {
	mac := v.MAC
	v.MAC = ""
	v.Current = false
	v.Expired = false
	if !validID(v.ID) || !validHash(v.Hash) || v.Size < 0 || v.Generation == 0 || v.RootID != s.rootID || v.ReceiverID != s.o.ReceiverID || v.RelativePath != rel || !s.equalMAC("version", v, mac) {
		return ErrCorrupt
	}
	return nil
}
func (s *Store) target(rel string) (string, error) {
	if rel == "" || rel == "." || strings.HasPrefix(rel, "/") || filepath.IsAbs(rel) || strings.Contains(rel, "\\") || filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel))) != rel || strings.HasPrefix(rel, "../") || rel == ".." {
		return "", errors.New("invalid history relative path")
	}
	p, e := s.o.ResolvePath(s.o.Root, rel)
	if e != nil {
		return "", e
	}
	if canonical(p) != canonical(filepath.Join(s.o.Root, filepath.FromSlash(rel))) || !inside(s.o.Root, p) {
		return "", errors.New("history resolver escaped target root")
	}
	return p, nil
}
func (s *Store) dir(rel string) string       { return filepath.Join(s.o.Directory, "files", pathID(rel)) }
func (s *Store) indexPath(rel string) string { return filepath.Join(s.dir(rel), "index.json") }
func (s *Store) blob(rel, id string) string  { return filepath.Join(s.dir(rel), id+".data") }

func (s *Store) load(rel string) (fileIndex, error) {
	if _, e := s.target(rel); e != nil {
		return fileIndex{}, e
	}
	p := s.indexPath(rel)
	if e := storageutil.CheckTrustedPath(p); e != nil {
		return fileIndex{}, e
	}
	b, e := readMetadata(p)
	if errors.Is(e, os.ErrNotExist) {
		return fileIndex{Version: 1, RootID: s.rootID, ReceiverID: s.o.ReceiverID, RelativePath: rel}, nil
	}
	if e != nil {
		return fileIndex{}, e
	}
	if len(b) > int(indexReserve) {
		return fileIndex{}, ErrCorrupt
	}
	var f fileIndex
	if json.Unmarshal(b, &f) != nil {
		return f, ErrCorrupt
	}
	mac := f.MAC
	f.MAC = ""
	if f.Version != 1 || f.RootID != s.rootID || f.ReceiverID != s.o.ReceiverID || f.RelativePath != rel || !s.equalMAC("index", f, mac) {
		return f, ErrCorrupt
	}
	all := append(append([]Version{}, f.History...), f.Garbage...)
	if f.Current != nil {
		all = append(all, *f.Current)
	}
	if f.Pending != nil {
		all = append(all, f.Pending.New)
		if f.Pending.Old != nil {
			all = append(all, *f.Pending.Old)
		}
	}
	for _, v := range all {
		if e := s.verifyVersion(v, rel); e != nil {
			return f, e
		}
	}
	if f.Current != nil && f.Current.Generation != f.Generation {
		return f, ErrCorrupt
	}
	if f.Pending != nil {
		p := f.Pending
		if p.StagingFile == "" || p.StagingFile == "." || p.StagingFile == ".." || strings.ContainsAny(p.StagingFile, "/\\:") || filepath.Base(p.StagingFile) != p.StagingFile || p.New.Generation <= f.Generation || p.ExpectedAbsent != (p.Old == nil) || p.Old != nil && (p.ExpectedHash != p.Old.Hash || p.New.Generation <= p.Old.Generation) {
			return f, ErrCorrupt
		}
	}
	return f, nil
}

func readMetadata(path string) ([]byte, error) {
	f, err := storageutil.OpenShared(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(indexReserve)+1))
	if err == nil && uint64(len(data)) > indexReserve {
		err = ErrCorrupt
	}
	return data, err
}
func (s *Store) save(f *fileIndex) error {
	if err := os.MkdirAll(s.dir(f.RelativePath), 0700); err != nil {
		return err
	}
	if err := storageutil.CheckTrustedPath(s.dir(f.RelativePath)); err != nil {
		return err
	}
	f.MAC = ""
	f.MAC = s.mac("index", *f)
	encoded, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if uint64(len(encoded)) > indexReserve {
		return ErrCapacity
	}
	return s.o.Persist(s.indexPath(f.RelativePath), ".history-index-*", f)
}

func (s *Store) newVersion(rel string, meta Metadata, generation uint64, kind, restored string) (Version, error) {
	id, e := newID()
	if e != nil {
		return Version{}, e
	}
	v := Version{ID: id, Generation: generation, RootID: s.rootID, RelativePath: rel, FileID: meta.FileID, FileVersion: meta.FileVersion, ManifestDigest: meta.ManifestDigest, SessionID: meta.SessionID, ReceiverID: s.o.ReceiverID, Hash: meta.Hash, Size: meta.Size, SourceKind: kind, RestoredFrom: restored, CreatedAt: time.Now().UTC()}
	s.signVersion(&v)
	return v, nil
}

func (s *Store) List(rel string) ([]Version, error) {
	l, e := s.lock()
	if e != nil {
		return nil, e
	}
	defer l.Close()
	f, e := s.load(rel)
	if e != nil {
		return nil, e
	}
	if f.Pending != nil {
		return nil, ErrPending
	}
	if f.Current != nil {
		target, e := s.target(rel)
		if e != nil {
			return nil, e
		}
		if _, e = s.currentSnapshot(f, target); e != nil {
			return nil, ErrConflict
		}
	}
	out := append([]Version{}, f.History...)
	if f.Current != nil {
		v := *f.Current
		v.Current = true
		out = append(out, v)
	}
	for i := range out {
		out[i].Expired = !out[i].ExpiresAt.IsZero() && time.Now().After(out[i].ExpiresAt)
	}
	return out, nil
}

func (s *Store) VerifyVersion(rel, id string) (Version, error) {
	l, e := s.lock()
	if e != nil {
		return Version{}, e
	}
	defer l.Close()
	f, e := s.load(rel)
	if e != nil {
		return Version{}, e
	}
	for _, v := range f.History {
		if v.ID == id {
			if !v.ExpiresAt.IsZero() && time.Now().After(v.ExpiresAt) {
				return Version{}, ErrExpired
			}
			if e = s.verifyBlob(v); e != nil {
				return Version{}, e
			}
			return v, nil
		}
	}
	return Version{}, ErrNotFound
}
func (s *Store) verifyBlob(v Version) error {
	p := s.blob(v.RelativePath, v.ID)
	if e := storageutil.CheckTrustedPath(p); e != nil {
		return e
	}
	snap, e := storageutil.SnapshotFile(p)
	if e != nil || snap.Hash != v.Hash || snap.Size != v.Size {
		return ErrCorrupt
	}
	return nil
}

// Current validates actual target bytes rather than a receipt or cached flag.
func (s *Store) Current(rel string) (Version, error) {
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
	if f.Current == nil {
		return Version{}, ErrNotFound
	}
	target, e := s.target(rel)
	if e != nil {
		return Version{}, e
	}
	snap, e := storageutil.SnapshotFile(target)
	if e != nil || snap.Hash != f.Current.Hash || snap.Size != f.Current.Size {
		return Version{}, ErrConflict
	}
	v := *f.Current
	v.Current = true
	return v, nil
}

func (s *Store) EstimateAdditionalBytes(rel string, newSize int64) (uint64, error) {
	if newSize < 0 {
		return 0, errors.New("negative history transfer size")
	}
	l, e := s.lock()
	if e != nil {
		return 0, e
	}
	defer l.Close()
	target, e := s.target(rel)
	if e != nil {
		return 0, e
	}
	snap, e := storageutil.SnapshotFile(target)
	if errors.Is(e, os.ErrNotExist) {
		return indexReserve, s.checkQuota(indexReserve)
	}
	if e != nil {
		return 0, e
	}
	needed := uint64(snap.Size) + indexReserve
	if err := s.checkQuota(needed); err != nil {
		return 0, err
	}
	return needed, nil
}

// ReceiverID identifies the history authority without exposing its secret.
func (s *Store) ReceiverID() string { return s.o.ReceiverID }
func (s *Store) RootID() string     { return s.rootID }

func (s *Store) IndependentFrom(transferKey []byte) bool { return !hmac.Equal(s.o.Secret, transferKey) }

// RelativePath verifies a backend-only target binding without exposing a host
// path in the public Version DTO.
func (s *Store) RelativePath(target string) (string, error) {
	absolute, e := filepath.Abs(target)
	if e != nil {
		return "", e
	}
	rel, e := filepath.Rel(s.o.Root, absolute)
	if e != nil {
		return "", e
	}
	rel = filepath.ToSlash(rel)
	resolved, e := s.target(rel)
	if e != nil || canonical(resolved) != canonical(absolute) {
		return "", ErrConflict
	}
	return rel, nil
}

func checkContext(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}
