package storageutil

import (
	"context"
	"encoding/hex"
	"errors"
	"github.com/zeebo/blake3"
	"io"
	"os"
	"path/filepath"
)

var ErrFileChanged = errors.New("file content or identity changed during verification")

// FileSnapshot pins the observed identity as well as a full, twice-read digest.
// Parent directories must be trusted and separately protected against mutation.
type FileSnapshot struct {
	Hash string
	Size int64
	Info os.FileInfo
}

func sameSnapshot(a, b os.FileInfo) bool {
	return a.Mode().IsRegular() && b.Mode().IsRegular() && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func SnapshotFile(path string) (FileSnapshot, error) {
	return SnapshotFileContext(context.Background(), path)
}

// SameIdentity reports whether two observations are the same regular file with
// the same size and modification time. It does not read any file content.
func SameIdentity(a, b os.FileInfo) bool { return sameSnapshot(a, b) }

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

// SnapshotFileContext is SnapshotFile with cancellation of its content reads.
func SnapshotFileContext(ctx context.Context, path string) (FileSnapshot, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return FileSnapshot{}, err
	}
	if !before.Mode().IsRegular() || isReparseFile(before) || !os.SameFile(before, before) {
		return FileSnapshot{}, ErrFileChanged
	}
	f, err := OpenShared(path)
	if err != nil {
		return FileSnapshot{}, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return FileSnapshot{}, err
	}
	if !sameSnapshot(before, opened) {
		return FileSnapshot{}, ErrFileChanged
	}
	read := func() (string, error) {
		h := blake3.New()
		n, err := io.Copy(h, contextReader{ctx, io.NewSectionReader(f, 0, opened.Size())})
		if err != nil {
			return "", err
		}
		if n != opened.Size() {
			return "", ErrFileChanged
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	first, err := read()
	if err != nil {
		return FileSnapshot{}, err
	}
	second, err := read()
	if err != nil {
		return FileSnapshot{}, err
	}
	after, err := f.Stat()
	if err != nil {
		return FileSnapshot{}, err
	}
	current, err := os.Lstat(path)
	if err != nil {
		return FileSnapshot{}, ErrFileChanged
	}
	if !os.SameFile(current, current) || isReparseFile(current) || first != second || !sameSnapshot(opened, after) || !sameSnapshot(after, current) {
		return FileSnapshot{}, ErrFileChanged
	}
	return FileSnapshot{Hash: second, Size: opened.Size(), Info: current}, nil
}

func (s FileSnapshot) Matches(path string) error {
	other, err := SnapshotFile(path)
	if err != nil {
		return err
	}
	if s.Info == nil || !sameSnapshot(s.Info, other.Info) || s.Hash != other.Hash {
		return ErrFileChanged
	}
	return nil
}

// CheckTrustedPath rejects links/reparse points in every existing ancestor.
// It is an observation; exclude other writers while acting on it.
func CheckTrustedPath(path string) error {
	for current := filepath.Clean(path); ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil && (info.Mode()&os.ModeSymlink != 0 || isReparseFile(info)) {
			return errors.New("unsafe link or reparse point")
		}
		if filepath.Dir(current) == current {
			break
		}
	}
	return nil
}
