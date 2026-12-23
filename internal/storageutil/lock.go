package storageutil

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

var ErrLocked = errors.New("another process owns this file writer")

// FileLock is a nonblocking, process-lifetime cooperative lock. The lock file
// remains after Close: removing it would permit concurrent locks on two inodes.
type FileLock struct {
	mu     sync.Mutex
	file   *os.File
	target string
}

func canonicalTarget(target string) (string, error) {
	absolute, err := filepath.Abs(target)
	if err != nil {
		return "", err
	}
	absolute = filepath.Clean(absolute)
	if runtime.GOOS == "windows" {
		absolute = strings.ToLower(absolute)
	}
	return absolute, nil
}

func WriterLockPath(target string) (string, error) {
	absolute, err := canonicalTarget(target)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(absolute), fmt.Sprintf(".transfer-writer.%x.lock", sha256.Sum256([]byte(absolute)))), nil
}

func AcquireWriterLock(target string) (*FileLock, error) {
	path, err := WriterLockPath(target)
	if err != nil {
		return nil, err
	}
	l, err := AcquireFileLock(path)
	if err != nil {
		return nil, err
	}
	l.target, err = canonicalTarget(target)
	if err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

// AcquireFileLock refuses to reuse foreign lock files rather than overwriting
// user data. Its parent must be trusted and must already exist.
func AcquireFileLock(path string) (*FileLock, error) {
	const marker = "secure-transfer-file-lock-v1\n"
	if err := CheckTrustedPath(path); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		// Publish a complete marker without replacing another creator's file.
		// A process interruption leaves at most our temporary file; it cannot
		// leave a zero-byte final lock indistinguishable from foreign data.
		tmp, e := os.CreateTemp(filepath.Dir(path), ".transfer-lock-init-*")
		if e != nil {
			return nil, e
		}
		tempPath := tmp.Name()
		defer os.Remove(tempPath)
		_, e = tmp.WriteString(marker)
		if e == nil {
			e = tmp.Sync()
		}
		if closeErr := tmp.Close(); e == nil {
			e = closeErr
		}
		if e != nil {
			return nil, e
		}
		if e = os.Link(tempPath, path); e != nil && !errors.Is(e, os.ErrExist) {
			return nil, e
		}
		if e == nil {
			if e = SyncDirectory(filepath.Dir(path)); e != nil {
				return nil, e
			}
		}
	} else if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || isReparseFile(info) {
		return nil, errors.New("unsafe lock file")
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = lockPlatformFile(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %v", ErrLocked, err)
	}
	fail := func(err error) (*FileLock, error) { _ = unlockPlatformFile(f); _ = f.Close(); return nil, err }
	data, err := io.ReadAll(io.LimitReader(f, int64(len(marker)+1)))
	if err != nil {
		return fail(err)
	}
	if string(data) != marker {
		return fail(errors.New("existing lock file has no ownership marker"))
	}
	return &FileLock{file: f}, nil
}

func (l *FileLock) Owns(target string) bool {
	if l == nil {
		return false
	}
	absolute, err := canonicalTarget(target)
	if err != nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.file != nil && l.target == absolute
}

func (l *FileLock) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := unlockPlatformFile(l.file)
	closeErr := l.file.Close()
	l.file = nil
	if err != nil {
		return err
	}
	return closeErr
}
