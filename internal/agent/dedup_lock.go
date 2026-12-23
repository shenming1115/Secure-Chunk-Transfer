package agent

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// AcquireInstanceLock prevents two local Agent processes from executing as the
// same identity. The directory must be shared by those processes and trusted.
// Files are retained after unlock to avoid unlink/recreate lock races. This does
// not arbitrate multiple machines using the same Agent credentials.
func AcquireInstanceLock(directory, agentID string) (func(), error) {
	if agentID == "" || directory == "" {
		return nil, fmt.Errorf("Agent instance lock directory and identity are required")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(directory, fmt.Sprintf("agent-%x.lock", sha256.Sum256([]byte(agentID))))
	if info, err := os.Lstat(path); err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return nil, fmt.Errorf("Agent instance lock must be a regular file")
	} else if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := lockAgentInstance(file); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("another local Agent process owns this identity: %w", err)
	}
	var once sync.Once
	return func() { once.Do(func() { _ = unlockAgentInstance(file); _ = file.Close() }) }, nil
}
