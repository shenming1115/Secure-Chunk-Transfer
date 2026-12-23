// Package storageutil provides durable file replacement and disk-space checks.
package storageutil

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
)

// ErrInsufficientSpace identifies a failed preflight space check. A successful
// check is a snapshot, not a reservation; a subsequent write can still fail.
var ErrInsufficientSpace = errors.New("insufficient disk space")

// InsufficientSpaceError reports the required and caller-available byte counts.
type InsufficientSpaceError struct {
	Path      string
	Required  uint64
	Available uint64
}

func (e *InsufficientSpaceError) Error() string {
	return fmt.Sprintf("%s: %s: need %d bytes, available %d", ErrInsufficientSpace, e.Path, e.Required, e.Available)
}

func (e *InsufficientSpaceError) Unwrap() error { return ErrInsufficientSpace }

// AtomicReplace atomically renames source over destination without deleting
// destination first. Both paths must reside on the same filesystem. The caller
// must sync and close source before calling if its contents need to be durable.
// On Unix, a directory-sync error can be returned after replacement has already
// committed. Such an error does not imply that destination retains its old data.
// On modern Windows, handle-based POSIX rename permits readers opened with
// OpenShared to retain the old generation. Older systems/filesystems fall back
// to MoveFileEx; sharing/lock/access-denied errors are retried for up to 750ms.
// Windows has no portable directory fsync here: syncing source data does not
// establish a separate guarantee for rename metadata after sudden power loss.
func AtomicReplace(source, destination string) error {
	if source == "" || destination == "" {
		return errors.New("atomic replace requires source and destination paths")
	}
	return atomicReplace(source, destination)
}

// WriteJSON writes indented JSON through a private (0600), same-directory
// temporary file, syncs and closes it, and atomically replaces path. The parent
// directory must already exist. prefix is the os.CreateTemp filename pattern;
// an empty prefix uses ".write-json-". Temporary files are removed on errors
// unless the process terminates before cleanup can run.
func WriteJSON(path, prefix string, value any) error {
	if path == "" {
		return errors.New("JSON destination path is empty")
	}
	if prefix == "" {
		prefix = ".write-json-"
	}
	temp, err := os.CreateTemp(filepath.Dir(path), prefix)
	if err != nil {
		return fmt.Errorf("create JSON temporary file: %w", err)
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	defer temp.Close()
	encoder := json.NewEncoder(temp)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return fmt.Errorf("encode JSON temporary file: %w", err)
	}
	if err := temp.Sync(); err != nil {
		return fmt.Errorf("sync JSON temporary file: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close JSON temporary file: %w", err)
	}
	if err := AtomicReplace(tempPath, path); err != nil {
		return fmt.Errorf("replace JSON file: %w", err)
	}
	return nil
}

// AvailableBytes reports the bytes available to the calling user on the
// filesystem containing path. A nonexistent path is resolved through its
// nearest existing ancestor. An empty path is rejected.
func AvailableBytes(path string) (uint64, error) {
	directory, err := existingDirectory(path)
	if err != nil {
		return 0, err
	}
	available, err := availableBytes(directory)
	if err != nil {
		return 0, fmt.Errorf("query available disk space for %s: %w", path, err)
	}
	return available, nil
}

// CheckSpace fails with ErrInsufficientSpace when path's filesystem has fewer
// caller-available bytes than required. It performs no allocation or reservation.
func CheckSpace(path string, required uint64) error {
	available, err := AvailableBytes(path)
	if err != nil {
		return err
	}
	if available < required {
		return &InsufficientSpaceError{Path: path, Required: required, Available: available}
	}
	return nil
}

func existingDirectory(path string) (string, error) {
	if path == "" {
		return "", errors.New("disk-space path is empty")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve disk-space path: %w", err)
	}
	for {
		info, err := os.Stat(absolute)
		if err == nil {
			if info.IsDir() {
				return absolute, nil
			}
			absolute = filepath.Dir(absolute)
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("inspect disk-space path: %w", err)
		}
		parent := filepath.Dir(absolute)
		if parent == absolute {
			return "", fmt.Errorf("find existing disk-space directory: %w", err)
		}
		absolute = parent
	}
}

func blockBytes(blocks, blockSize uint64) uint64 {
	if blockSize != 0 && blocks > math.MaxUint64/blockSize {
		return math.MaxUint64
	}
	return blocks * blockSize
}
