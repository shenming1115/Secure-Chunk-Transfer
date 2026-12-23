//go:build unix

package storageutil

import (
	"fmt"
	"os"
	"path/filepath"
)

func atomicReplace(source, destination string) error {
	if err := os.Rename(source, destination); err != nil {
		return fmt.Errorf("replace %s with %s: %w", destination, source, err)
	}
	destinationDir := filepath.Dir(destination)
	if err := SyncDirectory(destinationDir); err != nil {
		return err
	}
	// A rename across directories also removes an entry in the source directory.
	// Sync both directories so that this removal is durable as well.
	sourceDir := filepath.Dir(source)
	if sourceDir != destinationDir {
		if err := SyncDirectory(sourceDir); err != nil {
			return err
		}
	}
	return nil
}

// SyncDirectory syncs a directory's entries to stable storage. It can be
// retried after AtomicReplace reports a sync error following a successful rename.
func SyncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open replacement directory for sync: %w", err)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync replacement directory: %w", err)
	}
	return nil
}
