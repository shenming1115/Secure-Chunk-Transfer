//go:build !windows && !unix

package storageutil

import (
	"fmt"
	"runtime"
)

func atomicReplace(string, string) error {
	return fmt.Errorf("atomic file replacement is unsupported on %s", runtime.GOOS)
}

// SyncDirectory is unavailable on platforms without directory-sync support.
func SyncDirectory(string) error {
	return fmt.Errorf("directory sync is unsupported on %s", runtime.GOOS)
}
