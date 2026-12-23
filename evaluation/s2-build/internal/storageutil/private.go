package storageutil

import (
	"errors"
	"os"
	"path/filepath"
)

// EnsurePrivateDirectory only grants a private ACL/mode when creating its own
// directory. Existing directories are checked, never silently chmodded.
func EnsurePrivateDirectory(path string) error {
	if err := CheckTrustedPath(path); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if err := createPrivateDirectory(path); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("history root must be a private directory")
	}
	return validatePrivateDirectory(path, info)
}
