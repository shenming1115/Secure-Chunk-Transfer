//go:build !windows

package batch

import (
	"errors"
	"os"
)

func createControlFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
}
func validateControlFile(path string, info os.FileInfo) error {
	if info.Mode().Perm()&0077 != 0 {
		return errors.New("control token file permissions must restrict other users")
	}
	return nil
}
