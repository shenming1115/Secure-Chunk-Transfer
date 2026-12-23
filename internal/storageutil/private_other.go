//go:build !windows

package storageutil

import (
	"errors"
	"os"
)

func createPrivateDirectory(path string) error { return os.Mkdir(path, 0700) }
func validatePrivateDirectory(_ string, info os.FileInfo) error {
	if info.Mode().Perm()&0077 != 0 {
		return errors.New("history root requires private directory permissions")
	}
	return nil
}
