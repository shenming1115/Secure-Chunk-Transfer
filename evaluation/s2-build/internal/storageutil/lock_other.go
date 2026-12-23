//go:build !windows && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd

package storageutil

import (
	"errors"
	"os"
)

func lockPlatformFile(*os.File) error {
	return errors.New("file writer locking is unsupported on this platform")
}
func unlockPlatformFile(*os.File) error   { return nil }
func isReparseFile(info os.FileInfo) bool { return info.Mode()&os.ModeSymlink != 0 }
