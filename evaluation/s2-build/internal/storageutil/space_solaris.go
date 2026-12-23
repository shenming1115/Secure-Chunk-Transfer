//go:build solaris

package storageutil

import (
	"errors"

	"golang.org/x/sys/unix"
)

func availableBytes(directory string) (uint64, error) {
	var stat unix.Statvfs_t
	if err := unix.Statvfs(directory, &stat); err != nil {
		return 0, err
	}
	if stat.Frsize == 0 {
		return 0, errors.New("filesystem reported an invalid fragment size")
	}
	return blockBytes(stat.Bavail, stat.Frsize), nil
}
