//go:build aix || darwin || dragonfly || freebsd || netbsd || openbsd

package storageutil

import (
	"errors"

	"golang.org/x/sys/unix"
)

func availableBytes(directory string) (uint64, error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(directory, &stat); err != nil {
		return 0, err
	}
	if stat.Bsize <= 0 {
		return 0, errors.New("filesystem reported an invalid block size")
	}
	if stat.Bavail < 0 {
		return 0, nil
	}
	return blockBytes(uint64(stat.Bavail), uint64(stat.Bsize)), nil
}
