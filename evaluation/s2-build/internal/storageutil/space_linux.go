//go:build linux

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
	// Linux reports block counts in fragment-size units; Bsize can instead be
	// the filesystem's preferred transfer size. Older filesystems report zero
	// Frsize, for which the kernel convention is to use Bsize.
	blockSize := stat.Frsize
	if blockSize == 0 {
		blockSize = stat.Bsize
	}
	if blockSize <= 0 {
		return 0, errors.New("filesystem reported an invalid block size")
	}
	return blockBytes(uint64(stat.Bavail), uint64(blockSize)), nil
}
