//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package preflight

import (
	"errors"
	"os"
	"strconv"
	"syscall"
)

func volumeIdentity(path string) (string, error) {
	p, e := existingVolumePath(path)
	if e != nil {
		return "", e
	}
	info, e := os.Stat(p)
	if e != nil {
		return "", e
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("volume identity unavailable")
	}
	return strconv.FormatUint(uint64(s.Dev), 16), nil
}
