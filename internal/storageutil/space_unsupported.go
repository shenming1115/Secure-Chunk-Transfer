//go:build !windows && !aix && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !solaris

package storageutil

import (
	"fmt"
	"runtime"
)

func availableBytes(string) (uint64, error) {
	return 0, fmt.Errorf("disk-space queries are unsupported on %s", runtime.GOOS)
}
