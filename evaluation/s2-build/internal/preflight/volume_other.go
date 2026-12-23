//go:build !windows && !aix && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !solaris

package preflight

import "errors"

func volumeIdentity(string) (string, error) { return "", errors.New("volume identity unsupported") }
