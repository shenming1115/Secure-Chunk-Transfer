//go:build !windows

package storageutil

import "os"

func openShared(path string) (*os.File, error) { return os.Open(path) }
