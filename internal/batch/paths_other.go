//go:build !windows

package batch

import "os"

func isReparsePoint(info os.FileInfo) bool { return false }
