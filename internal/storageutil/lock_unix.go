//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package storageutil

import (
	"golang.org/x/sys/unix"
	"os"
)

func lockPlatformFile(f *os.File) error   { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }
func unlockPlatformFile(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_UN) }
func isReparseFile(info os.FileInfo) bool { return info.Mode()&os.ModeSymlink != 0 }
