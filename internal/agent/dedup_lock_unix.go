//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package agent

import (
	"os"

	"golang.org/x/sys/unix"
)

func lockAgentInstance(file *os.File) error {
	return unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}
func unlockAgentInstance(file *os.File) error { return unix.Flock(int(file.Fd()), unix.LOCK_UN) }
