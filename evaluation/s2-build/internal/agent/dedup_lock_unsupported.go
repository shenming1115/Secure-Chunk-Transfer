//go:build !windows && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd

package agent

import (
	"errors"
	"os"
)

func lockAgentInstance(*os.File) error {
	return errors.New("Agent instance locking is unsupported on this platform")
}
func unlockAgentInstance(*os.File) error { return nil }
