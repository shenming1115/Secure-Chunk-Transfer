//go:build !windows

package evaluation

import (
	"os"
	"syscall"
)

func lockComparisonOwner(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
