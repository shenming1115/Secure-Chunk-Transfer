package batch

import (
	"fmt"
	"os"
)

func lockRole(root, role string) (func(), error) {
	path, err := SafeJoin(root, role+".lock")
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("another %s process owns this batch: %w", role, err)
	}
	return func() { _ = unlockFile(f); _ = f.Close() }, nil
}
