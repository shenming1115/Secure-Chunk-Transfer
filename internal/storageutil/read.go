package storageutil

import (
	"io"
	"os"
)

// OpenShared opens a read-only file handle that permits atomic replacement on
// Windows. A reader keeps observing the generation it opened; a new opener sees
// the replacement. Other platforms retain os.Open semantics. This is intended
// for atomically published state and does not make in-place writes atomic.
func OpenShared(path string) (*os.File, error) { return openShared(path) }

// ReadFile reads one opened generation without preventing a concurrent atomic
// publisher from replacing its pathname. It has the same whole-file allocation
// behavior as os.ReadFile; bounded decoders should use OpenShared directly.
func ReadFile(path string) ([]byte, error) {
	f, err := OpenShared(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}
