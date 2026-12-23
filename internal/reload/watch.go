package reload

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"time"
)

type FileChange struct {
	Path       string
	Digest     string
	ObservedAt time.Time
}

// WatchFile reports a changed file digest at most once per distinct content.
// It never parses or installs the file; the trusted owner performs validation
// and atomic replacement so invalid candidates cannot disturb active state.
func WatchFile(ctx context.Context, path string, interval time.Duration, out chan<- FileChange) {
	if path == "" || interval <= 0 || out == nil {
		return
	}
	initial, _ := fileDigest(path)
	last := initial
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			digest, err := fileDigest(path)
			if err != nil || digest == last {
				continue
			}
			last = digest
			change := FileChange{Path: path, Digest: digest, ObservedAt: now.UTC()}
			select {
			case out <- change:
			case <-ctx.Done():
				return
			}
		}
	}
}

func fileDigest(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}
