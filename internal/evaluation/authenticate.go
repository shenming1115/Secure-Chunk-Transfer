package evaluation

import (
	"github.com/capstone/secure-transfer/internal/metrics"
	"path/filepath"
)

// AuthenticateBundle checks every event MAC against an externally trusted key.
// This authenticates events, not arbitrary derived metric fields in the bundle.
func AuthenticateBundle(path string, key []byte) (ResultBundle, []string) {
	b, problems := ValidateBundle(path)
	if len(key) == 0 {
		return b, append(problems, "audit authentication key required")
	}
	events, err := readEvents(filepath.Join(filepath.Dir(path), "raw", "events.jsonl"))
	if err != nil {
		return b, append(problems, "audit events unavailable")
	}
	if len(events) == 0 {
		problems = append(problems, "audit events are empty")
	}
	for _, e := range events {
		if !metrics.VerifyEventMAC(e.Event, key) {
			problems = append(problems, "audit MAC authentication failed")
			break
		}
	}
	return b, problems
}
